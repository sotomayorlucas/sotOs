# procd writer-gate / authoritative-GC · investigation + attempt findings

> **Status**: ✅ RESOLVED — shipped. Implemented per the plan
> `docs/superpowers/plans/2026-05-29-procd-authoritative-gc.md`. The original
> blocker (`vspace_share_mem` faulting the leaky root vspace) is sidestepped;
> the cross-vspace SHM (RW→procd, RO→orch), the real ring drain, and the WAL
> writer-gate flip are all in. This doc is retained as the design-of-record +
> post-mortem of the two dead-ends hit on the way.
> **Relates to**: the long-deferred α/β/γ item "procd writer gate (deadlock
> workaround · needs async SHM-ring transport)" / "procd-authoritative GC".
>
> ## What shipped (vs §3-4 below)
> - **Mapping recipe** — NOT `vspace_share_mem` (§3) and NOT the higher-level
>   `vspace_t` abstraction (`vspace_reserve_range`/`vspace_map_pages_at_vaddr`)
>   either: that ALSO faults the rootserver because it walks sel4utils
>   bookkeeping allocated in root's leaky vspace. The working path is
>   **`sel4utils_map_page` on the child PD caps** (`procd->pd.cptr` /
>   `orch->pd.cptr`) at fixed high vaddrs (0x800000000 RW / 0x900000000 RO) —
>   raw cap ops + vka-allocated paging structures, no bookkeeping. (`src/root/
>   procd_shm_map.c`.) 256 frames + RO copies (`vka_cnode_copy(seL4_CanRead)`).
> - **WAL gate** — flipped the non-blocking way: procd's blocking
>   `g_wal_attached` path is RETIRED (stays 0 permanently); orch writes
>   procd's `proc_t` state to the WAL **in-process** via `g_procd_shm_ro`.
>   Three write points (all orch-side, no procd→orch `seL4_Call`):
>   (a) **boot snapshot** at WAL-init (`procd_wal_snapshot`, from
>   `backends_sotfs.c` after `sotfs_wal_replay_apply`); (b) **continuous
>   per-event mirror** in `orch_procd_drain` (`orch_procd_wal_mirror_slot` ·
>   logs the proc_t for each drained lifecycle event — tier changes, exits);
>   (c) **final snapshot at poweroff**. Verified: 28 `procd_mut` records across
>   a demo incl. ZOMBIE procs + `TIER_CHANGED 0→1→2` escalations.
> - **The WAL is a forward AUDIT TRAIL, not a restore source.** `procd_wal_replay`
>   scans the records but intentionally does NOT apply them (it gates on
>   `g_procd_shm_base`=0, and orch's mapping is RO): restoring a prior boot's
>   procs into a freshly-rebuilt table would be wrong. Closing a restore
>   round-trip (procd-side replay or an orch→procd boot IPC) is a separate
>   future arc.
> - **Reader arc — SHIPPED (v0.49.0-procd-readers · plan 2026-05-29-procd-readers.md):**
>   the SAFE hot-path readers now consult procd's authoritative `proc_t` via a
>   NEW bounded, slot-direct accessor (`lucas_proct_load` / `lucas_proct_find_fake_pid`,
>   bounded 64-spin) over the dedicated `g_procd_shm_ro` — no ~3× slowdown.
>   Wired: `getppid` (→ procd `ppid`), phantom detection in `wait4`/`kill`/`fork.c`
>   (bounded `procd_tier_load_bounded`). The grounding corrected the earlier fear:
>   `proc_t` IS populated (every spawn/fork announces post-PR-7). `g_procd_shm_base`
>   stays 0, so `getsid`/`getpgid` keep the randomized `display_pid` — **the
>   anti-fingerprinting (OBSD-ζ) deception is preserved by construction**
>   (verified mechanically: the new accessor never appears in getsid/getpgid).
> - **STILL SCOPED OUT (named future arcs):**
>   1. **Multi-generation `ppid`** — all sotShell children flatten to
>      `caller_slot=0`/init today; wiring real `caller_slot` is a separate enhancement.
>   2. **getsid/getpgid read procd** — would expose real session/group ids and
>      break the anti-fingerprinting deception; deliberately excluded.
>   3. **Re-route the wait4/reap GC quick-path through procd.** Explicitly
>      §5 "do NOT" — orch's evict-oldest zombie ring (v0.37.0) stays the
>      performance cache. Not a gap.

## 1 · What's already DONE (verified by a 5-reader exploration)
- **procd's event writer is COMPLETE**: every lifecycle handler
  (SPAWN/FORK/EXIT/WAIT/EXEC/CLONE/SET_TIER/REBIND/PHANTOM_FORK/…) unconditionally
  `procd_event_publish()`s to the SHM ring and `seL4_Signal`s the NTF (when
  `ev_ntf` is wired, which it is). No gate suppresses publishing.
- **procd's authoritative proc_t table is COMPLETE** (NASCENT→RUNNING→ZOMBIE→DEAD,
  seqlock-protected, PID alloc, reap-by-ppid, SIGCHLD targeting).
- **orch's receive side is READY**: `g_procd_ntf` (notification) is wired;
  `orch_procd_drain()` polls it each loop and, *if* `g_procd_ring != NULL`,
  drains real events + bridges them into the sentinel-log (PR 15 audit bridge).
- The PROCD·phantom/clone/fproc smoke gates are **NOT** related — they are
  scope-reduced to the operator-driven `agent_deception` Stage 6, which the
  unattended smoke doesn't reach. Not a regression, not unblocked by this work.

## 2 · The ONE gap = the RO cross-mapping of procd's SHM into orch
procd's SHM is a static `.bss` buffer (`g_shm_buf[1 MiB]`); orch's `g_procd_ring`
stays NULL, so orch runs the NTF-only synthesizer (no real events). The WAL
writer gate (`g_wal_attached=0` in procd) is downstream of the same gap: procd
mirroring proc_t mutations to the WAL via a **blocking `seL4_Call` back into
orch deadlocks** (orch is blocked waiting for procd's handler reply at that
moment). The async fix is to log from orch's non-blocking drain side — which
ALSO needs the SHM mapping (to stage payloads). So the SHM RO mapping is the
foundational unlock for both real events and the WAL writer gate.

## 3 · The attempt + the REAL blocker (verified)
Attempted (then reverted, boot-safe): root allocates the 1 MiB as
`vspace_new_pages(&env.vspace, …)` and shares it RW into procd + RO into orch
via `vspace_share_mem(&env.vspace, &child.vspace, …)`, passing the procd RW
vaddr as `argv[4]` and the orch RO vaddr via `bs.procd_shm_base`; procd's
`shm_init` and orch's `orch_procd_drain` were adapted to consume it.

**Result: the rootserver VM-faults (NULL deref at address 0) inside
`vspace_share_mem`.** Root cause: root's vspace is a `…_leaky` bootstrap vspace
(`sel4utils_bootstrap_vspace_with_bootinfo_leaky`) that does **not track frame
caps** for `vspace_get_cap`, which `vspace_share_mem` calls on the `from`
region — it gets cap 0 and maps NULL. There is **no working `vspace_share_mem`
usage anywhere in the repo** — the generic helper is not a proven path here.
(Two latent orch bugs were also found + understood in the attempt: `g_procd_ring`
must be `base + hdr->evring_ofs`, NOT `base`; and `g_procd_shm_base` was never
assigned from `bs`. Both are noted for the next attempt.)

## 4 · The concrete fix path for the next arc (well-scoped now)
Do NOT use `vspace_new_pages`+`vspace_share_mem` from the leaky root vspace.
Instead use **explicit frame caps + manual mapping**:
1. `vka_alloc_frame` ×256 (1 MiB) in root → keep the 256 `seL4_CPtr` frame caps
   (allocate BEFORE the untyped delegation, while root's pool is full).
2. Map them into **procd** RW and **orch** RO with `sel4utils_map_page` (or
   `vspace_map_pages_at_vaddr`) using each child's page-directory cap and a
   chosen, collision-free vaddr (a high out-of-band range; verify no overlap
   with the child's heap/stack/sotbox regions).
3. Pass the procd RW vaddr as procd `argv[4]`; the orch RO vaddr via
   `bs.procd_shm_base`. procd's `shm_init(base)` uses it (with a `.bss` fallback
   when 0); orch sets `g_procd_shm_base = base` and `g_procd_ring = base +
   hdr->evring_ofs` (header magic-checked · lazy-resolve on first NTF if procd
   hadn't stamped it yet).
4. Then (separate step) flip procd's `g_wal_attached`: move WAL-logging of
   proc_t mutations to orch's `orch_procd_drain` side (orch hosts sotfs
   directly), staging payloads in the SHM — eliminating the blocking
   `seL4_Call` deadlock.
5. "Authoritative GC" = Option (a): make procd's table visible (steps 1-3) so
   orch/lucas/sentinel read procd's state; do NOT re-route the latency-critical
   wait4 quick-path (orch's evict-oldest zombie ring from v0.37.0-reaper stays
   the performance cache). The hot-path re-route is a further, optional arc.

## 5 · Why it's a contained future arc, not a single wire-up
The mapping must be manual (explicit frames + per-child PD mapping at
collision-free vaddrs), validated across the boot sequence (root → procd argv →
orch BOOTSTRAP), and the WAL-gate flip is a second step. Each is boot-load-
bearing (a wrong vaddr or cap faults the rootserver, as the attempt showed), so
it needs its own careful, eyeballed arc. The interim orch reaper
(v0.37.0-reaper) remains correct + sufficient in the meantime; procd's
authoritative table + events are complete and waiting behind the mapping.
