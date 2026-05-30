# procd readers — lucas/fork consult procd's authoritative table · design

> **Status**: Approved (brainstorm) · ready for implementation plan.
> **Relates to**: `2026-05-29-procd-writer-gate-findings.md` §5 future-arc (1)
> "hot-path readers consult procd". Follows `v0.48.0-procd-gc-mirror` (the WAL
> mirror arc). This is the **reader** side: making procd's authoritative
> `proc_t` the source of truth for the *safe* hot-path lookups.

## Goal

Make the latency-critical lucas/fork readers consult procd's authoritative
`proc_t` table (cross-mapped RO into orch as `g_procd_shm_ro`) for the lookups
where procd is genuinely authoritative AND reading it does not regress
behavior — without the ~3× per-syscall slowdown that blocked this in the
writer arc, and without breaking the anti-fingerprinting deception.

**In scope (the "safe" readers):**
- `getppid` → returns procd's `proc_t.ppid` (mapped `0→1` for init).
- phantom-fork detection in `wait4`, `kill`, and `fork.c` → reads procd's
  `proc_t.functor_proc == FPROC_PHANTOM_FORK` / `proc_t.tier`.

**Explicitly OUT of scope (deliberate · see §Non-goals):**
- `getsid` / `getpgid` / `getpgrp` — must KEEP returning the randomized
  `sotos_pid_display()` (anti-fingerprinting · OBSD-ζ). Reading procd's real
  `sid`/`pgid` would expose the true session/group and break the deception.
- Multi-generation `ppid` correctness (today all sotShell children flatten to
  `caller_slot=0`/init). Wiring real `caller_slot` is a separate enhancement.
- Re-routing the latency-critical wait4/reap quick-path through procd
  (findings §5 "do NOT" — orch's v0.37.0 zombie ring stays the cache).

## Background

`procd`'s `proc_t` table is correctly populated for every live sotbox: every
spawn/fork unconditionally announces to procd post-PR-7 (`src/orch/fork.c`
~419-448, `src/orch/main.c:803-817,1654-1671`), and procd derives the fields
(`src/procd/handlers_lifecycle.c:86-92` spawn: `ppid=caller_slot`,
`pgid=sid=fake_pid`; `:170-172` fork inherits from parent). `st->procd_slot`
is reliably set on every live sotbox (`src/lucas/state.h:137-140`; set at
`src/orch/main.c:816,1670` and `src/orch/fork.c:446`; `0` only on the rare
announce failure).

Today the readers DON'T consult procd: `src/lucas/procd_view.c`'s
`lucas_procd_view_*` gate on `g_procd_shm_base`, which is `0` by design
(`src/orch/procd_client.c:80`). It is kept `0` because (a) `lucas_procd_view_load`
has an **unbounded** seqlock spin and `lucas_procd_view_by_fake_pid` does a
**256-slot scan** — on every syscall that would be a ~3× slowdown; and (b)
flipping it would also enable the getsid/getpgid readers and break
anti-fingerprinting. This design solves both.

## Architecture (Enfoque B · dedicated accessor)

`g_procd_shm_base` stays `0` permanently. The safe readers use a NEW
perf-safe accessor layer that reads `g_procd_shm_ro` — the RO view root
already maps into orch's vspace at `0x900000000` (no new cross-mapping
needed). This is sound because **lucas syscall handlers run in orch's address
space** (a sotbox fault is dispatched to `lucas_handle_one_fault` inside orch),
so handler code can read `0x900000000` directly.

Consequence: getsid/getpgid/getpgrp — which still gate on `g_procd_shm_base`
(= 0) — keep their legacy `display_pid` path **by construction**. There is no
way for the anti-fingerprinting readers to accidentally consume procd.

```
 sotbox syscall ─fault→ orch fault loop ─→ lucas handler (runs in orch vspace)
                                              │
                  getppid / wait4 / kill ─────┤── NEW accessor ── g_procd_shm_ro (0x900000000, RO)
                  getsid / getpgid / getpgrp ─┘── lucas_procd_view_* ── g_procd_shm_base (=0) → legacy display_pid
```

## Components

New in `src/lucas/procd_view.c` (header `include/lucas/procd_view.h`):

```c
/* Bounded seqlock load of one proc_t by slot, via g_procd_shm_ro.
 * Returns 0 + filled *out on a torn-free read of a non-FREE slot;
 * -1 otherwise (NULL base / bad magic / slot out of range / FREE /
 * seqlock did not settle within LUCAS_PROCT_MAX_SPINS).  Never spins
 * unboundedly. */
int lucas_proct_load(uint32_t slot, lucas_proc_view_t *out);

/* Bounded scan for the slot whose fake_pid matches, via g_procd_shm_ro.
 * For callers that do NOT know the slot (kill target, wait4 target).
 * Each per-slot read is bounded (lucas_proct_load); the scan stops at
 * the first match or hdr->table_n.  Returns 0 + *out on match, -1 else. */
int lucas_proct_find_fake_pid(uint32_t fake_pid, lucas_proc_view_t *out);
```

- `#define LUCAS_PROCT_MAX_SPINS 64` — bounded retry on odd/torn version.
- Both read the dedicated `extern void *g_procd_shm_ro;` (defined in
  `src/orch/main.c`). Header magic + `slot < hdr->table_n` checked before any
  deref (same guards as `procd_wal_mirror`).
- `lucas_proc_view_t` is the existing struct (fake_pid, ppid, pgid, sid, tier,
  functor_proc, state, valid) — reused.

The existing `lucas_procd_view_load` / `_by_fake_pid` (gating on
`g_procd_shm_base`) are LEFT in place for getsid/getpgid; they continue to
return -1 (base is 0) → those handlers fall back to `display_pid`.

## Per-reader wiring

| Reader (`src/lucas/handlers_proc.c`) | Today | After |
|---|---|---|
| `getppid` (~698-710) | hardcoded `return 1` | `lucas_proct_load(st->procd_slot)` → `view.ppid`, mapped `0→1`; fallback `1` if slot==0 / load fails |
| `wait4` phantom-check (~589-599) | no-op (base 0) → `sotbox_reap` | `lucas_proct_find_fake_pid(target)`; if `functor_proc==FPROC_PHANTOM_FORK` → phantom early-return; else `sotbox_reap` (unchanged) |
| `kill` phantom/caller (~1090,1093) | no-op (base 0) → slot-arith | caller: `lucas_proct_load(st->procd_slot)`; target: `lucas_proct_find_fake_pid`; phantom short-circuit, else legacy slot-arith fallback |
| `fork.c` phantom-tier (~211-224) | reads `g_procd_shm_base` (0) → legacy `lucas_state.tier` | reads `g_procd_shm_ro`; **additive** (OR with `lucas_state.tier`, never downgrades) |
| `getsid` (~808-825) | `display_pid` | **UNCHANGED** |
| `getpgid`/`getpgrp` (~720-782) | `display_pid` | **UNCHANGED** |

`getppid` mapping detail: procd sets `ppid=caller_slot`, and root/sotShell
spawns pass `caller_slot=0` (init). So `view.ppid==0` means "child of init" →
the handler returns `1` (init's pid), preserving today's observable value for
the demo while now being *served from procd* (the multi-gen case lands when
`caller_slot` wiring ships separately).

## Data flow

1. Root cross-maps procd's SHM RO into orch at `g_procd_shm_ro` (already done,
   v0.47.0). procd populates `proc_t` on each announce (already done).
2. A sotbox issues a syscall → orch fault loop → lucas handler (in orch vspace).
3. `getppid`/`wait4`/`kill` call the new accessor → bounded seqlock read of
   `proc_t[slot]` (or fake_pid scan) via `g_procd_shm_ro` → use the value, or
   fall back to legacy on any failure.

## Error handling

Every accessor failure mode → the caller's existing legacy fallback (so the
change is strictly "procd if available + valid, else exactly today's
behavior"): NULL `g_procd_shm_ro`, header magic mismatch, slot out of range,
`PROC_STATE_FREE`, or seqlock not settling within `LUCAS_PROCT_MAX_SPINS`. No
new failure path can be worse than the current fallback.

## Performance

- Slot-known callers (`getppid`, `kill` caller) → `lucas_proct_load(slot)` =
  one bounded seqlock read, O(1). No scan.
- Slot-unknown callers (`kill` target, `wait4` target) →
  `lucas_proct_find_fake_pid` = bounded scan, each per-slot read bounded by
  `LUCAS_PROCT_MAX_SPINS`. These paths are already not the hottest (kill/wait4
  with an arbitrary pid), and the wait4 phantom-check is optional (falls back
  to `sotbox_reap`).
- The ~3× regression came from the *unbounded* spin + a 256-scan on *every*
  syscall via the old `lucas_procd_view`. The new layer is bounded and
  slot-direct for the common paths → no measurable slowdown. **Verified by the
  bar below (demo must reach poweroff in time).**

## Testing / verification

Same rigor as the WAL arc: build + fresh image + boot + serial eyeball +
regression-delta vs the v0.48.0 baseline, per task.

- **No slowdown / no hang:** the demo reaches `[orch] POWEROFF · powering off`
  within the normal window (the failure signature of a perf regression).
- **No smoke regression:** FAIL set ⊆ baseline (judge by delta · sandbox can't
  reach all-green).
- **Positive proof the readers now consume procd:** `getppid` prints
  `[lucas] getppid -> N` served from procd (the `PROCD·fproc·getppid_via_procd`
  smoke gate turns green where the demo reaches it; eyeball otherwise). Phantom
  detection in wait4/kill exercised in the operator phantom-fork stage.
- **Anti-fingerprinting NOT regressed (critical):** `getsid`/`getpgid` still
  return randomized `display_pid` — eyeball the serial and confirm the values
  are NOT procd's real `sid`/`pgid`. Add/keep a check that these handlers never
  call the new accessor.

## Non-goals (named future arcs)

1. **Multi-generation `ppid`** — wire sotShell's `procd_slot` as `caller_slot`
   so the process tree is not flat under init. Independent enhancement.
2. **getsid/getpgid read procd** — would require re-evaluating the
   anti-fingerprinting threat model; deliberately excluded.
3. **wait4/reap GC quick-path re-route** — findings §5 "do NOT"; orch's
   evict-oldest zombie ring (v0.37.0) stays the performance cache.
4. **Removing `g_procd_shm_base`** — left at 0 as the legacy gate for
   getsid/getpgid; not worth churning.

## Risks

- **Behavioral drift on phantom paths:** enabling wait4/kill phantom-detection
  (today no-ops) changes how phantom procs are handled in those syscalls.
  Mitigation: additive/short-circuit only; falls back to legacy for
  non-phantoms; verify the operator phantom-fork demo behaves the same or
  better, and unattended smoke shows no new failures.
- **`getppid` 0-vs-1:** procd's `ppid=0` (init) must map to `1`; a missed
  mapping would return `0`. Mitigation: explicit map + fallback; eyeball.
- **Accidental getsid/getpgid coupling:** the carve-out relies on those
  handlers NOT calling the new accessor. Mitigation: they keep the old
  `lucas_procd_view_*` (base 0) path; covered by the anti-fingerprint check.
