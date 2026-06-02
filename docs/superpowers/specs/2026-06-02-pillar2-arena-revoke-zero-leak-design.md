# Pillar 2 · Zero-Leak Sotbox Teardown via Arena-Untyped + Revoke · Design

**Date:** 2026-06-02
**Branch:** `p2a-zero-leak-teardown` (continues off the churn-harness commits; parent main = v0.68.0)
**Manifesto:** Pillar 2 · Inmortalidad del Runtime — "recycle every cnode/TCB/mapped-frame, not one bit left dangling in the allocman pool."
**Status:** approved design → ready for implementation plan
**Supersedes:** the manual-reclaim approach in `2026-06-02-pillar2-p2a-zero-leak-teardown-design.md` (proven unfixable — see Root Cause).

---

## Goal

On sotbox exit (normal reap), reclaim **all** of the sotbox's seL4 resources so the
allocman pool returns to its pre-spawn level. The runtime becomes "immortal": spawning
and exiting cells indefinitely never exhausts the pool. Proven today: every sotbox exit
leaks its entire resource set; an uncapped spawn loop exhausts at **K=104**.

## Root Cause (why the previous manual-reclaim approach is unfixable)

Established across ~14 boots of instrumented investigation (recorded in
`project_pillar2_runtime` memory):

- **seL4 untypeds are monotonic allocators.** Retype advances a per-untyped `freeIndex`
  watermark; the watermark only resets to 0 when the untyped is **fully revoked** (every
  derived cap deleted).
- orch's `utspace_split` allocman reclaims freed space **only via LIFO watermark-rollback**.
  A drain probe confirmed: allocating 600 fresh frames then freeing them LIFO recovers all
  600; but freeing a **reaped sotbox's** objects — which are non-LIFO and buried under
  orch's still-live allocations (sentinel/procd/network/trace) interleaved during the
  sotbox's life — never rolls the watermark back.
- Therefore freeing a reaped sotbox's resources by **any** method (vspace_tear_down,
  vspace_free_sized_stack, raw vspace_unmap_pages, or even direct `vka_free_object` on
  captured handles) cumulatively corrupts/exhausts the allocman after **~3 spawn-reap
  cycles** (4th `create_client_vspace` aborts "Insufficient memory · 0 bytes"). Baseline
  (leak everything) sustains 104+.
- The fix cannot live at the teardown layer. It requires changing **where sotbox objects
  are allocated from**, so they can be reclaimed wholesale.

## The Insight

The monotonic-`freeIndex` problem recurses at every carving level: sub-carving an untyped
from a shared pool advances the *pool's* watermark too. The only way to escape
fragmentation **permanently** is: **arena = one WHOLE delegated untyped, never sub-carved
from a shared parent.** Then `seL4_CNode_Revoke(arena_untyped)` deletes every object
derived from it and resets that untyped's `freeIndex` to 0 — completely, independent of
all other untypeds. This is the canonical seL4 process-teardown primitive: bulletproof,
O(1), zero fragmentation, zero allocman free-path involvement.

## Architecture

### Arena pool (bootstrap)

orch already receives a set of whole delegated untypeds from root with known sizes
(`bs.ut_size_bits[]`, `bs.untyped_count`; root delegates all untypeds ≥256 KiB up to
`ORCH_MAX_DELEGATED_UNTYPEDS`). At bootstrap orch **reserves a subset** of these as the
*arena pool* — held OUT of the main allocman (`orch_bootstrap_init` currently adds all
delegated untypeds to the allocman via `allocman_utspace_add_uts`; it will instead add all
*except* the reserved arena untypeds). The main allocman keeps the rest for orch's
long-lived objects.

- Reserve `SOTBOX_ARENA_COUNT` arenas (= a small fixed pool; default `SOTBOX_MAX_SLOTS`).
- Each arena untyped must be large enough for one sotbox's peak footprint: PML4 + ~10
  page-table intermediates + TCB + CNode + IPC frame + ELF frames + 256 stack frames +
  client-vspace bookkeeping ≈ 300–600 4K objects ≈ ~1.2–2.4 MiB. Reserve untypeds of
  `size_bits ≥ 23` (8 MiB) where available, comfortably covering churn + busybox (1.1 MB).
  Selection: scan `bs.ut_size_bits[]`, pick the `SOTBOX_ARENA_COUNT` best-fit non-device
  untypeds ≥ the arena floor; if too few qualify, log and reduce the pool (boot-visible).
- A free-list of `sotbox_arena_t` (in-use flag).

### Per-arena cslot range

Each arena needs a contiguous block of cslots in orch's CNode (the object caps live there).
`bootstrap.c` already advances `free_start` past occupied caps before handing the rest to
the allocman; the arena cslot ranges are reserved the same way (advance `free_start` past
`SOTBOX_ARENA_COUNT × SOTBOX_ARENA_CSLOTS`). Default `SOTBOX_ARENA_CSLOTS = 768` (covers
256 stack frames + ELF + page-tables + objects + transient loader copies, with headroom).
Budget check: `768 × SOTBOX_MAX_SLOTS` must fit under orch's 14-bit CNode (16384) alongside
the allocman's usage; if not, enlarge orch's CNode at bootstrap (flagged risk).

### Arena-VKA (`src/orch/arena.{c,h}`)

A custom minimal `vka_t` (the seL4_libs vka interface), ~150 lines. State per arena:

```c
typedef struct {
    seL4_CPtr  ut;             /* the whole arena untyped cap (orch cspace) */
    size_t     ut_size_bits;
    seL4_CPtr  cslot_base;     /* base of this arena's reserved contiguous cslot range */
    seL4_Word  cslot_n;        /* range size (SOTBOX_ARENA_CSLOTS) */
    seL4_Word  cslot_bump;     /* next free cslot offset (reset to 0 on revoke) */
    vka_t      vka;            /* the vka_t handed to the sotbox (data = this arena) */
    bool       in_use;
} sotbox_arena_t;
```

vka function table (data pointer = the `sotbox_arena_t`):
- `cspace_alloc(data, res)`: `*res = cslot_base + cslot_bump++`; fail `-ENOMEM` if
  `cslot_bump >= cslot_n`.
- `cspace_make_path(data, slot, path)`: standard path in orch's root CNode
  (root = orch's CNode cap, capDepth = orch CNode bits) — same as orch's existing vka.
- `cspace_free(data, slot)`: **no-op** (reclaimed wholesale by revoke).
- `utspace_alloc(data, dest, type, size_bits, cookie)`:
  `seL4_Untyped_Retype(arena->ut, type, size_bits, root, node_index, node_depth,
   dest->capPtr, 1)` placing one object into `dest`. Return a non-zero `cookie` token
  (unused by free). Fail `-ENOMEM` on retype error (arena untyped exhausted).
- `utspace_alloc_at` / `utspace_alloc_maybe_device`: route to `utspace_alloc` (device path
  unsupported → error; sotboxes don't alloc device untypeds).
- `utspace_free`: **no-op**.
- `utspace_paddr`: best-effort (return 0 / unsupported; not needed for sotbox objects).

### Teardown (`sotbox_arena_revoke`)

At the reap chokepoint (`fault_loop.c`, `result == 1`), before `sotbox_free_slot`:

```c
void sotbox_arena_revoke(sotbox_arena_t *a) {
    cspacepath_t p;
    /* path to the arena untyped cap in orch's cspace */
    vka_cspace_make_path(orch_vka(), a->ut, &p);
    seL4_CNode_Revoke(p.root, p.capPtr, p.capDepth);  /* deletes all objects derived
                                                          from the untyped; resets its
                                                          freeIndex to 0 */
    a->cslot_bump = 0;     /* every cslot in the range is now empty */
    a->in_use = false;     /* return to the free-list */
}
```

**The badged fault EP is the one cap that revoke does NOT reclaim — handle it explicitly.**
`seL4_CNode_Revoke(arena.ut)` deletes only caps **derived (children) from the arena
untyped**. The badged fault EP (`client_setup.c`) is a `vka_cnode_mint` **copy of orch's
shared fault EP**, which is derived from orch's *global* untyped — NOT from the arena
untyped. So revoke will not delete it; if its cslot sits in the arena range and we blindly
reset the bump, we'd reuse an occupied slot (corruption).

Decision: `sotbox_destroy(slot)` does, in order:
1. **Explicitly `vka_cnode_delete(&badged_ep_path)`** for `st->fault_ep` (the minted copy)
   — it is not an arena-untyped child, so it must be deleted by hand. (The shared source EP
   in orch's global cspace is untouched.)
2. `seL4_CNode_Revoke(arena.ut)` — deletes every arena-untyped child (TCB, CNode + its
   contents incl. the EP copy that client_setup copied INTO the client CNode, vspace/PML4,
   IPC frame, ELF/stack frames, page-table intermediates, client-vspace bookkeeping) and
   resets the untyped `freeIndex` to 0.
3. `arena.cslot_bump = 0; arena.in_use = false` — the whole cslot range is now empty (step
   1 cleared the only non-child cap; step 2 cleared all the children).

The badged-EP cslot itself comes from the arena cslot range (client_setup runs on
`st->vka`), so step 3 reclaims it; step 1 only deletes the cap, no separate `vka_cspace_free`
needed. The shared fault EP is created once at bootstrap on the global vka and is never
arena-allocated.

### Wiring into spawn

- `lucas_state_t` gains `sotbox_arena_t *arena;`.
- `sotbox_init` (spawn.c): after slot alloc, `st->arena = sotbox_arena_acquire()` (free-list
  pop; fail spawn if none free). Set `st->vka = &st->arena->vka` **instead of** `orch_vka()`.
  From here every allocation through `st->vka` (create_client_vspace's
  `vka_alloc_vspace_root`, client_setup's TCB/CNode/IPC frame, sel4utils_elf_load,
  vspace_new_sized_stack, sel4utils_map_page paging intermediates) comes from the arena.
- **`orch_parent_new_pages`** (the client-vspace bookkeeping allocator, spawn.c) currently
  uses `orch_vka()`. It must use the **current sotbox's arena vka** so the bookkeeping
  frames are arena-owned and revoked too. Mechanism: a per-spawn `g_active_arena_vka`
  pointer set by `sotbox_init` and consulted by `orch_parent_new_pages`/`map_pages`
  (these run synchronously inside the spawn, single-spawn model → safe).
- On reap: `sotbox_destroy` → `sotbox_arena_revoke(st->arena)` → slot freed.
- `sotbox_reset_primary` continues to memset `g_primary_st` (the arena is already revoked
  + returned by then).

## Scope (this arc)

**IN:**
- Arena pool + arena-vka + revoke teardown for the **primary (slot 0)** sotbox — the one
  `churn` exercises. Arena-backs the **client's OWN objects only**: PML4/TCB/CNode/IPC frame
  + ELF/stack frames + client-side page-table intermediates (all allocated via `st->vka` and
  mapped into the CLIENT vspace). Revoke reclaims these wholesale — they are the K=104 bulk
  (256 stack frames + ELF dominate).
- Boot gate + regression-delta.

**Corrected by adversarial review (do NOT arena-route orch's parent-vspace machinery):**
`orch_parent_new_pages`/`orch_parent_map_pages` keep using `orch_vka()` (the global
allocman). They map into ORCH's OWN PML4 (the monotonic, never-reset bump range) and back
orch's persistent 28 MiB staging region (`g_stage_base`). Routing them through the arena
would make `seL4_CNode_Revoke` delete memory orch's own address space still references
(staging dangling-pointer fault + shared-PT-intermediate corruption). So the **sel4utils
client-vspace BOOKKEEPING** (mid-level tracking structs, mapped in orch's PML4 via
`orch_parent_new_pages`) stays on the global allocman → a **small per-spawn residual leak**
(~10–15 frames/spawn + bump-VA). This raises the exhaustion point from K=104 to ~2000+ (the
M=250 gate passes with wide margin) but is NOT yet 100%-zero-leak.

**OUT (documented follow-ups):**
- **True 100%-zero-leak (the bookkeeping residual):** reclaiming the client-vspace
  bookkeeping needs orch's parent-vspace reworked — per-arena, PT-aligned, resettable bump
  windows so the bookkeeping + its orch-PML4 intermediates can be arena-backed and revoked
  without sharing page-tables across spawns or touching orch's own/staging mappings. A
  separate sub-arc.

**OUT (documented follow-ups):**
- **Fork children (slots ≥1):** keep current behavior (bounded leak). They share parent
  TEXT frames as cap-copies that are NOT children of the child's arena untyped → revoke
  won't reclaim them (the B2 problem). The churn fixture does not fork.
- **Lazy file-backed mmap frames** (D3 libcrypto, backed on VMFault via the global vka) →
  not arena-routed yet. The churn fixture is trivial (no mmap).
- **10k-cell scale:** the architecture supports it, but needs root to delegate a larger
  pool of arena untypeds (a delegation-config follow-up). Today's single-spawn uses the
  small fixed pool.

## Verification — the churn gate

`cmd_churn` (already built) loops `ORCH_OP_SPAWN binname="hello-linux.bin"` M times. Set
**M=250** (> 2×K, K=104). `run-churn` (already built; = run-headless minus the `pkill`,
timeout 400) boots it.

**Gate (controller, one boot, judged by regression-delta per `project_sandbox_smoke_baseline`):**
- `[churn] 250/250 spawn OK · survived` (was: `STOP at iter 104`).
- Regression-delta vs v0.68.0: L13 commit + L14a capture `fnv1a 0x3c44f3e1` + L14b inject
  `0xbfc495ff` + TLS `self-handshake OK suite=0xc02f` all still green; narrow root-fault
  gate (`rootserver/root-task.*fault|Unhandled`) = 0; no new panics; VMFault band
  (~18–22); clean POWEROFF/park.
- `LC_ALL=C grep -a` the serial. `ps -C qemu-system-x86_64 --no-headers` (never `pkill`
  the operator QEMU → report BLOCKED).

## Risks (flag for the 5-critic adversarial review)

1. **`seL4_CNode_Revoke` resets the untyped `freeIndex`** when the last child is deleted —
   the load-bearing premise. A throwaway smoke-test (alloc N objects from one arena untyped,
   revoke, re-alloc N again, in a loop) validates it BEFORE wiring the whole spawn path.
2. **cslot budget:** orch's CNode is **17-bit (131072 slots)** (`bootstrap.c:176/180`, "was
   14"). `SOTBOX_ARENA_CSLOTS(768) × SOTBOX_ARENA_COUNT(2) = 1536` cslots ≈ 1.2% — fits
   trivially; no CNode enlargement needed. (Only the single primary is arena-backed at a
   time; pool of 2 = 1 active + 1 spare.)
3. **untyped budget:** reserving arena untypeds shrinks the main allocman pool — confirm
   orch's long-lived footprint (sentinel/procd/network/trace/compositor/honey/TPM) still
   boots clean. Pick arena untypeds that don't starve the allocman.
4. **`orch_parent_new_pages` arena-routing:** if the client-vspace bookkeeping stays on the
   global vka, it leaks (not revoked). Must route to the active arena vka.
5. **Revoke side-effects on orch (RESOLVED by the corrected scope):** the original draft
   routed `orch_parent_new_pages` through the arena, which would make revoke delete orch's
   OWN PML4 bookkeeping intermediates (shared across spawns via the monotonic bump) + the
   28 MiB staging region — corrupting orch. The corrected design does NOT arena-route
   `orch_parent_*`; those stay on `orch_vka()`, so revoke touches ONLY the client's own
   objects (mapped in the CLIENT vspace, never in orch's PML4). orch's bump-range bookkeeping
   + staging are never revoked (they leak, per the residual above). The implementer must
   confirm no arena-backed object is mapped into orch's PML4 (only into the client vspace).
6. **Arena exhaustion mid-spawn:** if a sotbox's footprint exceeds `SOTBOX_ARENA_CSLOTS` or
   the arena untyped size, the spawn fails gracefully (`-ENOMEM` from the arena vka →
   `sotbox_init` returns -1, no abort). Size the defaults with headroom; log on exhaustion.

## Closure

Single work-branch → super-PR squashed to main → tag **`v0.69.0-pillar2-arena-revoke`** →
prune. Update memory: `project_pillar2_runtime` (P2a SHIPPED via arena+revoke; fork-child +
lazy-mmap + 10k-scale follow-ups), `project_v1_0_manifesto` (Pillar 2 bump), `MEMORY.md`.
