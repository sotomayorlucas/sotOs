# ADR-007 · Path D · Sibling-Spawn Pattern for Native Helper Processes

## Date
2026-05-22

## Status
Accepted · landed in commit 5a0bac0 (sotOs-sentinel as orch sibling)

## Context

libsel4allocman's non-root code paths have multiple interlocking bugs (≥3 identified during the A1-Robust dedicated session · ADR-NONE-FILED in `src/orch/bootstrap.c` header comment).  Specifically:
- Bug #1 (partial fix in local `external/seL4_libs`): _add_page in virtual_pool.c frees paging-structure cspace slots while kernel keeps caps live → bitmap/kernel desync → seL4_FailedLookup on subsequent retypes.
- Bug #2 (fixed in local `external/seL4_libs`, commit 2c7efb0 in that sub-repo): use-after-zero · _add_page's memset(vaddr, 0, PAGE_SIZE_4K) wipes utspace_split_node metadata that K-R malloc just carved from the same page.
- Bug #3 (uninvestigated): another cspace_free path that mistakenly returns a live-cap slot to the bitmap.

The practical impact: orch's allocman pool can't grow dynamically via bootstrap_configure_virtual_pool, so it's bounded by a static BSS array (currently 512 KiB).  Adding native helper processes that orch self-spawns (e.g. A3-Phase-B sentinel) exhausts the pool before subsequent Linux sotbox spawns complete.

## Decision

Native helper processes (sentinel, future compositor, sotnet-driver, shadow-STO, etc.) are spawned by **root** as **siblings of orch**, not by orch as children.  Root has its own (separately-budgeted) pool/CNode allocations from kernel boot · these are sized via `KernelRootCNodeSizeBits` in `settings.cmake` and easy to grow.

Cap delegation between siblings uses the existing BOOTSTRAP message mechanism: root mints EPs into both sibling CSpaces, includes the slot IDs in `orch_bootstrap_info_t` fields.

## Path D template (step-by-step)

For each new sibling process:

1. **Add EP slot fields** to `include/orch/proto.h::orch_bootstrap_info_t` at the END of the struct.  Example from commit 5a0bac0:
   ```c
   uint64_t sentinel_event_ep_slot;
   ```

2. **Add binary to root's CPIO** (`src/root/CMakeLists.txt`) · NOT orch's CPIO.

3. **In `src/root/main.c`**:
   a. Two-phase spawn · `sel4utils_configure_process_custom` for the sibling BEFORE orch (otherwise orch's 14-bit CNode depletes root's allocman pool first).
   b. Allocate the EPs that connect the siblings via `vka_alloc_endpoint`.
   c. `sel4utils_copy_cap_to_process` / `sel4utils_mint_cap_to_process` into BOTH siblings' CSpaces with appropriate badges (use a unique BADGE_* constant in the 0xA0NN range).
   d. Store the orch-side slots in the `bs.*_ep_slot` fields.
   e. AFTER orch is spawned (`sotos_spawn_orch`), `sel4utils_spawn_process_v` for the sibling with argv carrying the callback EP slot.

4. **In `src/orch/bootstrap.c::orch_bootstrap_init`**:
   a. Advance `free_start` past each new sibling EP slot (otherwise allocman hands them out as fresh slots, causing kernel cap conflicts).
   b. Capture the sibling EP via an accessor in `src/orch/sotbox_table.c` (`orch_set_*_ep` / `orch_get_*_ep`).

5. **In the sibling's `main.c`**:
   a. Read its receive EP from `SEL4UTILS_INITIAL_EP_SLOT` (standard sel4utils convention).
   b. Read the orch callback EP from `argv[1]` (parsed with `atol`).
   c. Main loop: `seL4_Recv` on receive EP, dispatch on label, optionally `seL4_Call` back to orch on the callback EP.

## Why this works when orch-self-spawn doesn't

- Root's pool is freshly-allocated at kernel boot · biggest single budget in the system.
- Orch's pool is delegated FROM root · always smaller and more constrained.
- root's CNode size (`KernelRootCNodeSizeBits`) is configurable via build settings · no library-patch work needed.
- Library bugs in libsel4allocman are in non-root code paths · root uses the root-path which works correctly.

## Consequences

- All future native helpers go through this pattern: A3-Phase-B sentinel ✓, future Wayland compositor, sotOs-net-driver, sotOs-net-phantom (sotNet-γ Phase 3 server), shadow STO server (L7-Phase-B).
- root/main.c grows as new siblings are added · acceptable cost · root is the natural process-lifecycle owner.
- orch's responsibility narrows to LUCAS + sotFS + STAR functor dispatch · cleaner separation of concerns.

## References

- Commit `5a0bac0` · feat(arch): Path D · root pre-spawns sentinel as sibling of orch (the original landing)
- Commit `d6aaaa9` · `src/orch/bootstrap.c` header comment documenting the libsel4allocman investigation
- ADR-005 · seL4 kernel patch for user-RSP save (prior pattern of patching external/ when justified)
- ADR-006 · libsel4allocman memset use-after-zero fix (local-only patch in external/seL4_libs)
