# Pillar 2 · P2a — Zero-Leak Sotbox Teardown Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use `- [ ]`.

**Goal:** On sotbox exit, reclaim ALL its seL4 resources (vspace frames, TCB, CNode, PML4, IPC-buffer frame, badged fault-EP cslot, and orch-owned per-sotbox shm pools) so the allocman pool + orch's parent-vspace bump return to baseline — the runtime survives unbounded spawn/exit churn.

**Architecture:** The reaped sotbox is NOT a `sel4utils_process_t` — it's built by `sotbox_init` with hand-rolled caps on `lucas_state_t` (`client_tcb`/`client_cnode`/`client_vspace`/`client_vspace_abs`/`fault_ep`). So teardown is a **manual reclaim**: at the single reap chokepoint (`fault_loop.c:111`), `sotbox_destroy(slot)` calls `vspace_tear_down(&st->client_vspace_abs, VSPACE_FREE)` (frees the bulk of frames + PTs the vspace_t tracks) then `vka_free_object` the four top-level caps + frees the fault-EP cslot, gated on a new `st->seL4_objects_owned` flag. Proven by a synchronous shell-side churn loop (M spawn+exit cycles, M chosen > the measured no-fix exhaustion point K).

**Tech Stack:** C on seL4 (vka object lifecycle + vspace_tear_down), orch fault/reap loop, sotshell command.

**Branch:** `p2a-zero-leak-teardown` (off `main` = v0.68.0; spec committed on it).

> **This plan was rewritten after a 5-critic adversarial review** that proved the original (retain `sel4utils_process_t` + `sel4utils_destroy_process`) targeted a spawn path the reaped sotbox never uses. The mechanism below is the corrected manual reclaim. Remaining genuinely-hard sub-questions (flagged inline, verify against code): the fork-shared-frame safety (B2), the parent-vspace-bump reclaim, and the `sel4utils_map_page_leaky` IPC-buffer PT residual.

---

## Operational constraints (every task)
- **Never `pkill` operator QEMU.** `just run-headless` SELF-pkills (`justfile:137 pkill -9 qemu-system-x86_64`) — do NOT use it for the gate. Task C2 adds a **no-pkill** headless target (`run-churn`). Always `ps -C qemu-system-x86_64 --no-headers` first; BLOCKED if any instance runs.
- **Regression-delta vs v0.68.0**, not exit-0: L13 commit + L14a capture (0x3c44f3e1) + L14b inject (0xbfc495ff) + TLS `handshake OK` still green; root-fault 0; VMFault band. `LC_ALL=C grep -a`. One call per boot/verify/commit.
- `*.bin` fixtures prebuilt (`just build` won't rebuild); the hello fixture `.bin` must be `git add -f`'d + bundled in orch's CPIO (B4).

---

## Verified ground truth (from the review — build on these)
- Reaped sotbox = `ORCH_OP_SPAWN → sotbox_init` (spawn.c:445) → `create_client_vspace` (lucas_l1.c:38) + `lucas_client_setup` (client_setup.c) → bare caps on `lucas_state_t` (state.h:149-155). NO `sel4utils_process_t` on any reaped path.
- Reap chokepoint = `fault_loop.c:111 sotbox_free_slot(slot)`, gated `result==1`, already frees `st->waiting_reply_cap` via `st->vka`.
- `g_slots[]` is populated ONLY by `sotbox_init` + `sotbox_fork` (the Path-D siblings never call `sotbox_alloc_slot` → never get a slot → never destroyed). Slot-0 primary (`g_primary_st`) reuse via `sotbox_reset_primary` runs strictly AFTER the inline fault loop returns (no race with the exit-time destroy).
- Churn is SYNCHRONOUS: `ORCH_OP_SPAWN` runs `sotbox_init` → inline `orch_fault_loop` (returns at `alive_count==0`) → reply. A shell-side loop of M SPAWN Calls fully serializes — each child reaps before the next spawn. **No `ORCH_OP_CHURN` needed.**
- `shm_pool`: `frames[]` = `vka_object_t`, `copies[]` = `seL4_CPtr` (via `vka_cspace_alloc_path`+`vka_cnode_copy`). Free a copy with make-path+`vka_cnode_delete`+`vka_cspace_free` (do NOT `vka_free_object` a copy — no untyped behind it). `ORCH_SHM_MAX_POOLS=4`.
- memfd close (handlers_fs.c:553-565) does NOT free the pool, then memsets the fd → pool id lost.
- `g_parent_vspace_bump` is NOT reset by `sotbox_reset_primary` (spawn.c:565-575); 128 MiB window (`ORCH_PARENT_VSPACE_LIMIT=0x28000000`); a LIFO rollback exists at spawn.c:378-380.
- hello fixture `.bin` is NOT in `ORCH_CHILD_BINS`.

---

## Phase A — manual reclaim at the reap chokepoint

### Task A1: ownership flag set at sotbox creation

**Files:** `src/lucas/state.h`; `src/orch/spawn.c` (`sotbox_init`); `src/orch/fork.c` (`sotbox_fork`).

- [ ] **Step 1:** `lucas_state_t` (state.h, near the cap fields ~149-155): add
```c
/* P2a · 1 = this sotbox owns reclaimable seL4 objects (set at the end of
 * sotbox_init / sotbox_fork, cleared by sotbox_destroy). Replaces the
 * unimplementable client_proc idea — the reaped sotbox is hand-built, not a
 * sel4utils_process_t. `forked` marks a child whose TEXT frames are cap-copies
 * of the live parent's and must NOT be freed as objects (B2). */
int seL4_objects_owned;
int forked;
```
- [ ] **Step 2:** At the END of a successful `sotbox_init` (spawn.c, after the caps + vspace are built and the child resumed), set `st->seL4_objects_owned = 1; st->forked = 0;`. At the end of a successful `sotbox_fork` (fork.c), set `st->seL4_objects_owned = 1; st->forked = 1;`. (The spawn-FAILURE paths return before this → flag stays 0 → `sotbox_destroy` is a no-op there.)
- [ ] **Step 3:** `just build`; commit `feat(p2a): seL4_objects_owned/forked ownership flags on lucas_state_t`.

### Task A2: `sotbox_destroy` — manual reclaim

**Files:** `src/orch/sotbox_table.{c,h}`; `src/orch/fault_loop.c`.

Reclaim order (per the review): vspace FIRST (unmaps + frees tracked frames/PTs), THEN the top-level caps, THEN the fault-EP cslot. Use `st->vka`. Guard every free on `cap != 0`.

- [ ] **Step 1:** `src/orch/sotbox_table.h`: `void sotbox_destroy(int slot);`.
- [ ] **Step 2:** `src/orch/sotbox_table.c`:
```c
#include <vspace/vspace.h>
#include <vka/object.h>
#include <vka/capops.h>
extern void lucas_free_owned_frames(lucas_state_t *st);   /* B1 */

void sotbox_destroy(int slot) {
    if (slot < 0 || slot >= SOTBOX_MAX_SLOTS) return;
    lucas_state_t *st = g_slots[slot];
    if (!st || !st->seL4_objects_owned) return;          /* no-op for siblings / failed spawns */
    vka_t *vka = st->vka;

    lucas_free_owned_frames(st);                          /* orch-owned shm pools never closed (B1) */

    /* 1 · the bulk: vspace_tear_down frees the frames + PT intermediates the
     * vspace_t tracks (ELF, stack, anon mmap, L13/L14 guest maps).
     * B2 · for a forked child the TEXT frames are cap-COPIES of the live parent;
     * VSPACE_FREE on those would free the parent's underlying objects → corrupt
     * the parent. A forked child must tear down WITHOUT freeing shared objects. */
    if (st->forked) {
        /* free only the child's own mappings/cslots, NOT shared frame objects.
         * IMPLEMENTER: verify vspace_tear_down's mode semantics — if VSPACE_FREE
         * frees cap-copied frames' objects it CANNOT be used for forked children;
         * use the non-freeing teardown (VSPACE_FREE_PAGES omitted) or unmap the
         * private regions only. Audit fork.c:183-185 share region. Prove no
         * parent corruption (a fork+exit smoke that then uses the parent). */
        vspace_tear_down(&st->client_vspace_abs, NULL /* do not free shared objects */);
    } else {
        vspace_tear_down(&st->client_vspace_abs, VSPACE_FREE);
    }

    /* 2 · top-level caps. Reconstruct vka_object_t {cptr,ut=0?,size_bits} — for
     * vka_free_object only cptr + size_bits matter on this allocman. */
    #define FREE_OBJ(cap, bits) do { if (cap) { vka_object_t o = { .cptr=(cap), .size_bits=(bits) }; vka_free_object(vka, &o); (cap)=0; } } while (0)
    FREE_OBJ(st->client_tcb,              seL4_TCBBits);
    FREE_OBJ(st->client_cnode,            /* root cnode size_bits used at sotbox_init */ CLIENT_CNODE_BITS);
    FREE_OBJ(st->client_ipc_buffer_frame, seL4_PageBits);
    FREE_OBJ(st->client_vspace /*PML4*/,  seL4_PML4Bits);
    #undef FREE_OBJ

    /* 3 · the badged fault-EP cslot (per-iteration leak otherwise). */
    if (st->fault_ep) {
        cspacepath_t p; vka_cspace_make_path(vka, st->fault_ep, &p);
        vka_cnode_delete(&p); vka_cspace_free(vka, st->fault_ep); st->fault_ep = 0;
    }

    st->seL4_objects_owned = 0;
    printf("[p2a] destroy slot=%d pid=%d · reclaimed\n", slot, st->fake_pid);
}
```
IMPLEMENTER must resolve from the code: the EXACT field names + `size_bits` for each cap (`client_ipc_buffer_frame` may be named differently — grep `sotbox_init`/`lucas_client_setup`/`create_client_vspace` for the actual cap fields + the cnode size and PML4 bits); whether `vka_free_object` with a hand-built `{cptr,size_bits}` correctly returns the untyped to this allocman (it does on the split allocman if the cap was vka_alloc'd — confirm). The `client_setup.c:120` IPC buffer is mapped via `sel4utils_map_page_leaky` → its PT intermediates are NOT tracked by the vspace_t (a small residual per spawn) — accept it and let the M>K churn gate prove it doesn't defeat reclaim, OR switch that map to a tracked one.

- [ ] **Step 3:** `src/orch/fault_loop.c` reap (~111), insert before `sotbox_free_slot`:
```c
            sotbox_destroy(slot);     /* P2a · reclaim the sotbox's seL4 objects */
            sotbox_free_slot(slot);
```
- [ ] **Step 4:** `just build`; commit `feat(p2a): sotbox_destroy manual reclaim (vspace_tear_down + vka_free the caps)`.

### Task A3: parent-vspace bump reclaim (the second leak)

**Files:** `src/orch/spawn.c` (the spawn staging + the `g_parent_vspace_bump` rollback at :378-380).

Even with perfect child reclaim, each spawn marches `g_parent_vspace_bump` forward through the 128 MiB parent window (orch's staging region for loading the child) — 200 spawns exhaust it independently. There is a LIFO rollback at spawn.c:378-380 (`g_parent_vspace_bump = base`).

- [ ] **Step 1:** Identify orch's per-spawn parent-side staging allocation (`orch_parent_new_pages` calls during `sotbox_init`/ELF-load) and free those parent frames + roll back `g_parent_vspace_bump` at spawn completion OR at `sotbox_destroy`. Mirror the existing rollback at spawn.c:378-380. (If the staging is reused/not-per-spawn, confirm + state the bump is bounded.) Add `[p2a] parent bump rolled back to 0x%lx` log.
- [ ] **Step 2:** `just build`; commit `feat(p2a): reclaim per-spawn parent-vspace staging + bump`.

---

## Phase B — orch-owned shm-pool reclaim (close-path + reap sweep)

### Task B1: `orch_shm_pool_free` (idempotent) + free on close + reap sweep

**Files:** `src/orch/shm_pool.{c,h}`; `src/lucas/handlers_fs.c` (`lucas_sys_close` memfd branch); `lucas_free_owned_frames`.

- [ ] **Step 1:** `orch_shm_pool_free(int id)` in `shm_pool.c` — **idempotent** (early-return on `!g_pools[id].used`); per frame: `vka_cspace_make_path`+`vka_cnode_delete`+`vka_cspace_free(vka, copies[i])` for the RO copy cslot (NOT `vka_free_object` — it's a copy), then `vka_free_object(&frames[i])` for the original; `memset(p,0,sizeof *p)` clears `used`. Declare in `.h`.
- [ ] **Step 2:** `lucas_sys_close` (handlers_fs.c:553-565), the memfd/VFS branch — BEFORE the `memset` of the fd slot: `if (e->is_memfd && e->shm_pool_id >= 0) { orch_shm_pool_free(e->shm_pool_id); e->shm_pool_id = -1; }`. (The normal wl_shm flow closes the fd while the mapping persists — this frees the pool then.)
- [ ] **Step 3:** `lucas_free_owned_frames(lucas_state_t *st)` (the reap sweep for NEVER-closed pools): walk fds `[0,LUCAS_MAX_FDS)`; `if (st->fds[fd].is_memfd && st->fds[fd].shm_pool_id >= 0) { orch_shm_pool_free(st->fds[fd].shm_pool_id); st->fds[fd].shm_pool_id = -1; }`. Idempotent + the close-path already freed most. Honey pool (`g_honey`) is separate (fd carries `wl_capture_obj_id`, not `shm_pool_id`) → untouched. ORDER: `sotbox_destroy` calls this BEFORE `vspace_tear_down` is fine for the ORIGINAL frames (orch-owned, mapped into the guest); the guest's MAPPING is torn by vspace_tear_down after — freeing the orch object first then unmapping the guest's (now dangling) PTE is acceptable on this kernel since vspace_tear_down only unmaps. (If the implementer finds unmap-after-free asserts, reorder: vspace_tear_down first, then the sweep — but then the sweep can't run inside sotbox_destroy before tear_down; in that case move the sweep after tear_down in sotbox_destroy.) RESOLVE the safe order empirically with the churn+mmap smoke.
- [ ] **Step 4:** `just build`; commit `feat(p2a): orch_shm_pool_free + free-on-close + reap sweep`.

> The base churn fixture (hello) does NOT mmap → B1 is correctness for a mmap'ing sotbox, not gate-critical for the spawn-reclaim churn. (Optional follow-up: a mmap-churn fixture to gate B1.)

---

## Phase C — the churn gate (synchronous shell-side loop)

### Task C0: measure the no-fix exhaustion point K (on a throwaway build)

- [ ] **Step 1 (controller):** before wiring M, run an UNCAPPED/large churn on the CURRENT code (no teardown) to find K = the iteration where spawn first returns ENOMEM (label/rc!=0). Boot a temporary churn-of-1000; grep the last `[churn] iter` before failure. Set **M ≥ 2×K** (likely 500-1000). If K already > the intended M, the gate proves nothing — M must exceed K. Record K in the plan/commit message.

### Task C1: `cmd_churn` + bundle the hello fixture

**Files:** `src/sotshell/main.c`; `src/orch/CMakeLists.txt`; the hello fixture target.

- [ ] **Step 1:** Add the hello fixture `.bin` to `ORCH_CHILD_BINS` AND the MakeCPIO `DEPENDS` (src/orch/CMakeLists.txt), like `WL_SHM_BIN`. Confirm its committed `.bin` path + `git add -f`. Its CPIO basename is **`hello-linux.bin`** (NOT "lucas_hello").
- [ ] **Step 2:** `cmd_churn` in `src/sotshell/main.c` — a SHELL-SIDE loop (the spawn is synchronous, so this serializes): for `i in 0..M`, send `ORCH_OP_SPAWN` with `binname="hello-linux.bin"`, check the reply label; log `[churn] iter %d/M spawn=%s` (OK/rc); on rc!=0 log `[churn] FAIL at iter %d · rc=%d (leak)` and stop; on completion `[churn] M/M spawn OK · pool stable`. Also log a load-source assertion the first iteration (`[spawn] load hello-linux.bin · source=cpio`).
- [ ] **Step 3:** watermark proxy — log a free-pool proxy before iter 0 and after iter M IF a trivial accessor exists (remaining-untyped / free-cslot count); the M/M is the hard assert; the watermark makes it mean "returned to baseline". Use the cheapest existing proxy; do NOT add a heavy allocman accessor.
- [ ] **Step 4:** add `"churn"` to `demo_commands[]` (after the wayland/regression fixtures). `just build`; commit `feat(p2a): churn command (M-iter spawn+exit) + bundle hello-linux.bin in CPIO`.

### Task C2: no-pkill headless boot target

**Files:** `justfile`.

- [ ] **Step 1:** Add `run-churn` — a clone of `run-headless` MINUS the `pkill -9 qemu-system-x86_64` line (the operator-QEMU hazard), with a longer default timeout (the M-iter churn needs headroom). Commit `feat(p2a): run-churn — no-pkill headless boot for the churn gate`.

---

## Task D: boot gate (controller — verify, NO commit)

- [ ] **Step 1:** `ps -C qemu-system-x86_64 --no-headers` → BLOCKED if running (do NOT proceed; never kill it). Boot `just run-churn <timeout> /tmp/p2a-d.log`.
- [ ] **Step 2 (separate call):**
```bash
echo "churn:"; LC_ALL=C grep -aE "\[churn\]" /tmp/p2a-d.log | tail -4
echo "load source:"; LC_ALL=C grep -a "load hello-linux.bin" /tmp/p2a-d.log | head -1
echo "p2a destroy count:"; LC_ALL=C grep -ac "\[p2a\] destroy" /tmp/p2a-d.log
echo "regression — L13/L14a/L14b/TLS:"; LC_ALL=C grep -aE "wl-compositor] commit|wl-evil] captured|wl-evil] input|handshake OK" /tmp/p2a-d.log
echo "root-fault (empty):"; LC_ALL=C grep -aE "rootserver/root-task.*fault|Unhandled" /tmp/p2a-d.log || echo "(clean)"
echo "panics:"; LC_ALL=C grep -aE "Fatal|panic|PANIC|cap fault" /tmp/p2a-d.log | grep -avE "FAULT VMFault" | head || echo "(none)"
```
Expected: `[churn] M/M spawn OK` (M > K — immortality; without P2a it FAILs at iter K); `[p2a] destroy` fired ~M times; the regression markers (L13 commit + L14a 0x3c44f3e1 + L14b 0xbfc495ff + TLS) all present; root-fault gate empty; no new panics. (If the watermark proxy is logged, before≈after.)

---

## Final review
Dispatch a reviewer over `git diff main...p2a-zero-leak-teardown`: the `vka_free_object` size_bits per cap (wrong bits = corruption); the forked-child non-freeing teardown (B2 — no parent corruption); `vspace_tear_down` mode correctness; the close-path + reap-sweep idempotency (no double-free); the parent-bump reclaim; that siblings/primary aren't destroyed; M > the measured K.

## Closure (super-PR + tag — needs operator go-ahead)
`p2a-zero-leak-teardown` → `release/v0.69.0-pillar2-zero-leak` off `origin/main` → squash → PR → squash-merge → tag **`v0.69.0-pillar2-zero-leak`** → prune. Memory: new `project_pillar2_runtime.md` (P2a done, P2b next), `project_v1_0_manifesto.md`, `MEMORY.md`.

---

## Self-review (against the spec + the review)
- Manual reclaim (NOT destroy_process) of the hand-built sotbox caps → A2 (B1-blocker fix). ✓
- Single reap chokepoint, gated on `seL4_objects_owned`; siblings/primary/failed-spawns no-op → A1/A2. ✓
- Fork-shared-frame safety (no parent corruption) → A2 `forked` branch (B2 fix, flagged for implementer audit). ✓
- Parent-vspace bump reclaim (the second leak) → A3 (SF fix). ✓
- orch shm-pool reclaim via free-on-close + reap sweep, idempotent → B1 (B3 fix). ✓
- Synchronous shell-side churn (no ORCH_OP_CHURN) + hello bundled in CPIO + binname hello-linux.bin → C1 (B4 fix + downgrade). ✓
- Measure K, set M>K → C0 (SF fix — makes the gate meaningful). ✓
- No-pkill boot for the gate → C2 (SF fix — operator-QEMU safety). ✓
- **Placeholder honesty:** A2/B1/C carry concrete code; the genuinely-uncertain seL4 specifics (exact cap size_bits, vspace_tear_down fork-mode semantics, the leaky-IPC-PT residual, parent-staging reclaim point) are flagged as "IMPLEMENTER resolves against the code + the churn/fork smoke proves it" — real unknowns the review surfaced, not vague TODOs.
