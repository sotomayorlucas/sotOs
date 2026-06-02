# Pillar 2 · P2b — Anti-DoS Fork-Bomb Containment (Freeze + Arm-Kill) · Design

**Date:** 2026-06-02
**Branch:** `p2b-antidos-forkbomb` (off `main` = v0.69.0)
**Manifesto:** Pillar 2 · "seL4 scheduler + the orch loop blinded against internal exhaustion (a fork-bomb inside a sotbox); discard/freeze hostile threads without degrading the ~6.7k-cycle hot path of other cells."
**Status:** approved design → ready for implementation plan
**Builds on:** P2a (v0.69.0-pillar2-arena-revoke) — each sotbox's objects live in a dedicated arena untyped reclaimed via `seL4_CNode_Revoke` at reap. "Kill a hostile cell" = revoke its arena.

---

## Goal

A sotbox that forks/clones abusively (a fork-bomb) must NOT exhaust orch's internal
resources nor degrade the syscall hot path of other cells. orch detects the abuse, freezes
the offending cell (and its fork subtree) so it stops consuming CPU and stops forking, and
reclaims it (arm-kill → arena revoke). Closing the arc: fork children become arena-backed
(eliminating the bounded ≤7 global-allocman leak P2a left), and `sotbox_arena_revoke`
becomes uniformly correct for any cap living in an arena cslot range.

## Background — the current fork path + the gaps

- `lucas_sys_fork`/`lucas_sys_clone` (handlers_proc.c:466/474) → `sotbox_fork` (fork.c).
- `sotbox_fork` allocates the child in `child_storage[SOTBOX_MAX_SLOTS-1=7]` (fork.c:197); 8th
  concurrent child → `-EAGAIN` (fork.c:256). NO rate-limit, NO abuse detection.
- **Gap 1 — no detection:** orch never recognizes a fork-bomb; the cell can spin on
  `fork()→EAGAIN` indefinitely (each is a syscall orch services cooperatively).
- **Gap 2 — fork children leak:** they use `orch_vka()` (global allocman), NOT an arena, so
  their seL4 objects are never reclaimed (P2a's documented B2 residual, bounded ≤7).
- **Gap 3 — `child_storage_used[]` slot leak:** set true at fork (fork.c:251), freed in
  `sotbox_fork`'s OWN error paths, but NEVER on a successful child's later reap (the reap path
  in fault_loop.c has no `local_idx`). After 7 lifetime forks, every fork → `-EAGAIN` forever.
- `seL4_TCB_Suspend` is an established primitive (handlers_proc.c:111, fault_loop.c:502);
  `threads_suspend_all(st)` (threading.c:480) suspends a sotbox's clone-threads.
- Fork records the parent: `orch_procd_fork(parent_slot, ...)` (fork.c:60). Child TCB =
  `child->client_tcb`. Shared parent TEXT/RODATA is RO cap-copied via `share_region_ro`
  (fork.c:140, called at :342 for `0x400000..0x600000`).

## Design

### 1. Detection — per-sotbox fork/clone attempt quota (deterministic, O(1))

`lucas_state_t` gains `uint32_t fork_attempts;`. At the TOP of `lucas_sys_fork` AND
`lucas_sys_clone` (handlers_proc.c), before delegating to `sotbox_fork`:
`if (++st->fork_attempts > SOTBOX_FORK_QUOTA) return lucas_antidos_freeze(st);`
- `#define SOTBOX_FORK_QUOTA 16` — counts ATTEMPTS (success OR `-EAGAIN`), so it catches both
  the ~7 real forks and the subsequent EAGAIN-spin. A legit program forking a few children
  never reaches 16; a tight fork loop hits it in 16 syscalls.
- Per-sotbox counter → an exponential bomb (children that also fork) freezes each forking
  cell independently; the global `child_storage[7]` already bounds total concurrent children.

### 2. Response — freeze + arm-kill (`lucas_antidos_freeze`)

A new `lucas_antidos_freeze(lucas_state_t *st)` (in a new `src/lucas/antidos.c`):
1. **Promote to Tier-2 hostile:** `lucas_set_tier(st, 2)` (existing sentinel mechanism).
2. **Freeze:** `seL4_TCB_Suspend(st->client_tcb)` + `threads_suspend_all(st)` → the cell's
   threads stop running (no CPU, no more forks). Also suspend its fork children's TCBs
   (sweep slots with `parent_slot == st->slot_index`).
3. **Arm-kill (doom + reclaim):** set `st->doomed = 1` on the cell + its descendant children
   (via `parent_slot` linkage). The faulting parent is converted to the exit/reap path
   (return the "client exited" result code so the fault-loop `result==1` branch reaps it →
   `sotbox_destroy` → `sotbox_arena_revoke`). Each doomed child slot is reaped by a
   doomed-sweep in the fault loop (→ `sotbox_destroy` → revoke its arena). DENY the
   triggering fork (no child created).
4. **Observability:** `trace_emit` a ring-only `SG_EV_FORKBOMB_FROZEN` (kind > 12) +
   `printf("[p2b] fork-bomb frozen pid=%d attempts=%u · subtree reaped\n", ...)`.

`lucas_antidos_freeze` returns the exit-path sentinel (the value the fork handler returns so
the fault loop treats the parent as exited — match the existing exit_group return convention;
the plan pins the exact code).

### 3. Fork children become arena-backed (closes Gap 2)

`sotbox_fork`: after allocating the child slot, `child->arena = sotbox_arena_acquire();`
(fail the fork with `-EAGAIN` + release the slot if the pool is empty) and
`child->vka = &child->arena->vka` — REPLACING the `orch_vka()` inheritance the P2a fork-fix
installed (`child->arena = NULL; child->vka = orch_vka();`). The child's OWN objects (PML4,
TCB, `copy_page` DATA/STACK frames, page-table intermediates) now come from its arena and
are revoked at reap.

### 4. Uniform `sotbox_arena_revoke` delete-sweep (the simplification)

A fork child RO-cap-copies the parent's TEXT frames (`share_region_ro`) into its OWN arena
cslots — but those copies derive from the PARENT's frames, so they are NOT children of the
child's arena untyped → `seL4_CNode_Revoke(child.ut)` does not delete them. Rather than track
each shared-copy cslot, generalize `sotbox_arena_revoke`:
```c
void sotbox_arena_revoke(sotbox_arena_t *a) {
    cspacepath_t p; vka_cspace_make_path(orch_vka(), a->ut, &p);
    int e = seL4_CNode_Revoke(p.root, p.capPtr, p.capDepth);   /* own objects + reset freeIndex */
    if (e != seL4_NoError) { printf("[arena] FATAL revoke ut=%lu err=%d\n", ...); return; }
    /* sweep: delete any FOREIGN cap left in the cslot range — badged-EP mints, kernel reply
     * caps, fork shared-TEXT cap-copies (none are arena-untyped children). Delete on an
     * already-empty slot is a harmless no-op. */
    for (seL4_Word i = 0; i < a->cslot_bump; ++i) {
        cspacepath_t cp; vka_cspace_make_path(orch_vka(), a->cslot_base + i, &cp);
        seL4_CNode_Delete(cp.root, cp.capPtr, cp.capDepth);
    }
    a->cslot_bump = 0; a->in_use = false;
}
```
This handles primary (badged EP) + fork children (shared copies) + parked reply caps
UNIFORMLY. It makes P2a's explicit pre-revoke `seL4_CNode_Delete` of `st->fault_ep` (in
`sotbox_destroy`) and the reply-cap delete (fault_loop.c) REDUNDANT — keep them (harmless,
explicit) or drop them (the plan decides; dropping simplifies). Cost: ≤`cslot_bump` cheap
no-op deletes per revoke — negligible for the gate.

### 5. `sotbox_destroy` handles forked children (closes Gap 2 reclaim)

Remove the `if (st->forked || !st->arena) ... SKIP` early-return: a forked child now HAS an
arena, so it is reclaimed like any sotbox (sweep + revoke). The guard becomes
`if (!st->seL4_objects_owned || !st->arena) return;` (still skips truly arena-less states).

### 6. `child_storage_used[]` freed on reap (closes Gap 3)

`lucas_state_t` gains `int child_storage_idx;` (init -1). `sotbox_fork` sets
`child->child_storage_idx = local_idx;` (fork.c ~260). A new `void sotbox_fork_release_storage(lucas_state_t *st)`
(fork.c) does `if (st->child_storage_idx >= 0) { child_storage_used[st->child_storage_idx] = false; st->child_storage_idx = -1; }`.
The fault-loop reap path calls it (after `sotbox_free_slot`). Now legit fork workloads + the
arm-killed subtree free their `child_storage` slots.

### 7. Arena pool 2 → SOTBOX_MAX_SLOTS (8)

P2a reserved 2 arenas (single primary). Now every fork child needs one → up to 7 children +
1 primary = 8 concurrent. `SOTBOX_ARENA_COUNT = SOTBOX_MAX_SLOTS` (8). Budget: 8 × 768 = 6144
cslots ⊂ 131072 (17-bit CNode) ✓. The bootstrap selection reserves the 8 SMALLEST non-device
untypeds ≥ `SOTBOX_ARENA_MIN_BITS` (23); the B-equivalent boot-gate validates the allocman is
not starved of large blocks (the observed delegation was `[dev20, 25,26,27,28,29,29,28,27,26]`
→ reserving 8 leaves the largest 29 for the allocman; confirm orch's long-lived boot stays
green). If starvation shows, lower `SOTBOX_FORK_QUOTA` so the bomb freezes before 7 children
(fewer peak arenas), or reduce the pool.

## Components / files

- **Create `src/lucas/antidos.{c,h}`** — `lucas_antidos_freeze(st)` (Tier-2 + suspend subtree
  + doom + deny + trace). One responsibility: the fork-bomb response.
- **Create `src/test/fork_bomb/`** (+ prebuilt `fork_bomb.bin`, `git add -f`) — a fixture that
  `fork()`s in a tight loop forever; the gate fixture.
- **Modify `src/lucas/state.h`** — `fork_attempts`, `doomed`, `parent_slot`, `child_storage_idx`.
- **Modify `src/lucas/handlers_proc.c`** — the quota check at the top of `lucas_sys_fork`/`clone`.
- **Modify `src/orch/fork.c`** — child arena acquire (replace the orch_vka inheritance),
  `child->parent_slot`/`child_storage_idx`, `sotbox_fork_release_storage`.
- **Modify `src/orch/arena.c`** — the uniform delete-sweep in `sotbox_arena_revoke`.
- **Modify `src/orch/bootstrap.c`** — `SOTBOX_ARENA_COUNT` 2 → 8.
- **Modify `src/orch/sotbox_table.c`** — `sotbox_destroy` handles forked children.
- **Modify `src/orch/fault_loop.c`** — call `sotbox_fork_release_storage` in the reap path;
  the doomed-child sweep.
- **Modify `src/lucas/sottrace`/trace.h** — `SG_EV_FORKBOMB_FROZEN` kind + emitter.
- **Modify `src/sotshell/main.c`** — run `fork-bomb` in `demo_commands[]` (before churn) +
  a short post-bomb `churn` (M=8) to prove the runtime survived.

## Verification — the gate

`fork_bomb.bin` is auto-run (demo_commands, before the post-bomb churn). Boot gate (controller,
one boot, regression-delta vs v0.69.0):
- `[p2b] fork-bomb frozen pid=N attempts=...` appears; the bomb does NOT run away (orch does
  not exhaust; no `Insufficient memory`/abort).
- `[arena] revoke ut=... reclaimed` for the bomb's parent + children (subtree reclaimed); no
  `[arena] FATAL`; `acquire FAILED` count 0 after the bomb (pool recovered).
- **Runtime survived:** the post-bomb `churn` M=8 → `[churn] 8/8 spawn OK` (the arena pool is
  healthy after the bomb), and the demo fixtures AFTER the bomb still run.
- **Hot-path intact:** regression markers green — TLS `self-handshake OK suite=0xc02f` +
  `app-data OK`, honey `0x3c44f3e1`, L14b `0xbfc495ff`; root-fault 0; clean POWEROFF.
- `ps -C qemu-system-x86_64 --no-headers` (never pkill the operator QEMU → BLOCKED);
  `LC_ALL=C grep -a` the serial.

## Risks (flag for the 5-critic adversarial review)

1. **Reaping the parent mid-fork-syscall:** the parent is parked inside the fork handler when
   it trips the quota; converting it to the exit/reap path must not leave a dangling reply cap
   or corrupt the fault-loop state. Verify the exact return convention `lucas_sys_exit_group`
   uses and mirror it.
2. **Subtree identification:** `parent_slot` linkage on `lucas_state` — verify it exists or
   add it in `sotbox_fork`; confirm the doomed-sweep finds all descendants (one generation is
   enough for the gate; deeper recursion only matters for nested bombs, which self-freeze).
3. **`seL4_TCB_Suspend` on the current faulting cell:** suspending the cell orch is actively
   servicing, then reaping it — confirm orch never resumes/replies to a suspended-then-doomed
   TCB.
4. **Arena budget (8 reserved):** confirm the allocman is not starved (the B-gate boot). If
   `arena_n < 8`, the WARNING fires and fewer arenas exist → a deep bomb could exhaust the
   pool; the freeze-before-7 (quota) mitigates.
5. **delete-sweep vs revoke ordering:** the sweep runs AFTER `seL4_CNode_Revoke`; deleting an
   already-empty (revoked) slot must be a safe no-op (verify `seL4_CNode_Delete` on an empty
   slot returns an ignorable error, not a fault).
6. **`fork_bomb.bin` must be a real static ELF** that forks in a loop (prebuilt + `git add -f`;
   `just build` won't rebuild it — mirror how `hello-linux.bin` is bundled).

## Scope (out — separate arcs, real reasons)

- **Pure-CPU-spin DoS** (a thread spinning with no syscall): the obvious fix (client priority
  below orch) breaks orch's cooperative busy-poll (`seL4_Yield` only rotates same-priority;
  lower-priority clients would starve; orch cannot block-wait because it must poll inbound
  TCP). Needs orch's idle-wait rearchitected (or MCS budgets — disabled). The P2b freeze DOES
  neutralize a spin in an ALREADY-hostile cell; only detecting a silent spinner is open.
- **Network-flood DoS** (inbound connection storms): a different subsystem (sotnet/sottrace).
- **Memory-bomb** (mmap/brk flooding): already contained by P2a — each cell's mmap/brk frames
  are arena-capped, so it cannot OOM orch. (Lazy-mmap-flood via the global vka = P2a's
  lazy-mmap follow-up.)

## Closure

Single work-branch → super-PR squashed to main → tag **`v0.70.0-pillar2-antidos`** → prune.
Update memory: `project_pillar2_runtime` (P2b done; CPU-spin/network-flood follow-ups),
`project_v1_0_manifesto` (Pillar 2 bump), `MEMORY.md`.
