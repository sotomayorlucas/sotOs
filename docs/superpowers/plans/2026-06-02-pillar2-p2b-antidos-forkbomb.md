# Pillar 2 · P2b — Anti-DoS Fork-Bomb Containment · Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A sotbox that forks/clones abusively is detected (per-cell attempt quota), frozen (Tier-2 + `seL4_TCB_Suspend` of its subtree) and arm-killed (doom → exit-path reap → arena revoke), so it never exhausts orch nor degrades other cells' hot path — while folding in fork-child arena-backing (closes P2a's ≤7 leak) via a uniform arena delete-sweep.

**Architecture:** Quota check at the top of `lucas_sys_fork`/`clone` → `lucas_antidos_freeze` (new `src/lucas/antidos.c`) suspends the subtree, dooms the children, traces, and tail-calls `lucas_sys_exit_group` to reap the parent through the existing exit path; the fault loop sweeps doomed children. Fork children now acquire their own arena; `sotbox_arena_revoke` gains a post-revoke `seL4_CNode_Delete` sweep that uniformly reclaims foreign caps (badged-EP mints, reply caps, fork shared-TEXT copies). Arena pool 2→8.

**Tech Stack:** C, seL4 (`seL4_TCB_Suspend`, `seL4_CNode_Revoke`/`Delete`), the P2a arena module, sottrace ring, the `cmd_churn`/`run-churn` harness.

**Branch:** `p2b-antidos-forkbomb` off `main` = v0.69.0 (`3a2fa5b`).

**Spec:** `docs/superpowers/specs/2026-06-02-pillar2-p2b-antidos-forkbomb-design.md`

**Verification model:** bare-metal seL4 — NO unit harness. "Tests" are CONTROLLER boot-gates judged by **regression-delta vs v0.69.0** (per `project_sandbox_smoke_baseline`), not exit-0. Implementer subagents edit + `just build` + commit; the CONTROLLER runs every boot.

**CAVEATS (every boot/commit):** NEVER `pkill` the operator QEMU (holds the sotfs.img lock → `ps -C qemu-system-x86_64 --no-headers`; if running, report BLOCKED). `run-churn` omits the pkill. Judge by regression-delta. `LC_ALL=C grep -a` the serial. ONE call per boot/verify/commit. `*.bin` fixtures prebuilt + `git add -f` (`just build` won't rebuild them).

**Verified anchors (from source):**
- `lucas_sys_exit_group` (handlers_proc.c:54) sets `st->exited=1; st->exit_code=code;` → `lucas_handle_one_fault` returns 1 when `st->exited` (**src/lucas/fault_loop.c:458**) → `orch_fault_loop` reap path (`result==1`, **src/orch/fault_loop.c:120-121** `sotbox_destroy(slot); sotbox_free_slot(slot);`). So **reaping = set exited via `lucas_sys_exit_group`**. (Two distinct fault_loop.c files — Task C Step 4's insert is in **src/orch/fault_loop.c**.)
- `lucas_set_tier(st, tier)` is declared in **include/lucas/functor.h:53**, defined functor.c:52 (sentinel.c only CALLS it).
- `lucas_sys_fork` (handlers_proc.c:466), `lucas_sys_clone` (handlers_proc.c:474) → `sotbox_fork` (fork.c).
- `sotbox_fork`: `child_storage[SOTBOX_MAX_SLOTS-1]` (fork.c:197), `child_storage_used[local_idx]=true` (:251), the P2a fork-isolation lines `child->arena=NULL; child->vka=orch_vka();` (added after `*child=*parent;` at :261), `share_region_ro` (:140, called :342), `orch_procd_fork(parent_slot,...)` (:60).
- `lucas_threads_suspend_all(lucas_state_t *st)` (threading.c:447). `lucas_set_tier(st, tier)` (sentinel.c). `sotbox_get_slot(int)` (sotbox_table.c).
- `sotbox_arena_revoke` (arena.c). `sotbox_destroy` forked-skip (sotbox_table.c). `SOTBOX_ARENA_COUNT 2` (bootstrap.c, Task B of the P2a plan). `SOTBOX_MAX_SLOTS 8` (include/orch/sotbox.h).
- sottrace kinds: `include/sottrace/trace.h`; PERSONA_SERVED=19/HONEY_SCREENSHOT=20/INPUT_INJECT=21 taken → **FORKBOMB_FROZEN=22**. `cmd_churn` + `CHURN_M=250` (sotshell/main.c:1960); `demo_commands[]` (:3870) has `"churn"` (:3934).
- Fixture bundling: `LUCAS_FORK_TEST_BIN`/`LUCAS_HELLO_BIN` in `src/orch/CMakeLists.txt` (`ORCH_CHILD_BINS` :10/60 + `MakeCPIO` :80). The existing fork fixture `procd_fork_test` (`src/test/`) is the build model.

---

## File Structure

- **Create `src/lucas/antidos.h` + `src/lucas/antidos.c`** — `lucas_antidos_freeze(st)`: the fork-bomb response (Tier-2 + suspend subtree + doom + trace + exit-path reap). One responsibility.
- **Create `src/test/fork_bomb/`** (+ prebuilt `fork_bomb.bin`, committed `-f`) — a freestanding static ELF that raw-`fork()`s in a loop. The gate fixture.
- **Modify `src/lucas/state.h`** — `fork_attempts`, `doomed`, `parent_slot`, `child_storage_idx`.
- **Modify `src/orch/arena.c`** — uniform delete-sweep in `sotbox_arena_revoke`.
- **Modify `src/orch/bootstrap.c`** — `SOTBOX_ARENA_COUNT` 2 → `SOTBOX_MAX_SLOTS`.
- **Modify `src/orch/fork.c`** — child arena acquire, `parent_slot`/`child_storage_idx`, `sotbox_fork_release_storage`.
- **Modify `src/orch/sotbox_table.c`** — `sotbox_destroy` handles forked children.
- **Modify `src/orch/fault_loop.c`** — `sotbox_fork_release_storage` in reap + the doomed-child sweep.
- **Modify `src/lucas/handlers_proc.c`** — the quota check in `lucas_sys_fork`/`clone`.
- **Modify `include/sotguard/event.h`** — `SG_EV_FORKBOMB_FROZEN = 22` (the enum lives HERE, not trace.h).
- **Modify `include/sottrace/trace.h`** — `trace_emit_forkbomb_frozen(int slot, uint32_t, uint32_t)` PROTOTYPE.
- **Modify `src/sottrace/trace.c`** — the emitter DEFINITION (mirror `trace_emit_input_inject` ~:124).
- **Modify `src/lucas/CMakeLists.txt`** — add `antidos.c` to the `sotOs-lucas` STATIC lib (beside `handlers_proc.c`).
- **Modify `src/orch/CMakeLists.txt`** — bundle `fork_bomb.bin` in `ORCH_CHILD_BINS` (+ MakeCPIO DEPENDS).
- **Modify `src/sotshell/main.c`** — `"fork-bomb"` in `demo_commands[]` before `"churn"`.

---

## Task A: state.h fields

**Files:** Modify `src/lucas/state.h`

- [ ] **Step 1: Add the P2b fields to `struct lucas_state`**

After the existing `seL4_objects_owned`/`forked`/`arena` P2a fields, add:
```c
    /* P2b · anti-DoS fork-bomb containment. */
    uint32_t fork_attempts;     /* cumulative fork+clone calls (success OR -EAGAIN) */
    int      doomed;            /* 1 = flagged for teardown (frozen hostile cell/subtree) */
    int      parent_slot;       /* fork parent's slot_index; -1 for the primary / non-forked */
    int      child_storage_idx; /* fork.c child_storage[] index, or -1; freed on reap */
```
(Verify field types compile — `uint32_t` needs `<stdint.h>`, already included in state.h.)

- [ ] **Step 2: Initialize them**

In `sotbox_init` (spawn.c) — `g_primary_st` is memset at entry, so 0 is the default; explicitly set `st->parent_slot = -1; st->child_storage_idx = -1;` right after `st->slot_index = slot;` (so the primary's are -1, not 0 which is a valid slot). `fork_attempts`/`doomed` default 0 (memset) — fine.

- [ ] **Step 3: Build + commit**

```bash
just build
git add src/lucas/state.h src/orch/spawn.c
git commit -m "feat(p2b): lucas_state fields — fork_attempts/doomed/parent_slot/child_storage_idx

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```
Expected: clean build (fields unused yet is fine).

---

## Task B: uniform arena delete-sweep + pool 2→8

**Files:** Modify `src/orch/arena.c`, `src/orch/bootstrap.c`

- [ ] **Step 1: Add the post-revoke delete-sweep to `sotbox_arena_revoke`**

In `src/orch/arena.c`, replace the body of `sotbox_arena_revoke` with:
```c
void sotbox_arena_revoke(sotbox_arena_t *a)
{
    if (!a) return;
    cspacepath_t p;
    vka_cspace_make_path(orch_vka(), a->ut, &p);
    int e = seL4_CNode_Revoke(p.root, p.capPtr, p.capDepth);   /* delete untyped children + reset freeIndex */
    if (e != seL4_NoError) {
        printf("[arena] FATAL revoke ut=%lu FAILED err=%d · arena NOT returned to pool\n",
               (unsigned long)a->ut, e);
        return;   /* leave in_use=true so the corrupt arena is never re-acquired */
    }
    /* P2b · SWEEP the cslot range: delete any FOREIGN cap left behind — caps that are
     * NOT children of this untyped and so survive the Revoke: the badged-EP mint
     * (client_setup), parked kernel reply caps, and a fork child's shared-TEXT cap-copies
     * (share_region_ro). seL4_CNode_Delete on an already-empty (revoked) slot is a harmless
     * no-op. This makes revoke uniformly correct for primary + forked sotboxes. */
    seL4_Word n = a->cslot_bump;
    for (seL4_Word i = 0; i < n; ++i) {
        cspacepath_t cp;
        vka_cspace_make_path(orch_vka(), a->cslot_base + i, &cp);
        seL4_CNode_Delete(cp.root, cp.capPtr, cp.capDepth);
    }
    a->cslot_bump = 0;
    a->in_use     = false;
    printf("[arena] revoke ut=%lu · reclaimed (+swept %lu cslots)\n",
           (unsigned long)a->ut, (unsigned long)n);
}
```

- [ ] **Step 2: Bump the arena pool 2 → SOTBOX_MAX_SLOTS**

In `src/orch/bootstrap.c`, change `#define SOTBOX_ARENA_COUNT  2` to `#define SOTBOX_ARENA_COUNT  SOTBOX_MAX_SLOTS`. (Each fork child now needs an arena → up to 7 children + 1 primary = 8 concurrent.)

- [ ] **Step 3: Build**

`just build` — expect clean.

- [ ] **Step 4: CONTROLLER boot-gate (budget — allocman not starved)**

Controller:
```bash
ps -C qemu-system-x86_64 --no-headers && echo BLOCKED || just run-churn 400 /tmp/p2b-b.log
LC_ALL=C grep -aE "P2a delegated|P2a arenas|arena pool ready|WARNING P2a" /tmp/p2b-b.log
LC_ALL=C grep -aE "root server abort|allocman.*failed|bootstrap_use_current_1level returned NULL" /tmp/p2b-b.log | head
LC_ALL=C grep -aE "0x3c44f3e1|self-handshake OK" /tmp/p2b-b.log | head
LC_ALL=C grep -aE "\[churn\]" /tmp/p2b-b.log | tail -2
```
Expected: `P2a arenas: 8/8 reserved` (or a logged WARNING if fewer untypeds qualify — the observed delegation `[dev20,25,26,27,28,29,29,28,27,26]` has 9 non-device ≥23, so 8 fit, leaving the largest 29 for the allocman); NO abort/allocman-failure (allocman not starved → regression + churn still green). If starved (abort/regression red), reduce `SOTBOX_ARENA_COUNT` (e.g. 6) and re-gate. Controller go/no-go.

- [ ] **Step 5: Commit**

```bash
git add src/orch/arena.c src/orch/bootstrap.c
git commit -m "feat(p2b): uniform arena delete-sweep + arena pool 2->8

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task C: fork-child arena-backing + child_storage fix + reclaim

**Files:** Modify `src/orch/fork.c`, `src/orch/sotbox_table.c`, `src/orch/fault_loop.c`

- [ ] **Step 1: fork child gets its own arena (replace the P2a orch_vka inheritance) — with error-path release + child->vka for shared copies**

Add `#include <orch/arena.h>` to the top of `src/orch/fork.c` (MANDATORY — `state.h` only forward-declares `struct sotbox_arena`; `sotbox_arena_acquire`/`&child->arena->vka` won't compile without it).

(1) The P2a lines at fork.c:267-268 (`child->arena = NULL; child->vka = orch_vka();`, right after `*child = *parent;`) — for now REPLACE them with just the per-child resets (the arena is acquired later, after the slot is known):
```c
    /* P2b · arena-backed fork child (closes P2a's B2 leak); acquired after slot alloc. */
    child->arena             = NULL;   /* set below, after sotbox_alloc_slot */
    child->fork_attempts     = 0;      /* do NOT inherit the parent's count (*child=*parent) */
    child->doomed            = 0;
    child->parent_slot       = parent->slot_index;
    child->child_storage_idx = local_idx;
```
(Leave `child->vka` as the inherited parent value for the moment; it is overwritten below before any allocation.)

(2) Acquire the child arena AFTER `child->display_pid = ...;` (fork.c:321, where `slot`/`local_idx` are valid) and BEFORE `create_client_vspace(child)` (fork.c:327):
```c
    /* P2b · the child's OWN objects (PML4/TCB/copy_page DATA+STACK frames + client-side
     * page-tables) come from a dedicated arena → revoked wholesale at reap. orch's
     * parent-vspace bookkeeping stays on orch_vka() (orch_parent_new_pages is NOT routed —
     * the P2a blocker-1/2 lesson). */
    child->arena = sotbox_arena_acquire();
    if (!child->arena) {
        printf("[fork] no free arena for child · pool exhausted\n");
        sotbox_free_slot(slot);
        child_storage_used[local_idx] = false;
        return -(int64_t)11;  /* -EAGAIN */
    }
    child->vka = &child->arena->vka;   /* overrides the inherited parent vka */
```

(3) **Release the arena on every post-acquire error path (goto-fail).** The error returns at
create_client_vspace (fork.c:327-332), lucas_client_setup (~:369), TCB ReadRegisters (~:388),
WriteRegisters (~:409), TCB_Resume (~:423) currently each do
`sotbox_free_slot(slot); child_storage_used[local_idx]=false; return -ERR;` — with the child
now holding an arena, each MUST also revoke it or it permanently burns 1 of 8 arenas (→ pool
drain under churn=250). Refactor those post-acquire failures to `goto fail_child;` and add,
just before `sotbox_fork`'s success return:
```c
fail_child:
    if (child->arena) { sotbox_arena_revoke(child->arena); child->arena = NULL; }
    sotbox_free_slot(slot);
    child_storage_used[local_idx] = false;
    return -(int64_t)12;  /* -ENOMEM */
```
(The PRE-acquire failures — `sotbox_alloc_slot` at :310-313 — keep their own `return` since no
arena is held yet. Only convert returns that execute AFTER the arena acquire.)

(4) **`share_region_ro` must place the shared-TEXT cap-copy in the CHILD's arena cslot range**
(else the copies live in the PARENT arena and the child's revoke-sweep never reclaims them).
In `share_region_ro` (fork.c:140), change the COPY-DEST cslot ops from `parent->vka` to
`child->vka` (the SRC stays `parent->vka` — the source frame is in the parent's cspace):
- line 160: `vka_cspace_alloc(child->vka, &tmp_cptr)`
- line 166: `vka_cspace_make_path(child->vka, tmp_cptr, &dst_path)` (line 165 `src_path` stays `parent->vka`)
- line 168: `vka_cspace_free(child->vka, tmp_cptr)`
Now the copies occupy the child's arena cslot range → the Task-B delete-sweep reclaims them on
the child's revoke. (Verify `copy_page` (fork.c:97) allocates the child's DATA/STACK FRAMES via
`child->vka` too — it should, since it builds the child; if it hardcodes `parent->vka`/`orch_vka()`
for the child frame object, route it to `child->vka` as well so revoke reclaims them. The
loader dup-map into the parent vspace for the memcpy legitimately uses `parent->vka` and is
freed in-line — leave that.)

- [ ] **Step 2: `sotbox_fork_release_storage` helper (closes Gap 3)**

In `src/orch/fork.c`, add (after `sotbox_fork`):
```c
/* P2b · release the child_storage[] slot a forked child occupies, at its reap.
 * Without this the slot leaks (set true at fork, never cleared on a successful
 * child's exit) → after SOTBOX_MAX_SLOTS-1 lifetime forks every fork -> -EAGAIN. */
void sotbox_fork_release_storage(lucas_state_t *st)
{
    if (st && st->child_storage_idx >= 0 &&
        st->child_storage_idx < (int)(SOTBOX_MAX_SLOTS - 1)) {
        child_storage_used[st->child_storage_idx] = false;
        st->child_storage_idx = -1;
    }
}
```
Declare it in `include/orch/sotbox.h`: `void sotbox_fork_release_storage(lucas_state_t *st);`.

- [ ] **Step 3: `sotbox_destroy` handles forked children**

In `src/orch/sotbox_table.c` `sotbox_destroy`, replace the skip guard
`if (st->forked || !st->arena) { printf(... SKIP ...); return; }` with:
```c
    if (!st->arena) {   /* no arena (truly arena-less state) → nothing to revoke */
        return;
    }
```
(Forked children now HAVE an arena → they are reclaimed like any sotbox: the sweep+revoke handles their shared-TEXT cap-copies. The explicit `seL4_CNode_Delete(st->fault_ep)` already in `sotbox_destroy` stays — harmless; the sweep also covers it.)

- [ ] **Step 4: fault-loop reap releases child_storage + sweeps doomed children**

In `src/orch/fault_loop.c`, in the `result == 1` reap path, AFTER `sotbox_destroy(slot); sotbox_free_slot(slot);` add:
```c
            sotbox_fork_release_storage(st);   /* P2b · free the child_storage slot if forked */
```
Then add a doomed-child SWEEP. After the `if (result == 1) { ... }` block (still inside the `while` loop, once per iteration), add:
```c
            /* P2b · reap any cell flagged doomed by lucas_antidos_freeze (a frozen
             * fork-bomb subtree). They are suspended (won't fault again) so they must be
             * reaped explicitly here rather than via their own fault. */
            for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
                lucas_state_t *d = sotbox_get_slot(s);
                if (d && d->doomed) {
                    printf("[p2b] reaping doomed slot=%d pid=%d\n", s, d->fake_pid);
                    if (d->waiting_reply_cap != 0) {
                        cspacepath_t rp; vka_cspace_make_path(d->vka, d->waiting_reply_cap, &rp);
                        seL4_CNode_Delete(rp.root, rp.capPtr, rp.capDepth);
                        vka_cspace_free(d->vka, d->waiting_reply_cap);
                        d->waiting_reply_cap = 0;
                    }
                    d->doomed = 0;
                    sotbox_destroy(s);
                    sotbox_free_slot(s);
                    sotbox_fork_release_storage(d);
                }
            }
```
(`sotbox_get_slot`/`cspacepath_t`/`vka_cspace_make_path` are already available in this file or via its includes; add `#include <vka/capops.h>` / `<orch/sotbox.h>` if the build complains. Place the sweep where `st`/`slot` of the just-reaped cell are not aliased — it iterates fresh.)

- [ ] **Step 5: Build + commit**

```bash
just build
git add src/orch/fork.c src/orch/sotbox_table.c src/orch/fault_loop.c include/orch/sotbox.h
git commit -m "feat(p2b): fork-child arena-backing + child_storage reap-release + doomed sweep

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```
Expected: clean.

---

## Task D: detection + freeze (`antidos.c` + quota hooks + trace)

**Files:** Create `src/lucas/antidos.{c,h}`; modify `src/lucas/handlers_proc.c`, `include/sottrace/trace.h`, `src/orch/CMakeLists.txt`

- [ ] **Step 1: Add the trace event (CORRECT files — the enum is NOT in trace.h)**

The event-kind enum `sotguard_event_type_t` lives in **`include/sotguard/event.h`** (ends at
`SG_EV_INPUT_INJECT = 21` ~:57); `include/sottrace/trace.h` only `#include`s it + declares the
`trace_emit_*` prototypes. So:
- In `include/sotguard/event.h`, add `SG_EV_FORKBOMB_FROZEN = 22,` after `SG_EV_INPUT_INJECT = 21`
  (next free; > `SOTGUARD_EMIT_MAX_KIND` so it is observability-ring-only, as intended).
- In `include/sottrace/trace.h`, add the PROTOTYPE next to the other `trace_emit_*` (~:57-78),
  matching the family's `(int slot, ...)` convention:
  `void trace_emit_forkbomb_frozen(int slot, uint32_t fake_pid, uint32_t attempts);`
- In `src/sottrace/trace.c`, add the DEFINITION mirroring `trace_emit_input_inject` (~:124) —
  same `ring_of(slot)` / record-build shape, with `kind = SG_EV_FORKBOMB_FROZEN`, and store
  `fake_pid`/`attempts` in the closest existing record fields. Add a formatter/printer case for
  the new kind if `trace.c` switch-prints kinds.

- [ ] **Step 2: Create `src/lucas/antidos.h`**

```c
#ifndef SOTOS_LUCAS_ANTIDOS_H
#define SOTOS_LUCAS_ANTIDOS_H
#include "state.h"
#include <stdint.h>

/* P2b · fork-bomb quota: max cumulative fork/clone ATTEMPTS (success OR -EAGAIN)
 * before a sotbox is judged a fork-bomb and frozen. A legit program forking a few
 * children never reaches this; a tight fork loop hits it in this many syscalls. */
#define SOTBOX_FORK_QUOTA  16

/* Freeze + arm-kill the offending cell (Tier-2 + suspend subtree + doom children +
 * trace) and reap the parent via the exit path. Returns the syscall value the fork
 * handler should return (the exit-path return — the cell is terminating). */
int64_t lucas_antidos_freeze(lucas_state_t *st);

#endif
```

- [ ] **Step 3: Create `src/lucas/antidos.c`**

```c
#include "antidos.h"
#include "state.h"
#include <lucas/functor.h>       /* lucas_set_tier — declared HERE (functor.h:53), NOT sentinel.h */
#include <orch/sotbox.h>         /* sotbox_get_slot, SOTBOX_MAX_SLOTS */
#include <sottrace/trace.h>      /* trace_emit_forkbomb_frozen */
#include <sel4/sel4.h>
#include <stdio.h>

extern void    lucas_threads_suspend_all(lucas_state_t *st);                 /* threading.c:447 */
extern int64_t lucas_sys_exit_group(lucas_state_t *st, uint64_t code,
                                     uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

int64_t lucas_antidos_freeze(lucas_state_t *st)
{
    printf("[p2b] fork-bomb frozen pid=%d attempts=%u · Tier-2 + suspend subtree + arm-kill\n",
           st->fake_pid, st->fork_attempts);

    /* 1 · hostile tier (existing sentinel mechanism). */
    lucas_set_tier(st, 2);

    /* 2 · FREEZE: suspend the offending cell's threads so it stops consuming CPU + can
     *     no longer fork. (The parent is reaped below via exit_group; suspend is belt-
     *     and-suspenders + covers its clone-threads.) */
    if (st->client_tcb) seL4_TCB_Suspend(st->client_tcb);
    lucas_threads_suspend_all(st);

    /* 3 · DOOM + FREEZE the fork subtree (direct children, identified by parent_slot).
     *     They are suspended now (no CPU, no fork) and reaped by the fault-loop doomed
     *     sweep (→ sotbox_destroy → arena revoke). One generation suffices for the gate;
     *     a nested bomb's grandchildren self-freeze on their own quota. */
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *c = sotbox_get_slot(i);
        if (c && c != st && c->parent_slot == st->slot_index) {
            c->doomed = 1;
            if (c->client_tcb) seL4_TCB_Suspend(c->client_tcb);
            lucas_threads_suspend_all(c);
        }
    }

    /* 4 · observability (family convention: int slot, ...). */
    trace_emit_forkbomb_frozen(st->slot_index, st->fake_pid, st->fork_attempts);

    /* 5 · reap the PARENT through the exact existing exit path (sets st->exited=1 +
     *     exit_code → lucas_handle_one_fault returns 1 → orch_fault_loop reaps it →
     *     sotbox_destroy → sotbox_arena_revoke). 137 = 128+SIGKILL convention. */
    return lucas_sys_exit_group(st, 137, 0, 0, 0, 0, 0);
}
```

- [ ] **Step 4: Wire the quota check into fork + clone**

In `src/lucas/handlers_proc.c`, add `#include "antidos.h"` near the top. At the TOP of `lucas_sys_fork` (after the `(void)` arg casts, BEFORE `printf("[lucas] fork()\n")`/`sotbox_fork`):
```c
    if (++st->fork_attempts > SOTBOX_FORK_QUOTA)
        return lucas_antidos_freeze(st);
```
For `lucas_sys_clone`, count toward the quota ONLY a **fork-like** clone, NOT a thread-create
(else a legit multithreaded program — e.g. the demo's `pthread_test`, or Python with ~8+
threads — would be falsely frozen). Read `lucas_sys_clone` (handlers_proc.c:474) to find its
thread-create branch (it inspects `flags`; a POSIX thread is `CLONE_VM | CLONE_THREAD`). Add
the quota increment+check ONLY on the fork-like path (i.e. guard `if (!((flags & CLONE_VM) && (flags & CLONE_THREAD)))` before `if (++st->fork_attempts > SOTBOX_FORK_QUOTA) return lucas_antidos_freeze(st);`).
A pure fork-bomb uses `fork()` (no flags) → fully counted; a thread-bomb is a separate vector
(out of scope; documented).

- [ ] **Step 5: Add `antidos.c` to the build (the lucas STATIC lib, NOT orch)**

`handlers_proc.c` compiles into the `sotOs-lucas` STATIC lib at **`src/lucas/CMakeLists.txt`**
(`add_library(sotOs-lucas STATIC ...)` ~:41, lists `handlers_proc.c` ~:51) — NOT the orch
executable. Add `antidos.c` to that `sotOs-lucas` source list beside `handlers_proc.c`. Do NOT
edit `src/orch/CMakeLists.txt` for this. (`trace.c` lives in its own target — Step 1's trace.c
edit is to the existing file, no CMake change.)

- [ ] **Step 6: Build + commit**

```bash
just build
git add src/lucas/antidos.h src/lucas/antidos.c src/lucas/handlers_proc.c src/lucas/CMakeLists.txt \
        include/sotguard/event.h include/sottrace/trace.h src/sottrace/trace.c
git commit -m "feat(p2b): fork-bomb detection (quota) + lucas_antidos_freeze (freeze + arm-kill)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```
Expected: clean. Resolve include/link errors (the `extern` for `lucas_threads_suspend_all`/`lucas_sys_exit_group` matches their real signatures; `lucas_set_tier` from `<lucas/functor.h>`; `trace_emit_forkbomb_frozen` defined in src/sottrace/trace.c per Step 1).

---

## Task E: fork-bomb fixture + gate

**Files:** Create `src/test/fork_bomb/fork_bomb.c` (+ prebuilt `fork_bomb.bin`); modify `src/orch/CMakeLists.txt`, `src/sotshell/main.c`

- [ ] **Step 1: Write the fork-bomb fixture (hand-written .S, like the real fixtures)**

The real sotOs test fixtures are **hand-written assembly** (`*.S`, `gcc -nostdlib -static -no-pie`),
committed prebuilt — NOT C. Model on `src/test/lucas_fork_test/fork_test.S` (and `lucas_hello/hello.S`):
read it for the exact `_start`, syscall convention, and build recipe. Create
`src/test/fork_bomb/fork_bomb.S`: a loop issuing `SYS_fork` (`mov $57, %rax; syscall`) many
times (e.g. 64 iterations — well past `SOTBOX_FORK_QUOTA`), then `exit_group` (`mov $231, %rax`)
which won't be reached once frozen:
```asm
.intel_syntax noprefix
.global _start
_start:
    mov     r12, 64            # iterations (> SOTBOX_FORK_QUOTA)
.loop:
    mov     rax, 57            # __NR_fork
    syscall
    dec     r12
    jnz     .loop
    mov     rax, 231           # __NR_exit_group
    xor     rdi, rdi
    syscall
1:  jmp     1b
```
(Match `fork_test.S`'s actual directive style — AT&T vs intel — and its build/objcopy recipe.)
Build to `fork_bomb.bin` exactly as `fork_test.bin`/`hello-linux.bin` are built (the recipe in
`src/test/lucas_fork_test/CMakeLists.txt`). **`fork_bomb.bin` is prebuilt-committed:**
`git add -f src/test/fork_bomb/fork_bomb.bin`. Verify with `file fork_bomb.bin` → static
x86_64 ELF, ET_EXEC, **no PT_INTERP** (the demo spawn path expects a static binary).

- [ ] **Step 2: Bundle `fork_bomb.bin` in orch's CPIO + a cache var**

Mirror `LUCAS_HELLO_BIN` in `src/orch/CMakeLists.txt`: add a `LUCAS_FORK_BOMB_BIN` cache var pointing at the committed `.bin`, add it to `ORCH_CHILD_BINS` (so MakeCPIO bundles it) + the `MakeCPIO ... DEPENDS`. CPIO basename must be `fork_bomb.bin` (the name `cmd`/spawn uses).

- [ ] **Step 3: Run `fork-bomb` then `churn` in demo_commands — with the RIGHT spawn flags**

In `src/sotshell/main.c`: add a `"fork-bomb"` handler in the dispatch (near `cmd_churn` at :3333)
that sends ONE `ORCH_OP_SPAWN binname="fork_bomb.bin"`. **CRITICAL — do NOT copy `cmd_churn`'s
spawn flags:** `cmd_churn` sets `trusted=1` (main.c:1971) + `pledge=(uint64_t)-1` (:1972).
`trusted=1` makes `functor.c:54` SUPPRESS the tier promotion (`lucas_set_tier(st,2)` would be a
no-op) and may route to the phantom-fork path. The fork-bomb spawn must set **`trusted=0`,
`initial_tier=0`, `pledge=(uint64_t)-1`** (PLEDGE_ALL — so `fork` passes the pledge gate at
dispatch.c:185 and actually reaches the quota check; `trusted=0`/`tier=0` so the fixture forks
for real AND `lucas_set_tier(st,2)` takes effect). Then insert `"fork-bomb",` in `demo_commands[]`
(:3870) IMMEDIATELY BEFORE `"churn"` (:3934) — the post-bomb `churn` (M=250) doubles as the
survival proof. Keep `CHURN_M=250`.

- [ ] **Step 4: Build + commit**

```bash
just build
git add -f src/test/fork_bomb/fork_bomb.bin
git add src/test/fork_bomb/fork_bomb.c src/orch/CMakeLists.txt src/sotshell/main.c
git commit -m "test(p2b): fork_bomb.bin fixture + run fork-bomb before churn in the demo

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

- [ ] **Step 5: CONTROLLER boot-gate — THE P2b proof**

Controller:
```bash
ps -C qemu-system-x86_64 --no-headers && echo BLOCKED || just run-churn 400 /tmp/p2b-gate.log
echo "=== fork-bomb detected + frozen ==="; LC_ALL=C grep -aE "\[p2b\] fork-bomb frozen|reaping doomed" /tmp/p2b-gate.log | head
echo "=== arena revokes for the subtree + no FATAL (match the REAL printf) ==="; echo "revokes:$(LC_ALL=C grep -ac '\[arena\] revoke ut=' /tmp/p2b-gate.log)"; LC_ALL=C grep -a "\[arena\] FATAL\|acquire FAILED" /tmp/p2b-gate.log | head
echo "=== runtime SURVIVED: churn 250/250 post-bomb ==="; LC_ALL=C grep -aE "\[churn\]" /tmp/p2b-gate.log | tail -2
echo "=== abort/exhaustion (must be empty) ==="; LC_ALL=C grep -aE "root server abort|Insufficient memory" /tmp/p2b-gate.log | head
echo "=== hot-path / regression-delta green ==="; LC_ALL=C grep -aE "0x3c44f3e1|0xbfc495ff|self-handshake OK|app-data OK" /tmp/p2b-gate.log | head
echo "=== root-fault 0 + POWEROFF ==="; LC_ALL=C grep -aiE "rootserver.*fault|root-task.*fault|Unhandled" /tmp/p2b-gate.log | grep -aviE "guest|VMFault|sotbox|honey" | head; LC_ALL=C grep -aE "POWEROFF" /tmp/p2b-gate.log | tail -1
```
Expected: `[p2b] fork-bomb frozen pid=N attempts=...` + `reaping doomed` for children; `arena revoked` count covers the subtree; NO `[arena] FATAL`; **`[churn] 250/250 spawn OK · survived`** (the runtime fully survived the bomb — the arena pool recovered); NO abort/Insufficient-memory; regression markers all green (TLS `0xc02f`+app-data, honey `0x3c44f3e1`, L14b `0xbfc495ff`); root-fault 0; clean POWEROFF. Judge by **regression-delta vs v0.69.0**. If the bomb is NOT frozen (no `[p2b]` line) → the quota hook isn't firing (check fork_attempts increments + the fixture actually forks). If churn < 250 post-bomb → the subtree reclaim leaked an arena (check `acquire FAILED`).

---

## Task F: Closure

- [ ] **Step 1: Final code review** (subagent over the branch diff vs v0.69.0).
- [ ] **Step 2: Super-PR** per `project_release_workflow`: `release/v0.70.0-pillar2-antidos` off origin/main → `git checkout p2b-antidos-forkbomb -- .` → squash commit → `gh pr create` + `gh pr merge --squash --delete-branch`.
- [ ] **Step 3: Tag `v0.70.0-pillar2-antidos`** (annotated) + push → prune branches.
- [ ] **Step 4: Update memory:** `project_pillar2_runtime` (P2b done — fork-bomb freeze+arm-kill + fork-child arenas + uniform sweep; CPU-spin/network-flood follow-ups), `project_v1_0_manifesto` (Pillar 2 ~50%→~65%), `MEMORY.md`.

---

## Notes / follow-ups (out of scope)
- **CPU-spin DoS** (silent spinner, no syscall): needs orch's idle-wait rearchitected (priority-vs-busy-poll tension) or MCS budgets (disabled). The freeze here neutralizes an already-hostile spinner; detecting a silent one is open.
- **Network-flood DoS:** separate subsystem (sotnet inbound).
- **Nested-bomb deep subtree:** the doomed-sweep reaps one generation per `lucas_antidos_freeze`; grandchildren self-freeze on their own quota (each forking cell is independently caught).
