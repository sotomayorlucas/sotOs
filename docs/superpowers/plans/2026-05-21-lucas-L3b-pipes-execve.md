# LUCAS L3b (true concurrency + execve + pipes) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.

**Goal:** Replace L3a's nested-fault-loop model with a **shared fault EP + badged dispatch** so parent and child run truly concurrently. Add `execve()`, `pipe()`, `dup2()`, and a blocking-real `wait4()`. Demo target (spec Section 12): `busybox sh -c "ls /etc | grep passwd"`.

**Architecture shift from L3a:**
- L3a: each sotBox has its own fault EP; `lucas_run_l1` blocks the calling thread in `lucas_fault_loop(st)`; fork recurses into child's fault loop.
- L3b: orch owns ONE shared fault EP; every sotBox's TCB binds to a **badged copy** (badge = `slot_index + 1`). Orch's main thread runs a single `orch_fault_loop` that does `seL4_Recv` and dispatches by badge. Parent and child are independent TCBs and the scheduler interleaves them.

**Spec reference:** `docs/superpowers/specs/2026-05-21-lucas-killer-feature-design.md` Section 12 (L3b row, added at L3a milestone commit).

---

## Tasks

### T1 · Shared fault EP refactor (foundation)

**Goal:** orch creates ONE fault EP at startup. `lucas_run_l1` becomes `sotbox_init` that sets up a sotBox without blocking. orch's main thread enters the shared fault loop after setup. The L3a fork_test demo must still pass (parent + child running independently rather than nested).

**Files:**
- Move/extract: `src/lucas/fault_loop.c` → `src/orch/fault_loop.c` (shared-EP version). Old per-sotBox version retired.
- Modify: `src/orch/spawn.c` (sotbox_init that returns post-setup).
- Modify: `src/orch/main.c` (after first SPAWN, calls orch_fault_loop instead of blocking inside sotbox_spawn).
- Modify: `src/lucas/client_setup.c` (accept shared EP, mint badged copy).
- Modify: `src/orch/fork.c` (no more nested loop; just resume child and return).
- Modify: `src/lucas/state.h` (remove per-sotBox fault_ep field, add shared_fault_ep_master).

**Key code shape (orch_fault_loop):**
```c
void orch_fault_loop(seL4_CPtr fault_ep) {
    int alive_count = sotbox_alive_count();
    while (alive_count > 0) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(fault_ep, &badge);
        lucas_state_t *st = sotbox_lookup_by_badge(badge);
        if (!st) continue;  /* stale */
        handle_syscall_or_fault(st, info);
        seL4_Reply(...);
        alive_count = sotbox_alive_count();
    }
}
```

**Client setup change:** instead of `vka_alloc_endpoint`, mint a badged copy of `shared_fault_ep` into the client's CSpace using badge=slot_index+1. Bind the TCB.

**Verify:** fork_test runs and prints CHILD HERE + PARENT here (order may differ because true concurrency · either order is OK).

### T2 · Blocking wait4 with SaveCaller / async reply

**Goal:** Parent's `wait4(pid)` becomes a real blocking call. The fault loop stashes the parent's caller cap, marks parent state=WAITING, and continues serving other sotBoxes. When the awaited child exits, the loop checks if a parent is waiting for it; if so, calls `seL4_Send(saved_cap)` with the exit status to unblock the parent.

**Files:**
- Modify: `src/lucas/state.h` (add: `enum sotbox_state { RUNNING, WAITING_FOR_CHILD, EXITED }`; `seL4_CPtr waiting_reply_cap`; `int waiting_for_pid`).
- Modify: `src/lucas/handlers_proc.c` (`lucas_sys_wait4` does SaveCaller + sets state=WAITING + signals "do not reply").
- Modify: `src/orch/fault_loop.c` (skip Reply when state=WAITING; on child exit, find waiting parent and Send to its saved cap).

**Verify:** modify fork_test to also have the child sleep (via 1000 iterations of getpid()) so we can confirm parent blocks while child runs (timestamps in serial log).

### T3 · execve()

**Goal:** Load a new ELF into an existing sotBox. Used by sh to spawn `ls`, `grep`, etc.

**Files:**
- Create: `src/orch/execve.c`
- Modify: `src/lucas/handlers_proc.c` (add `lucas_sys_execve`)
- Modify: `src/lucas/dispatch.c` (LX_SYS_execve = 59)

**Approach:**
1. `lucas_sys_execve` reads path string + argv + envp from client vspace.
2. Resolves path via VFS · `/bin/busybox` → orch's embedded busybox; other paths → ENOENT or alias.
3. Releases current vspace mappings (allocate fresh client_vspace).
4. Reloads ELF via lucas_elf_load_into_client.
5. Rebuilds initial stack with new argv/envp.
6. Resets TCB registers (RIP=entry, RSP=stack_top, RAX=0).
7. Does NOT return to caller · execve replaces the calling process image.

**Verify:** small fixture that forks + child execve's a different small binary.

### T4 · pipe() infrastructure

**Goal:** orch tracks pipe pairs (read end, write end, ring buffer). When a sotBox's fd points to a pipe end, `read()` and `write()` operate on the buffer (with blocking semantics on empty/full).

**Files:**
- Create: `src/orch/pipe.c` (pipe pair allocator, ring buffer ops).
- Modify: `include/orch/sotbox.h` (extend lucas_fd_t to optionally point to a pipe).
- Modify: `src/lucas/handlers_fs.c` (`lucas_sys_pipe`, `lucas_sys_pipe2`; extend write/read paths to dispatch on fd kind).

**Approach:**
- Bounded ring buffer (4 KiB per pipe).
- Reader blocks on empty (same SaveCaller-and-resume pattern as wait4).
- Writer blocks on full (or returns short write).
- Closing the write end with reader waiting wakes the reader with EOF (read returns 0).

**Verify:** custom test fixture · fork + child writes "hello" to pipe + parent reads + prints.

### T5 · dup2()

**Goal:** copy fd table slot N to slot M, replacing what was at M (close first). Used by sh to redirect stdout to pipe write end before execve.

**Files:**
- Modify: `src/lucas/handlers_fs.c` (`lucas_sys_dup2`, `lucas_sys_dup3`).
- Modify: `src/lucas/dispatch.c` (LX_SYS_dup2 = 33, LX_SYS_dup3 = 292).

### T6 · Demo: busybox `sh -c "ls /etc | grep passwd"`

**Goal:** the headline L3b demo. Verify the pipeline produces "passwd" as output.

This exercises every L3b feature simultaneously: fork (sh forks for each pipeline stage), pipe + dup2 (connect stages), execve (each stage runs `ls` or `grep` applet of busybox), wait4 (sh waits for both children).

Root sends SPAWN(busybox-static.bin) with argv `["sh", "-c", "ls /etc | grep passwd"]`. We need to extend orch's SPAWN handler to accept argv via IPC (currently hardcoded to `{binname, NULL}`).

**Files:**
- Modify: `include/orch/proto.h` (SPAWN payload now includes packed argv).
- Modify: `src/orch/main.c` (parse argv from MRs).
- Modify: `src/root/main.c` (send the sh argv).

**Verify:** serial output contains "passwd" (and only "passwd" — grep filtered).

### T7 · Final smoke + L3b milestone

Mark L3b ✓ in spec table. Commit milestone marker.

---

## Risks

- **Shared EP refactor scope**: T1 alone is the biggest single change in L3b. May take 2-3 agent dispatches.
- **TCB priority / scheduler behavior**: ensuring parent and child both run when orch is in seL4_Recv. May need explicit seL4_Yield after each Reply.
- **Pipe blocking on full buffer**: needs SaveCaller too. The same pattern as wait4.
- **busybox sh quirks**: musl static busybox's sh may use clone() with thread flags we don't support; may need extra clone flag handling in `lucas_sys_clone`.
- **execve path resolution**: orch's CPIO has only busybox-static.bin. We need `/bin/busybox` (and possibly `/bin/sh`, `/bin/ls`, `/bin/grep` as symlinks) to resolve to it.

## Self-review checklist
- [ ] orch_fault_loop dispatches by badge, single thread services all sotBoxes.
- [ ] fork_test passes under new model (parent + child).
- [ ] wait4 truly blocks parent until child exits.
- [ ] execve loads new ELF, parent's syscall does not return.
- [ ] pipe/dup2 work for at least a 2-stage pipeline.
- [ ] busybox sh runs ls | grep correctly.
- [ ] Spec L3b ✓ marked.
