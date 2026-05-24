# L2-spurious-rax · Source of the -9 RAX write

## Goal

K4-rax (PR #57) proved that for a SINGLE user fault, LUCAS does THREE
`seL4_TCB_WriteRegisters` on the same TCB at the same NextIP:

1. `rax=0`   · arch_prctl success (expected)
2. `rax=-9`  · spurious overwrite (target of this investigation)
3. `rax=-38` · ENOSYS, dispatcher saw -9 as sysno and returned ENOSYS

L2 instruments every `seL4_TCB_WriteRegisters` call site in
`src/lucas/` and `src/orch/` with a `[l:wr-<file>:<line>]` print
gated on `rax == 0 / -9 / -38` to localise the second write.
All prints sit behind `#ifdef LUCAS_TRACE_L2_WR`, so the default
build is byte-identical (smoke still 46/46).  Enable with
`-DLUCAS_TRACE_L2_WR=1` at compile time to reproduce the trace.

## Enumerated call sites (11)

```
src/lucas/client_setup.c:182   tcb=st->client_tcb       initial spawn
src/lucas/fault_loop.c:256     tcb=st->client_tcb       syscall return path
src/lucas/iomux.c:243          tcb=st->client_tcb       epoll wake
src/lucas/threading.c:91       tcb=waiter->client_tcb   futex wake
src/lucas/threading.c:233      tcb=new_tcb              clone child setup
src/lucas/handlers_net.c:553   tcb=st->client_tcb       recvfrom wake
src/lucas/handlers_proc.c:883  tcb=st->client_tcb       rt_sigreturn
src/orch/fork.c:318            tcb=child->client_tcb    fork child setup
src/orch/execve.c:337          tcb=st->client_tcb       execve image reset
src/orch/sotbox_table.c:203    tcb=st->client_tcb       wait4 wake
src/orch/pipe.c:166            tcb=st->client_tcb       pipe resume
```

## Boot trace (Python case, 120 s QEMU)

```
[l:wr-fault_loop:256] tcb=24677 rax=0x0                  rip=0x120eff4 sysno=158
                                                                                  <- write 1 · arch_prctl
[l:wr-fault_loop:256] tcb=24677 rax=0xfffffffffffffff7   rip=0x120eff4 sysno=0
                                                                                  <- write 2 · SPURIOUS -9
[lucas] FAULT UserException · faultIP=0x120f04a addr=0x10010d00 ifetch=66178 fsr=0xd
[lucas] ENOSYS sysno=4294967287 (a0=0x1002 a1=0x1b5bf08 a2=0x0)
[l:wr-fault_loop:256] tcb=24677 rax=0xffffffffffffffda   rip=0x120f04a sysno=4294967287
                                                                                  <- write 3 · cascading -38
```

The same pattern reproduces for **every** static-musl fixture
(busybox @ 0x4d61e2, arch_prctl_test @ 0x400187, pthread_test, ...).
Across the L2 capture (~280 spurious entries), the second
`WriteRegisters` **always** comes from `fault_loop.c:256` — i.e. the
ordinary syscall return path · never from
`iomux`, `threading`, `handlers_net`, `handlers_proc`, `client_setup`,
`fork`, `execve`, `sotbox_table` or `pipe`.

## Why fault_loop.c:256 writes RAX=-9

Augmented `[l:fl-entry]` print at dispatch entry shows:

```
[l:fl-entry] tcb=24677 lbl=2 mr0(RAX)=0xca mr15(FaultIP)=0x0
                              tcb.rip=0x120eff4 tcb.rax=0x0
```

· `lbl=2` (UnknownSyscall) · the seL4 fault label is genuine
· `tcb.rax=0` · `regs.rax` read by `seL4_TCB_ReadRegisters` is **zero**
· `tcb.rip=0x120eff4` · identical to the rip just written by write 1
· `mr0(RAX)=0xca` · the fault-IPC snapshot says user RAX was 0xca = futex (202)
· `mr15(FaultIP)=0` · IPC snapshot's FaultIP is zero (incomplete IPC)

`lucas_handle_one_fault` derives `sysno` from `regs.rax` (the TCB value)
not from MR[0] (the IPC snapshot).  Because LUCAS just wrote rax=0 for
arch_prctl, the next ReadRegisters returns rax=0 and the dispatcher
selects `lucas_sys_read` (sysno=0).  `lucas_sys_read` returns
`-LX_EBADF = -9` because the read fd path falls into the `default:`
fall-through (the post-arch_prctl spurious fault has unrelated `rdi`).
fault_loop writes that -9 back via `WriteRegisters`.  Cascade
continues:

1. user resumes with rax=-9, `test %eax,%eax; js 0x120f04a` jumps to
   `hlt` · UserException · LUCAS replies raw, doesn't write
2. ENOSYS for sysno=-9, write rax=-38

## What's actually wrong

The "spurious" fault is a real fault IPC arriving from the kernel · LUCAS
processes it as a normal syscall.  Two anomalies in the IPC point to it
being either a re-delivery or a misclassified trap:

· `mr15(FaultIP)=0` despite the user's TCB.FaultIP being a sane Python
  text address (post-arch_prctl).  The kernel's `c_handle_syscall`
  always sets `FaultIP = NextIP - 2` on syscall entry, so a genuine
  Linux `syscall` instruction at any non-zero rip would put a non-zero
  value into MR[15].

· `tcb.rax=0` matches the rax LUCAS just wrote.  If the user had truly
  run another `syscall` instruction, RAX would be the new Linux sysno
  (e.g. set_tid_address=218 = 0xda after arch_prctl).  The fact that
  `tcb.rax` equals the previously-written value means the user thread
  never advanced past the syscall return.

Together: the second fault IPC carries stale/zeroed registers from
**before** the user thread had a chance to run.  This is consistent
with the kernel re-delivering the prior syscall fault rather than
catching a new one.  (See `docs/k4-rax-kernel-trace.md` step 2-3.)

LUCAS then misinterprets the re-delivery as a fresh `sys_read` syscall
because it keys dispatch off `regs.rax`.

## Hypotheses validated / falsified

· **(a)** PY6 c3-gate manual-pop runs twice · **falsified**.  Only one
  `[lucas] arch_prctl SET_FS` per fixture; no double-pop visible in the
  log.
· **(b)** `orch_fault_loop` re-processes a stale fault from earlier ·
  **partially confirmed**.  The IPC content (MR[15]=0, MR[17]=0,
  TCB.RAX matches just-written value) matches a stale re-delivery
  pattern.  Root cause inside the kernel (likely `handleFaultReply` not
  clearing the queued fault state cleanly).
· **(c)** A handler writes rax=-9 unconditionally · **falsified**.  No
  handler in the 11-site audit writes -9; -9 always originates as the
  return value of `lucas_sys_read` (or other `LX_EBADF` paths) and is
  laundered through the normal `fault_loop.c:256` write.
· **(d)** `lucas_thread_clone` writing to wrong TCB · **falsified**.
  `threading.c:233` writes only to `new_tcb` (the freshly-allocated
  child).  Diagnostic confirms no parent-TCB clobber.

## Proposed fix (NOT applied in this PR)

Two viable mitigations · need a separate PR with smoke + python
fixture coverage:

1. **Trust the IPC snapshot, not the TCB**.  Read the syscall number
   from `seL4_GetMR(0)` instead of `regs.rax`.  Bypasses the
   "previously-written value" trap.

2. **Reject zero-FaultIP UnknownSyscall faults**.  If
   `seL4_GetMR(15) == 0` and the previous write to the same TCB had
   a matching rip, treat as a spurious re-delivery: send an empty
   reply without dispatching.

Fix (2) is the minimal-risk change since it skips the broken IPC
entirely without changing the dispatch contract for legitimate
syscalls.

A complete fix likely also requires kernel-side investigation
(see `docs/k4-rax-kernel-trace.md`) to confirm whether seL4's
fault-reply path is leaving the thread re-faultable on the same
instruction.

## Files touched in this PR

· `src/lucas/fault_loop.c`     · diagnostic print at WriteRegisters
· `src/lucas/iomux.c`          · diagnostic print at WriteRegisters
· `src/lucas/client_setup.c`   · diagnostic print at WriteRegisters
· `src/lucas/threading.c`      · diagnostic prints at WriteRegisters
· `src/lucas/handlers_net.c`   · diagnostic print at WriteRegisters
· `src/lucas/handlers_proc.c`  · diagnostic print at WriteRegisters
· `src/orch/fork.c`            · diagnostic print at WriteRegisters
· `src/orch/execve.c`          · diagnostic print at WriteRegisters
· `src/orch/sotbox_table.c`    · diagnostic print at WriteRegisters
· `src/orch/pipe.c`            · diagnostic print at WriteRegisters
· `docs/l2-spurious-rax-source.md` · this memo

## Smoke status

· `bash scripts/smoke-l1-l8.sh` · **46/46** PASS after the diagnostic
  prints are added (no semantic change).
