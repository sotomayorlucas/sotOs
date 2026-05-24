# L4-args-from-mr · investigation note

## Goal

Extend L3-fix to read syscall ARGS (rdi/rsi/rdx/r10/r8/r9) from IPC MRs
alongside `sysno`, so that on stale-TCB scenarios (Python futex receiving
arch_prctl args) the dispatcher sees the user-passed args rather than
whatever LUCAS last wrote.

## Result

Approach blocked by a fundamental finding: the IPC MR slots indexed by the
`seL4_UnknownSyscall_*` constants do NOT carry the values the constants
imply on this build.  Specifically `MR[seL4_UnknownSyscall_RDI=5]` is NOT
the user's RDI; it's typically 0 or a stale/code-pointer value.  The user's
RDI shows up at `MR[8]` (which the constant names as `_R9`) in the cases we
diagnosed.  See raw diag below.

Both naive MR-only and `MR-with-regs-fallback` mitigations regress smoke
from 46/46 to 36/46 (the same set of L6/L7/L8/sotFS-α/sotFS-ε/sotNet-β-4/A3
checks; busybox dies right after `arch_prctl SET_FS` because the very next
syscall — typically `rt_sigprocmask` — gets wrong args).

## Raw diag (collected with one-shot print at every UnknownSyscall dispatch)

```
[l4-diag-raw] sysno=158  MR[0..17]= 0:9e 1:713198 2:0 3:0 4:713198 5:0 6:0 7:713198 8:1002 9:800000 ... 15:4042ea ...
[l4-diag-raw]  TCB rdi=1002 rsi=713198 rdx=0 r10=0 r8=20000 r9=0 rax=9e rip=4d8765
```

* User actually passed `rdi=0x1002` (ARCH_SET_FS) — TCB confirms this.
* `seL4_GetMR(seL4_UnknownSyscall_RDI)` (constant=5) returns 0.
* `seL4_GetMR(8)` (constant `_R9`) returns 0x1002 — the value we want.
* `MR[0]=RAX` (= sysno) and `MR[15]=FaultIP` are reliable, matching the
  expected mapping; L3-fix's reliance on those two MRs is correct.

The kernel-side `SYSCALL_MESSAGE` table in
`external/kernel/include/arch/x86/arch/64/mode/machine/registerset.h`
declares `[seL4_UnknownSyscall_RDI] = RDI` — i.e. MR slot 5 should be RDI.
The observed data contradicts that.  Possible causes:

1. The first 4 fault MRs are transferred via physical receiver registers
   (R10, R8, R9, R15) per `msgRegisters[]` in
   `external/kernel/src/arch/x86/64/machine/registerset.c`.  `seL4_Recv`'s
   userland stub copies them into `msg[0..3]`.  Slots 4..17 go via the IPC
   buffer.  Our experiment confirms `MR[0]` (RAX) is reliable, and so is
   `MR[15]` (FaultIP).  But `MR[5]` (claimed RDI) is not.
2. There may be an off-by-one or struct-alignment mismatch between the
   kernel writing `receiveIPCBuffer[i+1]` (offset 1 past the tag) and the
   userland `seL4_GetMR(i) = ipc_buffer->msg[i]`.  The math checks out on
   inspection (tag is 1 word, msg starts at word offset 1), so this is not
   the smoking gun, but it's the only remaining suspect.
3. seL4 fastpath path may differ; if Recv took a fastpath, only 4 MRs are
   delivered (in physical regs) and slots 4..17 are stale from prior IPC.

Pending K-track investigation — the kernel side needs a probe to print the
write-side MR values during `setMRs_fault` and confirm whether `msg[5..]`
actually receive the SYSCALL_MESSAGE values or whether the IPC buffer
mapping is somehow staying with a different page.

## Classification

* L3-fix (sysno from MR[0]) — verified correct, retained.
* L4 (args from MR[5..9]) — BLOCKED.  The MR offsets don't carry the
  expected register values.  Until the kernel-side discrepancy is
  understood, args must continue to come from TCB readback.
* Practical impact on Python futex: stale TCB args persist; L11 Python
  init still fails at futex(202) downstream of arch_prctl.

## Forbidden / leave alone

* Don't touch external/kernel/ (K5 owns it; investigating MR ordering is a
  kernel-side task).
* L3-fix's `mr_faultip==0 → skip dispatch` guard remains in place.
