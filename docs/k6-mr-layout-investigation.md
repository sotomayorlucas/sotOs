# K6-mr-layout · kernel-side trace of UnknownSyscall MR delivery

## Goal

Resolve the discrepancy reported in `docs/l4-args-from-mr-investigation.md`:
`seL4_GetMR(seL4_UnknownSyscall_RDI = 5)` returns 0 while the user-passed
RDI (`0x1002` = ARCH_SET_FS) shows up at `seL4_GetMR(8)` (= `_R9`).  L4
hypothesised either a wrong libsel4 enum, a wrong kernel SYSCALL_MESSAGE
table, or a hidden +3 shift in the IPC buffer mapping.

## TL;DR

The kernel and the libsel4 enum agree.  The kernel writes the user's RDI
into `ipcbuf->msg[5]` exactly as the constants declare.  The MR values
L4 observed were corrupt because **L4 read them AFTER calling
`seL4_TCB_ReadRegisters`**, which itself reuses LUCAS-orch's IPC buffer
for its reply payload and clobbers the fault MRs.

Read syscall args from `seL4_GetMR(seL4_UnknownSyscall_*)` **before**
issuing any further system call.  The L4 plan (= source args from IPC
MRs rather than from a TCB readback) is viable as long as the MR
snapshot is taken first.

## Method

* `CONFIG_LUCAS_KERNEL_TRACE` flag was already wired into the kernel via
  `KernelLucasTrace` in `settings.cmake` + `add_compile_definitions` in
  the top-level `CMakeLists.txt`.  I gated a `[k:mrs-fault]` trace in
  `external/kernel/src/api/faults.c::copyMRsFault` on
  `id == MessageID_Syscall && FaultIP ∈ [0x400000, 0x1300000]` so we
  see every UnknownSyscall fault marshalled to LUCAS-orch.
* A complementary `[l:k6-pre]` / `[l:k6-post]` LUCAS trace in
  `src/lucas/fault_loop.c` (gated on `CONFIG_LUCAS_KERNEL_TRACE`) was
  used during the investigation to print `seL4_GetMR(0..17)` BOTH
  before AND after `seL4_TCB_ReadRegisters`, narrowing on
  `sysno == 0x9e` (arch_prctl) to limit noise.  That LUCAS-side trace
  has been rolled back (the unit's instructions forbid touching
  `src/lucas/`); the captured output is preserved verbatim below as
  the smoking-gun evidence.
* A one-time sentinel-pattern probe (`receiveIPCBuffer[0..21] =
  0xCAFE0000 | i`, then `readback ipcbuf[0..21]`) confirmed the
  kernel-vaddr and user-vaddr maps see the same physical bytes at
  indices 0 and 21.  Already removed from the final diff once the
  finding was clear — kept the simpler `[k:mrs-fault]` slot trace.

## Kernel-side mapping (confirmed correct)

`fault_messages[MessageID_Syscall]` is built from `SYSCALL_MESSAGE` in
`include/arch/x86/arch/64/mode/machine/registerset.h`.  The enum-indexed
designators line up 1-to-1 with the libsel4 `seL4_UnknownSyscall_*` enum
in `libsel4/sel4_arch_include/x86_64/sel4/sel4_arch/constants.h`:

| MR slot | libsel4 constant            | Kernel reg (sender)   |
|--------:|-----------------------------|-----------------------|
|       0 | `seL4_UnknownSyscall_RAX`   | `RAX`                 |
|       1 | `seL4_UnknownSyscall_RBX`   | `RBX`                 |
|       2 | `seL4_UnknownSyscall_RCX`   | `RCX`                 |
|       3 | `seL4_UnknownSyscall_RDX`   | `RDX`                 |
|       4 | `seL4_UnknownSyscall_RSI`   | `RSI`                 |
|       5 | `seL4_UnknownSyscall_RDI`   | `RDI`                 |
|       6 | `seL4_UnknownSyscall_RBP`   | `RBP`                 |
|       7 | `seL4_UnknownSyscall_R8`    | `R8`                  |
|       8 | `seL4_UnknownSyscall_R9`    | `R9`                  |
|       9 | `seL4_UnknownSyscall_R10`   | `R10`                 |
|      10 | `seL4_UnknownSyscall_R11`   | `R11`                 |
|      11 | `seL4_UnknownSyscall_R12`   | `R12`                 |
|      12 | `seL4_UnknownSyscall_R13`   | `R13`                 |
|      13 | `seL4_UnknownSyscall_R14`   | `R14`                 |
|      14 | `seL4_UnknownSyscall_R15`   | `R15`                 |
|      15 | `seL4_UnknownSyscall_FaultIP` | `FaultIP`           |
|      16 | `seL4_UnknownSyscall_SP`    | `RSP`                 |
|      17 | `seL4_UnknownSyscall_FLAGS` | `FLAGS`               |

The transport split is the usual x86_64 four-fast / fourteen-slow:

* Slots 0..3 (`n_msgRegisters = seL4_FastMessageRegisters = 4`) go via
  the receiver's physical R10, R8, R9, R15 (`msgRegisters[] = {R10, R8,
  R9, R15}`).  The libsel4 receive stub (`x64_sys_recv`) captures them
  into local vars after the syscall returns, then `seL4_SetMR(0..3,
  ...)` stores them into the IPC buffer.
* Slots 4..17 are written by the kernel directly into
  `receiveIPCBuffer[i + 1]` (i.e. `ipcbuf->msg[i]`, since `ipcbuf` is
  `{tag, msg[]}`).

## Captured trace (sysno = 0x9e, arch_prctl)

Sender (busybox) at FaultIP `0x4d8765`; user passed `rdi=0x1002`,
`rsi=0x713198`.

Kernel-side, immediately after `setMRs_fault`:

```
[k:mrs-fault] enter sender=0xffffff80782d0c00 receiver=0xffffff807c198400
              length=18 fip=0x4d8765 ipcbuf=0xffffff807c199000
              tcbIPCBuffer=0x10000000
[k:mrs-fault] reg slot[0] = kreg[2]→msgReg[9]  v=0x9e        # RAX
[k:mrs-fault] reg slot[1] = kreg[3]→msgReg[10] v=0x713198    # RBX
[k:mrs-fault] reg slot[2] = kreg[19]→msgReg[11] v=0x0        # RCX
[k:mrs-fault] reg slot[3] = kreg[8]→msgReg[12]  v=0x0        # RDX
[k:mrs-fault] buf slot[4]  = kreg[1]  v=0x713198 → msg[4]    # RSI
[k:mrs-fault] buf slot[5]  = kreg[0]  v=0x1002   → msg[5]    # RDI ✓
[k:mrs-fault] buf slot[6]  = kreg[4]  v=0x800000 → msg[6]    # RBP
[k:mrs-fault] buf slot[7]  = kreg[10] v=0x20000  → msg[7]    # R8
[k:mrs-fault] buf slot[15] = kreg[17] v=0x4d8765 → msg[15]   # FaultIP
[k:mrs-fault] buf slot[16] = kreg[16] v=0x10010ca8 → msg[16] # RSP
[k:mrs-fault] buf slot[17] = kreg[13] v=0x246    → msg[17]   # FLAGS
```

LUCAS-orch, immediately after `seL4_Recv` returns, BEFORE any other
syscall:

```
[l:k6-pre] PRE-ReadReg MR[0..17]=
   0:9e 1:713198 2:0 3:0
   4:713198 5:1002 6:800000 7:20000
   8:0 9:0 10:0 11:0
   12:4042ea 13:0 14:0
   15:4d8765 16:10010ca8 17:246
```

Every MR slot now matches the kernel's write under the libsel4 enum:

* `MR[seL4_UnknownSyscall_RAX = 0]    = 0x9e`        — sysno
* `MR[seL4_UnknownSyscall_RDI = 5]    = 0x1002`      — ARCH_SET_FS code ✓
* `MR[seL4_UnknownSyscall_RSI = 4]    = 0x713198`    — TLS base
* `MR[seL4_UnknownSyscall_R8  = 7]    = 0x20000`     — preserved R8
* `MR[seL4_UnknownSyscall_FaultIP=15] = 0x4d8765`    — RIP at fault ✓
* `MR[seL4_UnknownSyscall_SP  = 16]   = 0x10010ca8`  — user RSP
* `MR[seL4_UnknownSyscall_FLAGS=17]   = 0x246`       — RFLAGS

LUCAS-orch, AFTER `seL4_TCB_ReadRegisters`:

```
[l:k6-post] POST-ReadReg MR[0..17]=
   0:9e 1:713198 2:0 3:0
   4:713198 5:0 6:0 7:713198
   8:1002 9:800000 10:20000 11:0
   12:0 13:0 14:0
   15:4042ea 16:0 17:0
```

This is the corrupted layout described in
`docs/l4-args-from-mr-investigation.md` (RDI at `MR[8]` instead of
`MR[5]`, FaultIP at `MR[15]` overwritten by R13, etc.).  The
`seL4_TCB_ReadRegisters` invocation has overwritten the IPC buffer
with its own reply payload (the requested register dump), and the
post-ReadRegisters MR layout corresponds to that reply's encoding, not
to the original UnknownSyscall fault.

## Conclusion

* Kernel + libsel4 enum + `SYSCALL_MESSAGE` table are all correct on
  x86_64.  No kernel patch is required.
* The L4-args-from-mr investigation read the MRs after a TCB
  ReadRegisters call.  That call's reply payload landed in the same
  IPC buffer, clobbering the fault MRs.

## Fix (recommended for L4-args-from-mr v2)

Snapshot the syscall args from MRs **immediately** on fault delivery,
before any further IPC-using syscall.  Preferred form (in
`lucas_handle_one_fault`, between the existing FaultIP/RAX read and the
`seL4_TCB_ReadRegisters` call):

```c
seL4_Word arg_rdi = seL4_GetMR(seL4_UnknownSyscall_RDI);
seL4_Word arg_rsi = seL4_GetMR(seL4_UnknownSyscall_RSI);
seL4_Word arg_rdx = seL4_GetMR(seL4_UnknownSyscall_RDX);
seL4_Word arg_r10 = seL4_GetMR(seL4_UnknownSyscall_R10);
seL4_Word arg_r8  = seL4_GetMR(seL4_UnknownSyscall_R8);
seL4_Word arg_r9  = seL4_GetMR(seL4_UnknownSyscall_R9);
/* Now safe to issue TCB_ReadRegisters or any other syscall; pass the
 * snapshot to lucas_dispatch_call() instead of regs.rdi/... etc. */
```

This is **option C** from the K6 unit's plan: rely on the libsel4
named offsets, **not** the numeric values 0..17, and rely on the
guarantee that fault MRs are valid only before the next IPC syscall.
Option A ("read MR[8] for RDI") was based on the corrupted-buffer
observation and is incorrect.  Option B ("patch the kernel") is moot —
the kernel is correct.

Adopting this fix unblocks the original L4 goal of immune-to-TCB-stale
syscall arg dispatch for the Python futex sequence (see
`docs/l4-args-from-mr-investigation.md`).

## Forbidden / leave alone

* `KernelLucasTrace` reverted to `OFF` in `settings.cmake` so default
  builds keep the trace disabled.
* The trace points live behind `#ifdef CONFIG_LUCAS_KERNEL_TRACE`; no
  cost when the flag is OFF.
* `scripts/smoke-l1-l8.sh` untouched.
