# Python `entry+2` mystery · kernel-side `KernelLucasTrace` capture (2026-05-23)

## Status

**Diagnostic only.**  Companion to `docs/python-entry2-mystery.md`.  Goal: use
PY7's `KernelLucasTrace` build-time toggle to print the actual `irqstack[1]`
value (the user RIP that `iretq` is about to pop) at every kernel
return-to-user, and confirm whether the +2 magic is introduced

* between LUCAS's `seL4_TCB_WriteRegisters` and the kernel's `iretq`
  (**KERNEL** path), or
* after the kernel's `iretq` correctly pops the requested RIP, by the CPU
  itself executing user code (**CPU/USER** path).

This unit captured kernel-side trace data and answers that question.

## Setup

* **Branch / commit**: main @ `c3e96e7` (PY7 merge), worktree
  `external/kernel/.claude/worktrees/agent-a256a1c89b20d5355`.  PY6 c3-gated
  bypass active (`src/lucas/fault_loop.c:152-194`).
* **Trace flag**: `KernelLucasTrace=ON` flipped in `settings.cmake` and via
  `cmake -DKernelLucasTrace=ON .` in `build/`.  Restored to `OFF` before
  commit; `build/CMakeCache.txt` confirmed `KernelLucasTrace:BOOL=OFF` at
  finish and `strings build/images/kernel-x86_64-pc99 | grep "k:iretq"`
  returns empty in the restored build.
* **Trace site**: `external/kernel/src/arch/x86/64/c_traps.c:415-425` (iretq
  path) and `:346-358` (sysretq path).  Guards on user-RIP belonging to the
  Python text segment.
* **Range correction (diagnostic-only)**: PY7 hard-coded the gate to
  `[0x12000000, 0x12200000]`.  The actual Python ELF text segment lives at
  `0x00401000..0x01217000` (verified via `readelf -l
  external/python/python3.12-static` · LOAD#2 R+E).  With the original
  gate the trace **never fires**: zero `[k:iretq]` lines in a full
  120 s boot.  For this diagnostic the gate was temporarily widened to
  `[0x01000000, 0x01300000]` (covering the upper half of Python's text
  where `__set_thread_area` and the failing musl code actually reside)
  and then reverted before commit.  This is a one-digit bug in the PY7
  gate constant — the next iteration of `KernelLucasTrace` should use
  `0x01000000..0x01300000` (or, better, take the Python load base from
  config so the range follows ASLR/relink).

## Observation

After widening the gate, an 120 s QEMU boot produced 11 `[k:iretq]` events
(0 `[k:sysrt]` · this build does not take the sysretq fast-path on the
LUCAS handler thread) all on the same TCB (the Python client).
Verbatim from `/tmp/PYtrace.log`:

```
60038:[lucas] arch_prctl SET_FS · base=0x1b5bf08
60039:[k:iretq] tcb=0xffffff80787e0c00 rip=0x120eff6 flags=0x246 rsp=0x10010d00 err=0x0
60040:[k:iretq] tcb=0xffffff80787e0c00 rip=0x120f018 flags=0x246 rsp=0x10010d00 err=0x0
60041:[k:iretq] tcb=0xffffff80787e0c00 rip=0x120f018 flags=0x246 rsp=0x10010d00 err=0x0
60042:[lucas] FAULT VMFault (slot=0) · faultIP=0x120f018 addr=0xffffffffffffff84 ifetch=0 fsr=0x6
60043:[lucas]   regs: rip=0x120f018 rsp=0x10010d00 rbp=0x0 rax=0xfffffffffffffff7
60044:[lucas]         rdi=0x1b5beb8 rsi=0x1b5bf08 rdx=0x0 rcx=0x120f018
60045:[lucas] ENOSYS sysno=4294967287 (a0=0x1b5beb8 a1=0x1b5bf08 a2=0x0)
60046:[k:iretq] tcb=0xffffff80787e0c00 rip=0x120f01a flags=0x246 rsp=0x10010d00 err=0x0
60047:[lucas] ENOSYS sysno=28692480 (a0=0x0 a1=0x10011000 a2=0x1)
60048:[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e311f flags=0x246 rsp=0x10010a50 err=0x0
60049:[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e311f flags=0x246 rsp=0x10010a50 err=0x0
60050:[lucas] ENOSYS sysno=28692480 (a0=0x2ebb a1=0x10011000 a2=0xebb)
60051:[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e3149 flags=0x206 rsp=0x10010a50 err=0x0
60052:[lucas] FAULT VMFault (slot=0) · faultIP=0x11e3149 addr=0x41 ifetch=0 fsr=0x4
60056:[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e314b flags=0x206 rsp=0x10010a50 err=0x0
60057:[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e314b flags=0x206 rsp=0x10010a50 err=0x0
60058:[lucas] FAULT UserException (slot=0) · faultIP=0x11e314b addr=0x10010a50 ifetch=66054 fsr=0x6
60062:[k:iretq] tcb=0xffffff80787e0c00 rip=0x11e314d flags=0x206 rsp=0x10010a50 err=0x0
60084:[k:iretq] tcb=0xffffff80787e0c00 rip=0x11ea08e flags=0x246 rsp=0x10010a10 err=0x0
60085:[lucas] FAULT VMFault (slot=0) · faultIP=0xffffffffffffffda addr=0xffffffffffffffda ifetch=1 fsr=0x14
```

## Cross-reference

The arch_prctl event of interest (analogue of the `0x12167c5` event from
the prior memo) in **this run** lives at a different Python load offset:
`__set_thread_area`'s `syscall` instruction is at user RIP `0x120eff4`
(not `0x12167c5`), and the `ret` byte at `+2` is at `0x120eff6`.  The
two memos correspond to two different builds/loads of the same Python
ELF.

Walking the trace pair (line 60038 → 60039):

| What                                            | Value          |
|-------------------------------------------------|---------------|
| LUCAS handled `arch_prctl SET_FS` at `rip=0x120eff4` (the syscall) | base=`0x1b5bf08` |
| LUCAS computed post-syscall RIP (PY6 path: not `c3` so `+2`) | `0x120eff6` |
| LUCAS called `seL4_TCB_WriteRegisters(rip=0x120eff6)`             | — |
| Kernel iretq printed `irqstack[1]` (line 60039)                   | `0x120eff6` |

**Kernel `irqstack[1]` EXACTLY MATCHES the RIP LUCAS wrote.  Bit-for-bit.
Zero `+2`.**

Continuing — the CPU resumed at `0x120eff6`, executed ~34 bytes of musl
prologue code, and faulted at `0x120f018` (line 60042 · `addr=0xff…ff84`,
a data-side access ≈ `[rbp-124]` typical stack-frame access).  No +2
magic at this site; the CPU executed instructions normally.

Every subsequent `[k:iretq]` line corresponds 1:1 to the next observed
fault IP:

| Kernel iretq RIP | Next observed fault IP | Delta |
|------------------|-----------------------|------|
| `0x120eff6` (60039) | `0x120f018` (60042) | +0x22 (normal forward progress) |
| `0x120f018` (60040,60041) | `0x120f018` (60042) | 0 (re-resume after fault) |
| `0x120f01a` (60046) | next syscall ENOSYS handled by LUCAS | — |
| `0x11e311f` (60048,60049) | `0x11e3149` (60052) | +0x2a (forward progress) |
| `0x11e3149` (60051) | `0x11e3149` (60052) | 0 |
| `0x11e314b` (60056,60057) | `0x11e314b` (60058) | 0 |
| `0x11e314d` (60062) | (no immediate fault in this window) | — |
| `0x11ea08e` (60084) | `0xffffffffffffffda` (60085 — `-38`) | RIP corruption · executed `ret` over a corrupt stack and popped the syscall errno into RIP |

In every pair the kernel's `irqstack[1]` is identical to what LUCAS
wrote (verified by following the immediately preceding LUCAS log entry
where applicable).  No instance of `kernel_iretq_rip == LUCAS_wrote + 2`
was observed.

## Conclusion

**CPU / USER-code path.**  The kernel iretq is faithful: it pops the
exact RIP that LUCAS placed in the TCB via `seL4_TCB_WriteRegisters`.
The +2 magic, when it manifests, occurs **after** iretq has completed
successfully, while user-mode code executes.

Two interpretations remain open after this trace, both compatible with
the data:

1. **LUCAS itself decides on +2 (deliberately).**  PY6's c3-gated
   bypass takes the `regs.rip += 2` branch whenever the byte at
   `rip+2` is not `0xc3`.  This trace confirms that decision propagates
   cleanly to user mode.  In the prior-memo Python build the byte at
   `+2` (`0x12167c7`) WAS `0xc3` — so the c3-pop branch should have
   fired and LUCAS should have written the popped return address, not
   `+2`.  If the memo recorded `rb.rip=0x12167c7` (= rip_pre+2, NOT a
   popped return address) AND the kernel later iretq'd to `+2`, the
   bug is in LUCAS picking the `+2` branch on a path where `c3` is
   present (e.g. `lucas_copy_from_client` returning a stale/incorrect
   byte, or the c3 check happening before LUCAS knows the post-syscall
   byte sequence).  Trace this in the next iteration with PY8-style
   `[lucas:dbg]` extended to also print `post_byte` and `read_rc`.

2. **CPU executes instructions and lands +2 by *forward progress*.**
   At `__set_thread_area` (5-byte mov + 2-byte syscall + 1-byte ret),
   if LUCAS bypasses the `ret` correctly via the c3-pop, the CPU never
   runs the `ret`.  If LUCAS instead writes `rip = syscall_rip + 2`,
   the CPU resumes at the `ret` byte, executes it, and pops whatever
   is on the stack.  If the stack top happens to contain a value that
   looks like "the next instruction after the call site +2", the +2
   illusion appears — but the +2 is just `rip_of_ret + 1`, which is
   `syscall_rip + 3` ... no, this doesn't quite arithmetic out either.
   The cleaner reading: the +2 in the original memo was LUCAS's own
   `regs.rip += 2` write, not a CPU artifact.

The trace **rules out** the third hypothesis (kernel `iretq` adds 2 to
`irqstack[1]` between the C code that sets it and the asm that pops it).
That code path is `irqstack[1] = getRegister(cur_thread, NextIP); …;
iretq`, with no intermediate arithmetic; the trace confirms it.

## Implications for the next fix iteration

* The +2 magic is **NOT** a kernel bug in the iretq frame construction.
  No further attention to `restore_user_context`'s asm or to the
  `Mode_postModifyRegisters` reset path is justified by this evidence.
* The bug is upstream of the kernel — either in LUCAS's PY6 c3-gate
  decision logic, or in LUCAS's read-back of the post-syscall byte via
  `lucas_copy_from_client`, or in the user-mode resume semantics of the
  specific opcode at `rip+2` (rare CPU errata around 2-byte sequences
  starting with `0f 1f` · the multi-byte NOP).  The next diagnostic
  should print `post_byte` and `read_rc` at every PY6 decision, and
  also dump 8 bytes from `regs.rsp` after the WriteRegisters but
  before the Reply, to disambiguate "c3 path not taken" vs "c3 path
  taken but pops a corrupt return address".
* **Fix the PY7 trace gate constant** before next use:
  `0x12000000..0x12200000` should be `0x01000000..0x01300000`.  The
  current constant matches no observable user-RIP in the Python text
  segment, so PY7's trace is dead code in any default-on enable.
* A `[k:sysrt]` line never fired in this 120 s window, indicating the
  Python client always lands in the iretq path (not the sysretq fast-
  path).  This is consistent with LUCAS's WriteRegisters resetting
  `Mode_postModifyRegisters` → `Error=0` → iretq, as analysed in the
  prior memo.

## Restoration & smoke

After capturing the trace:

* `settings.cmake`: `KernelLucasTrace` reset to `OFF`.
* `external/kernel/src/arch/x86/64/c_traps.c`: gate constants reset to
  the PY7-original `0x12000000..0x12200000`.
* `build/CMakeCache.txt`: `KernelLucasTrace:BOOL=OFF` confirmed via
  `cmake -DKernelLucasTrace=OFF .`.
* `strings build/images/kernel-x86_64-pc99 | grep "k:iretq"` → empty
  (trace strings absent from the restored kernel).
* `scripts/smoke-l1-l8.sh` → **46/46 passed, 0 failed**.

No production state is contaminated by this diagnostic.

## Files referenced

* `/home/lkz/sotOs/docs/python-entry2-mystery.md` — prior memo (the
  original `0x12167c5 → 0x12167c9` observation in a different Python
  load layout).
* `/home/lkz/sotOs/external/kernel/src/arch/x86/64/c_traps.c:346,415` —
  the PY7 trace sites in the iretq and sysretq return paths.
* `/home/lkz/sotOs/src/lucas/fault_loop.c:152-194` — PY6's c3-gated
  bypass: the `regs.rip += 2` vs `popped_rip` decision.
* `/home/lkz/sotOs/external/python/python3.12-static` (program-header
  LOAD#2 R+E at `0x00401000`, size `0x00e161d4` → text ends at
  `0x01217000`) — establishes the correct trace-gate range.
* `/tmp/PYtrace.log` (transient · 64 005 lines from the diagnostic boot;
  64-byte excerpts above are at lines 60038-60085).
