# ADR-005 · seL4 kernel patch: save user RSP on `syscall` trap

**Status:** Accepted · 2026-05-21
**Context:** L2 milestone (LUCAS · busybox ls /etc)

## Problem

When user code on x86_64 executes the `syscall` instruction, the hardware does NOT save user RSP. The CPU only saves user RIP (into RCX) and RFLAGS (into R11), then jumps to MSR_LSTAR (which seL4 points at `handle_fastsyscall`).

Inside `handle_fastsyscall` (`src/arch/x86/64/traps.S`):
```
LOAD_KERNEL_AS(rsp)
MAYBE_SWAPGS
LOAD_USER_CONTEXT    ; <-- overwrites CPU RSP with TCB.registers pointer
pushq $-1            ; Error
push %rcx            ; NextIP
push %r11            ; FLAGS
... 14 more pushes (slots 0..15) ...
```

`LOAD_USER_CONTEXT` is `movq (ksCurThread), %rsp; addq $(...)` which CLOBBERS the CPU RSP with a kernel-space pointer into the TCB. **At no point is the user RSP saved.**

The 16 subsequent pushes fill `TCB.registers[0..15]` (RDI through Error) but never touch slot 16 (`RSP`).

When seL4 delivers the resulting UnknownSyscall fault, the IPC message's `SP` field reads `TCB.registers[RSP]` — which contains whatever was last written by `seL4_TCB_WriteRegisters` (typically the initial stack pointer set in `client_setup`). On resume via `iretq`, the kernel constructs the iret frame using the same stale `TCB.registers[RSP]`, so user resumes with RSP reset to the initial value.

### Why L1 didn't catch this

L1's `hello.S` test fixture was hand-written x86_64 assembly that never executed `ret` after a `syscall`. Without any `ret`, the RSP corruption was invisible: the binary just executed straight-line instructions and called `exit_group` to terminate. The bug was latent.

L2's musl-static busybox triggered it immediately. Musl's `__set_thread_area` is a tiny function `mov %rdi,%rsi; mov $0x1002,%edi; mov $0x9e,%eax; syscall; ret`. After our LUCAS handler returns success, the client resumes at the `ret` instruction with RSP reset to initial-stack-top. `ret` pops `[initial-stack-top] = argc = 3` as the return address, sets RIP=3, and the next instruction fetch faults at vaddr 0x3.

### Why seL4 itself is unaffected

seL4's own IPC syscalls (`seL4_Call`, `seL4_Send`, etc.) follow a kernel-side convention where user code is expected to either: (a) save RSP before invoking the syscall, OR (b) not care about RSP across the call. seL4_libs' inline-asm syscall stubs respect this. Linux's syscall ABI does NOT — it freely uses RSP across `syscall` boundaries because the Linux kernel saves user RSP.

This is a known difference between IPC-oriented microkernels and Unix kernels.

## Decision

Patch the seL4 kernel to **save user RSP on every `syscall` instruction trap, then restore it into `TCB.registers[RSP]` before the syscall is processed (so subsequent fault delivery and resume see the correct user RSP).**

Specifically:
1. Add a per-CPU (single-CPU safe in our non-SMP build) global `word_t x64KS_user_rsp_save`.
2. In `handle_fastsyscall` (traps.S), insert `movq %rsp, x64KS_user_rsp_save(%rip)` as the FIRST instruction, before any CR3/GS/RSP clobbering.
3. In `handleUnknownSyscall` (syscall.c), copy `x64KS_user_rsp_save` into `TCB.registers[RSP]` so the fault delivery and resume use the correct user RSP.

For IPC syscalls (Call/Send/etc.) the patch is benign: it always saves correctly, and the fast-path doesn't read this slot.

Patch lives at `patches/kernel/0001-x86_64-save-user-rsp-on-syscall-trap.patch`.

## Consequences

**Positive:**
- Linux musl-static (and glibc-static eventually) binaries can call `syscall` normally and have RSP preserved across the trap.
- Foundational for L2+ (busybox, sh, anything depending on libc).
- Single point of compatibility fix · no need to patch every binary.

**Negative:**
- We carry a patch against external/kernel. Future seL4 upgrades will need this re-applied (quilt-style).
- One extra `movq` per syscall trap. Performance cost is ~1 cycle · negligible.

**Risks:**
- If `x64KS_user_rsp_save` is accessed during an interrupt that preempts a syscall trap mid-flight, we could race. In non-SMP, syscall trap is non-preemptible during the asm prologue, so safe. For SMP/MCS we'd need per-CPU storage (use GS-based offset).

## Alternatives considered

1. **Modify the binary to save RSP before each syscall.** Rejected: we can't modify busybox, and patching every binary at load time is invasive.
2. **Rewrite `syscall` to `int 0x80` in loaded binaries.** Rejected: invasive, slow, partial coverage.
3. **Set TCB.registers[RSP] from userspace via WriteRegisters before resume.** Rejected: we don't KNOW the correct user RSP, since the kernel never saves it.
4. **Patch every individual syscall site in the loaded binary** via SMC/code rewriting. Rejected: same invasiveness as #1.

Option 6 (this ADR) is the cleanest.

## Verification

After applying the patch:
- L1 hello.S must still pass (no regression).
- L2 busybox must progress past arch_prctl (the immediate symptom).
- The full L2 demo (`busybox ls /etc` prints fake entries) eventually completes.
