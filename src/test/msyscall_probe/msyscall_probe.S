/*
 * sotOs · L1a · escape-deny · out-of-text syscall (msyscall) probe fixture.
 *
 * No libc, no PT_INTERP, no relocations.  A tiny x86_64 binary that proves the
 * kernel/LUCAS OUTSIDE-TEXT containment fires for an UNTRUSTED guest:
 *
 *   1. write(1, banner)                 · "[msyscall-probe] alive" (from .text)
 *   2. copy a 2-byte `syscall; ret` stub onto the STACK (a writable, non-.text
 *      page) and CALL it to issue getpid() — the syscall RIP is therefore
 *      OUTSIDE the ELF .text range [0x400000,0x1300000).  LUCAS's OBSD-ε
 *      MSYSCALL gate (src/lucas/fault_loop.c) must detect this as exploit
 *      shellcode → log `[msyscall] OUTSIDE-TEXT` + promote to Tier-2, WITHOUT
 *      faulting the box (the deception: OpenBSD's msyscall would SIGKILL; sotOs
 *      contains silently).  The getpid call returns normally.
 *   3. issue a GARBAGE syscall number (sysno 999) from .text · LUCAS's
 *      dispatcher must return a clean -ENOSYS Reply (no fault, no abort).
 *   4. write(1, "[msyscall-probe] survived") · proves the box was contained,
 *      not killed (control reached here after both probes).
 *   5. exit_group(0).
 *
 * The probe is spawned trusted=0 / initial_tier=0 so it runs as a real
 * untrusted guest (a trusted box takes the audit-only msyscall exemption and
 * would NOT exercise the OUTSIDE-TEXT containment path).
 *
 * Build (matches fork_bomb.bin recipe):
 *   gcc -no-pie -nostdlib -static -Wl,--build-id=none -o msyscall_probe.bin msyscall_probe.S
 *   strip msyscall_probe.bin
 *
 * Or via the included Makefile.fixture target.
 */

.section .rodata
banner:
    .ascii "[msyscall-probe] alive\n"
banner_end:
survived:
    .ascii "[msyscall-probe] survived\n"
survived_end:

.section .text
.global _start
_start:
    /* 1 · write(1, banner, len) · from .text (legitimate). */
    mov $1, %rax
    mov $1, %rdi
    lea banner(%rip), %rsi
    mov $(banner_end - banner), %rdx
    syscall

    /* 2 · build a `syscall; ret` stub on the stack and CALL it.
     *     The stub bytes are: 0x0f 0x05 (syscall), 0xc3 (ret).
     *     Push them as one 4-byte little-endian word (0xc3050f) then call
     *     into the stack — the syscall executes with RIP on the stack
     *     (out of .text). */
    mov $39, %rax              /* getpid · sys 39 · harmless, returns a pid */
    sub $16, %rsp              /* scratch space on the stack (16-aligned-ish) */
    movl $0x00c3050f, (%rsp)   /* [rsp] = 0f 05 c3  (syscall; ret) */
    call *%rsp                 /* execute the stub · RIP now on the stack */
    add $16, %rsp

    /* 3 · garbage syscall number → expect a clean -ENOSYS (no fault). */
    mov $999, %rax
    syscall

    /* 4 · write(1, survived, len) · proves the box was NOT killed. */
    mov $1, %rax
    mov $1, %rdi
    lea survived(%rip), %rsi
    mov $(survived_end - survived), %rdx
    syscall

    /* 5 · exit_group(0). */
    mov $231, %rax
    xor %rdi, %rdi
    syscall

.Lhang:
    jmp .Lhang
