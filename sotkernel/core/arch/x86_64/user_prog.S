/*
 * user_prog.S -- tiny ring-3 programs for the F5 tests.  Position independent (rip-relative); each is copied
 * into a fresh user page.  Programs marked FAULT must be ended by the kernel, not crash it.
 */
	.intel_syntax noprefix
	.section .rodata

	.globl	prog_hello_start, prog_hello_end
prog_hello_start:
	mov	eax, 1				/* SYS_WRITE */
	lea	rdi, [rip + 1f]
	mov	esi, 18
	syscall
	mov	eax, 2				/* SYS_EXIT */
	mov	edi, 42
	syscall
1:	.ascii	"hello from ring 3\n"
prog_hello_end:

	.globl	prog_peek_start, prog_peek_end		/* FAULT: read kernel memory (#PF) */
prog_peek_start:
	mov	rax, 0x100000
	mov	rax, [rax]
	mov	eax, 2
	xor	edi, edi
	syscall
prog_peek_end:

	.globl	prog_cli_start, prog_cli_end		/* FAULT: privileged instruction (#GP) */
prog_cli_start:
	cli
	mov	eax, 2
	xor	edi, edi
	syscall
prog_cli_end:

	.globl	prog_wcode_start, prog_wcode_end	/* FAULT: write to its own code page: R+X, never W (#PF) */
prog_wcode_start:
	lea	rax, [rip + prog_wcode_start]	/* rip-relative to itself: same page after the copy */
	mov	byte ptr [rax], 0
	mov	eax, 2
	xor	edi, edi
	syscall
prog_wcode_end:

	.globl	prog_xstack_start, prog_xstack_end	/* FAULT: jump into its own stack: R+W+NX (#PF, fetch) */
prog_xstack_start:
	mov	rax, rsp
	jmp	rax
prog_xstack_end:

	.globl	prog_ncrip_start, prog_ncrip_end	/* FAULT: syscall at the end of the canonical range -> rcx non-canonical */
prog_ncrip_start:
	.fill	4089, 1, 0x90			/* nop sled: `syscall` must be the last two bytes of the page */
	mov	eax, 3				/* SYS_NOP, 5 bytes */
	syscall				/* at page offset 0xFFE: rcx = 0x0000800000000000, not canonical */
prog_ncrip_end:

	.globl	prog_badptr_start, prog_badptr_end	/* hands the kernel hostile pointers: each must come back -EFAULT */
prog_badptr_start:
	mov	eax, 1				/* write(kernel address, 8) */
	mov	edi, 0x100000
	mov	esi, 8
	syscall
	mov	r12, rax
	mov	eax, 1				/* write(pointer whose end overflows 2^64, 128) */
	mov	rdi, 0xFFFFFFFFFFFFFFF8
	mov	esi, 128
	syscall
	add	r12, rax
	mov	eax, 1				/* write(valid pointer, absurd length) */
	lea	rdi, [rip + prog_badptr_start]
	mov	rsi, 0x100000
	syscall
	add	r12, rax
	mov	eax, 2
	mov	rdi, r12			/* three -EFAULT (-14) = -42 -> exit code 0xFFD6 */
	syscall
prog_badptr_end:

/* ------------------------------ F5: dispatchers (run at DISP_BASE in their own address space) ---------------- */
/* struct guest_regs offsets: rax 0 rbx 8 rcx 16 rdx 24 rsi 32 rdi 40 rbp 48 r8 56 ... r15 112 rip 120 rsp 128
 * rflags 136 nonce 144.  On entry rdi = the regs page and EVERY other register must be zero. */

	.globl	disp_ok_start, disp_ok_end
disp_ok_start:
	xor	eax, eax			/* the kernel promised zeroed registers: check, do not assume */
	or	rax, rbx			/* rcx and r11 are excluded: SYSRET leaves the dispatcher's own rip/rflags there */
	or	rax, rdx
	or	rax, rsi
	or	rax, rbp
	or	rax, r8
	or	rax, r9
	or	rax, r10
	or	rax, r12
	or	rax, r13
	or	rax, r14
	or	rax, r15
	mov	r12, rdi
	test	rax, rax
	jz	1f
	mov	qword ptr [r12], 0xBAD		/* registers leaked into the dispatcher */
	jmp	9f
1:	mov	rax, [r12]			/* the guest's rax = service number */
	cmp	rax, 0x100
	je	2f
	cmp	rax, 0x101
	je	3f
	mov	qword ptr [r12], -38
	jmp	9f
2:	mov	qword ptr [r12], 1234		/* "getpid" */
	jmp	9f
3:	mov	rdi, [r12 + 40]			/* guest rdi = buffer, in GUEST memory (aliased into this space) */
	mov	rsi, [r12 + 32]			/* guest rsi = length */
	mov	eax, 1				/* kernel SYS_WRITE */
	syscall
	mov	[r12], rax
9:	mov	eax, 4				/* SYS_MRET */
	syscall
disp_ok_end:

	.globl	disp_trivial_start, disp_trivial_end	/* return at once: measures the migration itself */
disp_trivial_start:
	mov	eax, 4
	syscall
disp_trivial_end:

	.globl	disp_peek_start, disp_peek_end		/* FAULT inside a portal: read kernel memory */
disp_peek_start:
	mov	rax, 0x100000
	mov	rax, [rax]
	mov	eax, 4
	syscall
disp_peek_end:

	.globl	disp_cli_start, disp_cli_end		/* FAULT inside a portal: privileged instruction */
disp_cli_start:
	cli
	mov	eax, 4
	syscall
disp_cli_end:

	.globl	disp_forge_start, disp_forge_end	/* FAULT: return with a forged frame nonce */
disp_forge_start:
	mov	qword ptr [rdi + 144], 0
	mov	eax, 4
	syscall
disp_forge_end:

	.globl	disp_reenter_start, disp_reenter_end	/* a dispatcher calling "portal" numbers gets the kernel, never a nested migration */
disp_reenter_start:
	mov	r12, rdi
	mov	r13d, 6
1:	mov	eax, 0x102
	syscall					/* -ENOSYS: the dispatcher's own syscalls are the kernel's */
	cmp	rax, -38
	jne	2f
	dec	r13d
	jnz	1b
	mov	qword ptr [r12], 777
	jmp	3f
2:	mov	qword ptr [r12], 0xBAD
3:	mov	eax, 4
	syscall
disp_reenter_end:

/* ------------------------------ F5: guests -------------------------------------------------------------------- */
	.globl	prog_portal_start, prog_portal_end
prog_portal_start:
	mov	rbx, 0x1111111111111111
	mov	rdx, 0x2222222222222222
	mov	rbp, 0x3333333333333333
	mov	r8,  0x4444444444444444
	mov	r9,  0x5555555555555555
	mov	r10, 0x6666666666666666
	mov	r12, 0x7777777777777777
	mov	r13, 0x8888888888888888
	mov	r14, 0x9999999999999999
	mov	r15, 0xAAAAAAAAAAAAAAAA
	mov	eax, 0x100			/* "getpid" through the dispatcher */
	syscall
	mov	rsi, rax			/* keep the result */
	mov	rax, 0x1111111111111111
	cmp	rbx, rax
	jne	9f
	mov	rax, 0x2222222222222222
	cmp	rdx, rax
	jne	9f
	mov	rax, 0x3333333333333333
	cmp	rbp, rax
	jne	9f
	mov	rax, 0x4444444444444444
	cmp	r8, rax
	jne	9f
	mov	rax, 0x5555555555555555
	cmp	r9, rax
	jne	9f
	mov	rax, 0x6666666666666666
	cmp	r10, rax
	jne	9f
	mov	rax, 0x7777777777777777
	cmp	r12, rax
	jne	9f
	mov	rax, 0x8888888888888888
	cmp	r13, rax
	jne	9f
	mov	rax, 0x9999999999999999
	cmp	r14, rax
	jne	9f
	mov	rax, 0xAAAAAAAAAAAAAAAA
	cmp	r15, rax
	jne	9f
	mov	r13, rsi			/* pid */
	mov	eax, 0x101			/* "write" through the dispatcher, which reads OUR memory */
	lea	rdi, [rip + 1f]
	mov	esi, 18
	syscall
	mov	eax, 2
	mov	rdi, r13
	syscall
9:	mov	eax, 2				/* a register did not survive the portal */
	mov	edi, 0xDEAD
	syscall
1:	.ascii	"hello via portal!\n"
prog_portal_end:

	.globl	prog_call_start, prog_call_end		/* one portal call, then exit(rax): for the fault-in-portal tests */
prog_call_start:
	mov	eax, 0x100
	syscall
	mov	rdi, rax
	mov	eax, 2
	syscall
prog_call_end:

	.globl	prog_readdisp_start, prog_readdisp_end	/* FAULT: the guest cannot see the dispatcher's memory */
prog_readdisp_start:
	mov	rax, 0x0000010000000000		/* DISP_BASE */
	mov	rax, [rax]
	mov	eax, 2
	xor	edi, edi
	syscall
prog_readdisp_end:

	.globl	prog_mretdirect_start, prog_mretdirect_end /* SYS_MRET from a guest: -EPERM */
prog_mretdirect_start:
	mov	eax, 4
	syscall
	mov	rdi, rax
	mov	eax, 2
	syscall
prog_mretdirect_end:

/* benchmarks: 4096 timed round trips, deltas stored at BENCH_VA.  lfence orders rdtsc; rdtscp waits for the syscall. */
.macro BENCH name, body
	.globl	prog_\name\()_start, prog_\name\()_end
prog_\name\()_start:
	mov	r13, 0x8000200000		/* BENCH_VA */
	xor	r14d, r14d
1:	lfence
	rdtsc
	shl	rdx, 32
	or	rax, rdx
	mov	r15, rax
	\body
	rdtscp
	shl	rdx, 32
	or	rax, rdx
	sub	rax, r15
	mov	[r13 + r14 * 8], rax
	inc	r14d
	cmp	r14d, 4096
	jb	1b
	mov	eax, 2
	xor	edi, edi
	syscall
prog_\name\()_end:
.endm
	BENCH b_empty, ""
	BENCH b_null, "mov eax, 3; syscall"
	BENCH b_portal, "mov eax, 0x102; syscall"

	.globl	prog_regfuzz_start, prog_regfuzz_end	/* 2000 portal calls, every register a different function of the iteration */
prog_regfuzz_start:
	xor	r11d, r11d
	mov	[rsp - 16], r11			/* iteration counter lives on the guest stack */
1:	mov	rax, [rsp - 16]
	mov	rcx, 0x9E3779B97F4A7C15
	imul	rax, rcx
	add	rax, 0x1234567
	mov	[rsp - 8], rax			/* seed */
	imul	rbx, rax, 3
	imul	rbp, rax, 5
	imul	r8,  rax, 7
	imul	r9,  rax, 11
	imul	r10, rax, 13
	imul	r12, rax, 17
	imul	r13, rax, 19
	imul	r14, rax, 23
	imul	r15, rax, 29
	imul	rdx, rax, 31
	mov	eax, 0x100
	syscall
	mov	rax, [rsp - 8]
	imul	rcx, rax, 3
	cmp	rbx, rcx
	jne	9f
	imul	rcx, rax, 5
	cmp	rbp, rcx
	jne	9f
	imul	rcx, rax, 7
	cmp	r8, rcx
	jne	9f
	imul	rcx, rax, 11
	cmp	r9, rcx
	jne	9f
	imul	rcx, rax, 13
	cmp	r10, rcx
	jne	9f
	imul	rcx, rax, 17
	cmp	r12, rcx
	jne	9f
	imul	rcx, rax, 19
	cmp	r13, rcx
	jne	9f
	imul	rcx, rax, 23
	cmp	r14, rcx
	jne	9f
	imul	rcx, rax, 29
	cmp	r15, rcx
	jne	9f
	imul	rcx, rax, 31
	cmp	rdx, rcx
	jne	9f
	mov	rax, [rsp - 16]
	inc	rax
	mov	[rsp - 16], rax
	cmp	rax, 2000
	jb	1b
	mov	eax, 2
	xor	edi, edi
	syscall
9:	mov	eax, 2
	mov	edi, 0xDEAD
	syscall
prog_regfuzz_end:

	.globl	prog_badrsp_start, prog_badrsp_end	/* FAULT: a garbage stack pointer across a portal call */
prog_badrsp_start:
	mov	rsp, 0x100000			/* a kernel address as "stack" */
	mov	eax, 0x100
	syscall				/* the kernel never touches the user stack: this must still return */
	push	rax				/* ...and THIS is the user's own fault */
	mov	eax, 2
	xor	edi, edi
	syscall
prog_badrsp_end:
