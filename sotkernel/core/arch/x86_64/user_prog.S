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
