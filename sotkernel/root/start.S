	.intel_syntax noprefix
	.section .text
	.globl	_start
_start:
	/* the kernel enters with rdi = boot info and a valid stack; SysV wants rsp % 16 == 8 at a call */
	and	rsp, -16
	call	_start_c
1:	ud2
	jmp	1b
