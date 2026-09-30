	.intel_syntax noprefix
	.text
	.globl	_start
_start:
	and	rsp, -16
	call	sotk_start_c
1:	ud2
	jmp	1b
