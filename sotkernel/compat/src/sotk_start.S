	.intel_syntax noprefix
	.text
	.globl	_sotk_start
_sotk_start:
	and	rsp, -16
	call	sotk_root_entry
1:	ud2
	jmp	1b
