/* Program entry: the kernel starts the thread with rsp at argc (see sot/stack.h). */
.section .text
.global _start
_start:
	xorl %ebp, %ebp
	movq %rsp, %rdi
	andq $-16, %rsp
	call sotrt_start_c
1:
	jmp 1b
