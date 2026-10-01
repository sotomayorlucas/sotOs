/* The root task's entry: the kernel's glue (compat: _sotk_start) builds the boot information and jumps here with rdi = its address. */
#ifndef SOTOS_ROOT_STACK
#define SOTOS_ROOT_STACK 65536
#endif
.section .text
.global _sot_start
_sot_start:
	leaq __stack_top, %rsp
	xorl %ebp, %ebp
	call root_start_c
1:
	jmp 1b

.section .bss
.align 16
__stack_base:
	.space SOTOS_ROOT_STACK
__stack_top:
