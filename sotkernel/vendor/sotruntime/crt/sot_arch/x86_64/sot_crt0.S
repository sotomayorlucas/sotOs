/*
 * Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sotruntime/gen_config.h>

.section .text
.global _sot_start
_sot_start:
	leaq __stack_top, %rsp
	movq %rsp, %rbp
	/*
	 * GCC expects that a C function is always entered via a call
	 * instruction and that the stack is 16-byte aligned before such an
	 * instruction (leaving it 16-byte aligned + 1 word from the
	 * implicit push when the function is entered).
	 *
	 * If additional items are pushed onto the stack, the stack must be
	 * manually re-aligned before the call instruction to
	 * __sot_start_c.
	 */
	subq $0x8, %rsp
	push %rbp
	call __sot_start_root

	/* should not return */
1:
	jmp  1b

.section .bss
__stack_base:
	.align 16
	.space CONFIG_SOTRUNTIME_ROOT_STACK
__stack_top:
