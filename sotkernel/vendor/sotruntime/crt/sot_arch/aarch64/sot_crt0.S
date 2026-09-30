/*
 * Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sotruntime/gen_config.h>

.section .text
.global _sot_start
_sot_start:
	ldr x19, =__stack_top
	add sp, x19, #0
	bl __sot_start_root
	/* should not return */
1:
	b 1b

.section .bss
__stack_base:
	.align 16
	.space CONFIG_SOTRUNTIME_ROOT_STACK
__stack_top:
