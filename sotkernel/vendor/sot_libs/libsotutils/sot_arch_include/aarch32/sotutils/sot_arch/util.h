/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <autoconf.h>
#include <sotutils/gen_config.h>
#include <sotapi/sotapi.h>
#include <utils/arith.h>

#define ARCH_SYSCALL_INSTRUCTION_SIZE 4

static inline int sotutils_is_read_fault(void)
{
    sot_word_t fsr = sot_GetMR(sot_VMFault_FSR);
#if defined(CONFIG_ARM_HYPERVISOR_SUPPORT)
    return (fsr & (BIT(6))) == 0;
#else
    return (fsr & (BIT(11))) == 0;
#endif
}

static inline void sotutils_set_instruction_pointer(sot_UserContext *regs, sot_word_t value)
{
    regs->pc = value;
}

static inline sot_word_t sotutils_get_instruction_pointer(sot_UserContext regs)
{
    return regs.pc;
}

static inline void sotutils_set_stack_pointer(sot_UserContext *regs, sot_word_t value)
{
    regs->sp = value;
}

static inline void sotutils_set_arg0(sot_UserContext *regs, sot_word_t value)
{
    regs->r0 = value;
}

static inline sot_word_t sotutils_get_sp(sot_UserContext regs)
{
    return regs.sp;
}

