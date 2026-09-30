/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <stdint.h>
#include <sotapi/sotapi.h>

#define EXCEPT_IPC_SYS_MR_IP EXCEPT_IPC_SYS_MR_RIP
#define ARCH_SYSCALL_INSTRUCTION_SIZE 4

static inline int sotutils_is_read_fault(void)
{
    sot_word_t fsr = sot_GetMR(sot_VMFault_FSR);
    return (fsr == 1 || fsr == 2 || fsr == 5);
}

static inline void sotutils_set_instruction_pointer(sot_UserContext *regs,
                                                     sot_word_t value)
{
    regs->pc = value;
}

static inline sot_word_t sotutils_get_instruction_pointer(sot_UserContext regs)
{
    return regs.pc;
}

static inline sot_word_t sotutils_get_sp(sot_UserContext regs)
{
    return regs.sp;
}

static inline void sotutils_set_stack_pointer(sot_UserContext *regs,
                                               sot_word_t value)
{
    regs->sp = value;
}
