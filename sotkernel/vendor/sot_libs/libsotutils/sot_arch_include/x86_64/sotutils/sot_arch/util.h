/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <stdint.h>
#include <sotapi/sotapi.h>

#define EXCEPT_IPC_SYS_MR_IP EXCEPT_IPC_SYS_MR_RIP

static inline void sotutils_set_instruction_pointer(sot_UserContext *regs,
                                                     sot_word_t value)
{
    regs->rip = value;
}

static inline sot_word_t sotutils_get_instruction_pointer(sot_UserContext regs)
{
    return regs.rip;
}

static inline sot_word_t sotutils_get_sp(sot_UserContext regs)
{
    return regs.rsp;
}

static inline void sotutils_set_stack_pointer(sot_UserContext *regs,
                                               sot_word_t value)
{
    regs->rsp = value;
}
