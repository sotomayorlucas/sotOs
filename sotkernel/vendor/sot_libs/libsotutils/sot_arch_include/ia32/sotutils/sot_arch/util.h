/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <stdint.h>
#include <sotapi/sotapi.h>
#include <sotapi/faults.h>

#define EXCEPT_IPC_SYS_MR_IP EXCEPT_IPC_SYS_MR_EIP

static inline void sotutils_set_instruction_pointer(sot_UserContext *regs, sot_word_t value)
{
    regs->eip = value;
}

static inline sot_word_t sotutils_get_instruction_pointer(sot_UserContext regs)
{
    return regs.eip;
}

static inline sot_word_t sotutils_get_sp(sot_UserContext regs)
{
    return regs.esp;
}

static inline void sotutils_set_stack_pointer(sot_UserContext *regs, sot_word_t value)
{
    regs->esp = value;
}
