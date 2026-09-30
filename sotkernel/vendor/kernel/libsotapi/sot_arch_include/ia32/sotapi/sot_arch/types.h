/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/simple_types.h>

/* User context as used by sot_TCB_ReadRegisters / sot_TCB_WriteRegisters */
typedef struct sot_UserContext_ {
    /* frameRegisters */
    sot_word_t eip, esp, eflags, eax, ebx, ecx, edx, esi, edi, ebp;
    /* gpRegisters */
    sot_word_t fs_base, gs_base;
} sot_UserContext;
