/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/simple_types.h>

typedef sot_cap_t sot_X64_PML4;

/* User context as used by sot_TCB_ReadRegisters / sot_TCB_WriteRegisters */

typedef struct sot_UserContext_ {
    sot_word_t rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi, rbp,
              r8, r9, r10, r11, r12, r13, r14, r15;
    sot_word_t fs_base, gs_base;
} sot_UserContext;
