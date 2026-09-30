/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/simple_types.h>

typedef sot_cap_t sot_ARM_VSpace;

typedef struct sot_UserContext_ {
    /* frame registers */
    sot_word_t pc, sp, spsr, x0, x1, x2, x3, x4, x5, x6, x7, x8, x16, x17, x18, x29, x30;
    /* other integer registers */
    sot_word_t x9, x10, x11, x12, x13, x14, x15, x19, x20, x21, x22, x23, x24, x25, x26, x27, x28;
    /* Thread ID registers */
    sot_word_t tpidr_el0, tpidrro_el0;
} sot_UserContext;

typedef struct sot_ARM_SMCContext_ {
    /* register arguments */
    sot_word_t x0, x1, x2, x3, x4, x5, x6, x7;
} sot_ARM_SMCContext;
