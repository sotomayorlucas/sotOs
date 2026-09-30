/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <stdint.h>
#include <sotapi/sotapi.h>
#include <sotapi/faults.h>
#include <sotutils/sot_arch/util.h>
#include <utils/arith.h>

#define ARCH_SYSCALL_INSTRUCTION_SIZE 2

static inline int
sotutils_is_read_fault(void)
{
    sot_word_t fsr = sot_GetMR(sot_VMFault_FSR);
    return (fsr & (BIT(1))) == 0;
}

