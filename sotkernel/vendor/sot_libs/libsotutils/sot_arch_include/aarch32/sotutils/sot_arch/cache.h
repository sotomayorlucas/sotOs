/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <sotapi/sotapi.h>

static inline int sot_ARCH_PageDirectory_Clean_Data(sot_cap_t root, sot_word_t start, sot_word_t end)
{
    return sot_ARM_PageDirectory_Clean_Data(root, start, end);
}

static inline int sot_ARCH_PageDirectory_Invalidate_Data(sot_cap_t root, sot_word_t start, sot_word_t end)
{
    return sot_ARM_PageDirectory_Invalidate_Data(root, start, end);
}

static inline int sot_ARCH_PageDirectory_CleanInvalidate_Data(sot_cap_t root, sot_word_t start, sot_word_t end)
{
    return sot_ARM_PageDirectory_CleanInvalidate_Data(root, start, end);
}

static inline int sot_ARCH_PageDirectory_Unify_Instruction(sot_cap_t root, sot_word_t start, sot_word_t end)
{
    return sot_ARM_PageDirectory_Unify_Instruction(root, start, end);
}

