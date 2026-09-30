/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <vspace/page.h>
#include <utils/arith.h>

#define UTILS_NUM_PAGE_SIZES SOT_NUM_PAGE_SIZES

static inline DEPRECATED("Use sot_valid_size_bits") bool
utils_valid_size_bits(size_t size_bits)
{
    return sot_valid_size_bits(size_bits);
}

