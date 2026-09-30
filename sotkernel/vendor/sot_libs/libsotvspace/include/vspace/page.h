/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <utils/arith.h>

#include <vspace/arch/page.h>

#define SOT_NUM_PAGE_SIZES ((int) ARRAY_SIZE(sot_page_sizes))

static inline bool
sot_valid_size_bits(size_t size_bits)
{
    for (int i = 0; i < SOT_NUM_PAGE_SIZES && size_bits >= sot_page_sizes[i]; i++) {
        /* sanity check, sot_page_sizes should be ordered */
        if (i > 0) {
            assert(sot_page_sizes[i - 1] < sot_page_sizes[i]);
        }
        if (size_bits == sot_page_sizes[i]) {
            return true;
        }
    }

    return false;
}

static inline int
sot_page_size_bits_for_memory_region(size_t size_bytes) {
    int frame_size_index = 0;
    /* find the largest reasonable frame size */
    while (frame_size_index + 1 < SOT_NUM_PAGE_SIZES) {
        if (size_bytes >> sot_page_sizes[frame_size_index + 1] == 0) {
            break;
        }
        frame_size_index++;
    }
    return sot_page_sizes[frame_size_index];
}

