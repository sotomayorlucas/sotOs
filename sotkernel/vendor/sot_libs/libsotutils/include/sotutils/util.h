/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <autoconf.h>
#include <sotutils/gen_config.h>
#include <assert.h>
#include <stdint.h>

#include <utils/util.h>

#include <vspace/page.h>
#include <sotutils/arch/util.h>
#include <sotutils/sot_zf_logif.h>
#include <sotutils/strerror.h>

/* Number of words in 64bits */
#define SOTUTILS_64_WORDS (sizeof(uint64_t) / sizeof(sot_word_t))

/*
 * Get a 64bit value from the ipc buffer, starting from offset.
 * Assumes the low bits are in the first register and so on.
 *
 * @param offset the offser in the ipc buffer to start reading MRs at.
 * @return the 64bit value read from the ipc buffer.
 */
static inline uint64_t sotutils_64_get_mr(sot_word_t offset)
{
    uint64_t result = sot_GetMR(offset);

    if (SOTUTILS_64_WORDS == 2) {
        result += (((uint64_t) sot_GetMR(offset + 1)) << 32llu);
    }

    return result;
}

/*
 * Set the correct MRs for a 64bit value. SOTUTILS_WORDS_IN_64 MRs will be used.
 *
 * @param offset offset in the IPC buffer to start setting MRs at.
 * @param value the value to set
 */
static inline void sotutils_64_set_mr(sot_word_t offset, uint64_t value)
{
    sot_SetMR(offset, (sot_word_t) value);
    if (SOTUTILS_64_WORDS == 2) {
        sot_SetMR(offset + 1, (sot_word_t)(value >> 32llu));
    }
    assert(sotutils_64_get_mr(offset) == value);
}

