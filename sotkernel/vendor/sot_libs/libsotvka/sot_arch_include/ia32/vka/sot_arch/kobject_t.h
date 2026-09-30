/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/types.h>
#include <assert.h>
#include <autoconf.h>
#include <sotvka/gen_config.h>
#include <utils/util.h>

enum _x86_mode_kobject_type {
    KOBJECT_PDPT,
    KOBJECT_FRAME,
    KOBJECT_MODE_NUM_TYPES,
};

typedef int kobject_t;

/*
 * Get the size (in bits) of the untyped memory required to
 * create an object of the given size.
 */
static inline sot_word_t x86_mode_kobject_get_size(kobject_t type, sot_word_t UNUSED objectSize)
{
    switch (type) {
    case KOBJECT_PDPT:
        return sot_PDPTBits;
    default:
        ZF_LOGE("Unknown object type");
        return 0;
    }
}

static inline sot_word_t x86_mode_kobject_get_type(kobject_t type, sot_word_t UNUSED objectSize)
{
    switch (type) {
    case KOBJECT_PDPT:
        return sot_IA32_PDPTObject;
    default:
        /* Unknown object type. */
        ZF_LOGE("Unknown object type %d", type);
        return -1;
    }
}

