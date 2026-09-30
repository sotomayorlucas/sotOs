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
    KOBJECT_PML4,
    KOBJECT_PDPT,
    KOBJECT_FRAME,
    KOBJECT_MODE_NUM_TYPES,
};

typedef int kobject_t;

/*
 * Get the size (in bits) of the untyped memory required to
 * create an object of the given size.
 */
static inline sot_word_t x86_mode_kobject_get_size(kobject_t type, sot_word_t objectSize)
{
    switch (type) {
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_HugePageBits:
            return objectSize;
        default:
            return 0;
        }
    case KOBJECT_PDPT:
        return sot_PDPTBits;
    default:
        ZF_LOGE("Unknown object type");
        return 0;
    }
}

static inline sot_word_t x86_mode_kobject_get_type(kobject_t type, sot_word_t objectSize)
{
    switch (type) {
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_HugePageBits:
            return sot_X64_HugePageObject;
        default:
            return -1;
        }
    case KOBJECT_PML4:
        return sot_X64_PML4Object;
    case KOBJECT_PDPT:
        return sot_X86_PDPTObject;
    default:
        /* Unknown object type. */
        ZF_LOGE("Unknown object type %d", type);
        return -1;
    }
}

