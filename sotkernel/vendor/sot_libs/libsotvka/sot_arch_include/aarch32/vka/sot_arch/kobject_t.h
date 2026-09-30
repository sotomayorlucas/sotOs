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

enum _arm_mode_kobject_type {
    KOBJECT_FRAME = 0,
    KOBJECT_MODE_NUM_TYPES,
};

typedef int kobject_t;

/*
 * Get the size (in bits) of the untyped memory required to
 * create an object of the given size
 */
static inline sot_word_t arm_mode_kobject_get_size(kobject_t type, sot_word_t objectSize)
{
    switch (type) {
    /* ARM-specific frames. */
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_SectionBits:
        case sot_SuperSectionBits:
            return objectSize;
        default:
            return 0;
        }
    default:
        /* Unknown object type. */
        ZF_LOGE("Unknown object type");
        return 0;
    }
}

static inline sot_word_t arm_mode_kobject_get_type(kobject_t type, sot_word_t objectSize)
{
    switch (type) {
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_SectionBits:
            return sot_ARM_SectionObject;
        case sot_SuperSectionBits:
            return sot_ARM_SuperSectionObject;
        default:
            return -1;
        }
    default:
        /* Unknown object type. */
        ZF_LOGE("Unknown object type");
        return -1;
    }
}

