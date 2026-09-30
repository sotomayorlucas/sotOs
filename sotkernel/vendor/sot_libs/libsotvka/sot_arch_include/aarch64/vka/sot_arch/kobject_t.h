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
    KOBJECT_PAGE_GLOBAL_DIRECTORY,
    KOBJECT_PAGE_UPPER_DIRECTORY,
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
        case sot_HugePageBits:
            return objectSize;
        default:
            return 0;
        }
    case KOBJECT_PAGE_UPPER_DIRECTORY:
        return sot_PUDBits;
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
        case sot_HugePageBits:
            return sot_ARM_HugePageObject;
        default:
            return -1;
        }
    case KOBJECT_PAGE_GLOBAL_DIRECTORY:
#if defined(CONFIG_ARM_HYPERVISOR_SUPPORT) && defined (CONFIG_ARM_PA_SIZE_BITS_40)
        /* This object type is invalid under this configuration. */
        return -1;
#else
        return sot_ARM_PageGlobalDirectoryObject;
#endif
    case KOBJECT_PAGE_UPPER_DIRECTORY:
        return sot_ARM_PageUpperDirectoryObject;
    default:
        /* Unknown object type. */
        ZF_LOGE("Unknown object type %d", type);
        return -1;
    }
}

