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
#include <vka/sot_arch/kobject_t.h>

enum _x86_kobject_type {
    KOBJECT_IO_PAGETABLE = KOBJECT_MODE_NUM_TYPES,
    KOBJECT_PAGE_DIRECTORY,
    KOBJECT_PAGE_TABLE,
    KOBJECT_ARCH_NUM_TYPES,
};

/*
 * Get the size (in bits) of the untyped memory required to
 * create an object of the given size.
 */
static inline sot_word_t arch_kobject_get_size(kobject_t type, sot_word_t objectSize)
{
    switch (type) {
    case KOBJECT_IO_PAGETABLE:
        return sot_IOPageTableBits;
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_PageBits:
        case sot_LargePageBits:
            return objectSize;
        }
    /* If frame size was unknown fall through to default case as it
     * might be a mode specific frame size */
    default:
        return x86_mode_kobject_get_size(type, objectSize);
    }
}

static inline sot_word_t arch_kobject_get_type(int type, sot_word_t objectSize)
{
    switch (type) {
    case KOBJECT_PAGE_DIRECTORY:
        return sot_X86_PageDirectoryObject;
    case KOBJECT_PAGE_TABLE:
        return sot_X86_PageTableObject;
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_PageBits:
            return sot_X86_4K;
        case sot_LargePageBits:
            return sot_X86_LargePageObject;
        default:
            return x86_mode_kobject_get_type(type, objectSize);
        }
    case KOBJECT_IO_PAGETABLE:
        return sot_X86_IOPageTableObject;
    default:
        return x86_mode_kobject_get_type(type, objectSize);
    }
}

