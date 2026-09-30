/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <sotapi/types.h>
#include <assert.h>
#include <autoconf.h>
#include <sotvka/gen_config.h>
#include <utils/util.h>

#define sot_PageDirBits sot_PageTableBits

enum _riscv_kobject_type {
    KOBJECT_PAGE_DIRECTORY,
    KOBJECT_PAGE_TABLE,
    KOBJECT_FRAME,
    KOBJECT_ARCH_NUM_TYPES,
};
typedef int kobject_t;

/*
 * Get the size (in bits) of the untyped memory required to
 * create an object of the given size.
 */
static inline sot_word_t arch_kobject_get_size(kobject_t type, sot_word_t objectSize)
{
    switch (type) {
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_PageBits:
        case sot_LargePageBits:
            return objectSize;
        }
    /* If frame size was unknown fall through to default case as it
     * might be a mode specific frame size */
    default:
        ZF_LOGE("Unknown object type");
        return 0;
    }
}


static inline sot_word_t arch_kobject_get_type(int type, sot_word_t objectSize)
{
    switch (type) {
    case KOBJECT_PAGE_DIRECTORY:
    case KOBJECT_PAGE_TABLE:
        return sot_RISCV_PageTableObject;
    case KOBJECT_FRAME:
        switch (objectSize) {
        case sot_PageBits:
            return sot_RISCV_4K_Page;
        case sot_LargePageBits:
            return sot_RISCV_Mega_Page;
#if CONFIG_PT_LEVELS > 2
        case sot_HugePageBits:
            return sot_RISCV_Giga_Page;
#endif
#if CONFIG_PT_LEVELS > 3
        case sot_TeraPageBits:
            return sot_RISCV_Tera_Page;
#endif
        default:
            ZF_LOGE("Unknown frame size %zu", (size_t) objectSize);
            return -1;
        }
    default:
        ZF_LOGE("Unknown object type %d", type);
        return -1;
    }
}


