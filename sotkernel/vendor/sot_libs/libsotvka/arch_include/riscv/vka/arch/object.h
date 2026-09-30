/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <vka/vka.h>
#include <vka/kobject_t.h>
#include <utils/util.h>

static inline int vka_alloc_vspace_root(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, kobject_get_type(KOBJECT_PAGE_TABLE, 0), sot_PageTableBits, result);
}


static inline unsigned long
vka_arch_get_object_size(sot_word_t objectType)
{
    switch (objectType) {
    case sot_RISCV_4K_Page:
        return sot_PageBits;
    case sot_RISCV_Mega_Page:
        return sot_LargePageBits;
#if CONFIG_PT_LEVELS > 2
    case sot_RISCV_Giga_Page:
        return sot_HugePageBits;
#endif
#if CONFIG_PT_LEVELS > 3
    case sot_RISCV_Tera_Page:
        return sot_TeraPageBits;
#endif
    case sot_RISCV_PageTableObject:
        return sot_PageTableBits;

    default:
         ZF_LOGE("Unknown object type %ld", (long)objectType);
         return -1;
    }
}

