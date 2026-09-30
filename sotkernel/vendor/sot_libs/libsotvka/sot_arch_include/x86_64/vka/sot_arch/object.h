/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <vka/vka.h>
#include <vka/kobject_t.h>
#include <utils/util.h>

static inline int vka_alloc_pml4(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, kobject_get_type(KOBJECT_PML4, 0), sot_PML4Bits, result);
}

static inline int vka_alloc_pdpt(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_object(vka, kobject_get_type(KOBJECT_PDPT, 0), sot_PDPTBits, result);
}

LEAKY(pml4)
LEAKY(pdpt)

static inline int vka_alloc_vspace_root(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_pml4(vka, result);
}

static inline unsigned long
vka_x86_mode_get_object_size(sot_word_t objectType)
{
    switch (objectType) {
    case sot_X64_HugePageObject:
        return sot_HugePageBits;
    case sot_X86_PDPTObject:
        return sot_PDPTBits;
    case sot_X64_PML4Object:
        return sot_PML4Bits;
    default:
        /* Unknown object type. */
        ZF_LOGE("Unknown object type %ld", (long)objectType);
        return -1;
    }
}

