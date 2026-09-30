/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <autoconf.h>
#include <sotvka/gen_config.h>
#include <vka/vka.h>
#include <vka/kobject_t.h>
#include <utils/util.h>

static inline int vka_alloc_vspace_root(vka_t *vka, vka_object_t *result)
{
    return vka_alloc_page_directory(vka, result);
}

/*
 * Get the size (in bits) of the untyped memory required to create an object of
 * the given size.
 */
static inline unsigned long vka_arm_mode_get_object_size(sot_word_t objectType)
{
    switch (objectType) {
    case sot_ARM_SectionObject:
        return sot_SectionBits;
    case sot_ARM_SuperSectionObject:
        return sot_SuperSectionBits;
    case sot_ARM_PageDirectoryObject:
        return sot_PageDirBits;
    default:
        /* Unknown object type. */
        ZF_LOGE("Unknown object type");
        return -1;
    }
}

