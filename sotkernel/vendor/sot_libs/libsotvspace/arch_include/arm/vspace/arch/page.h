/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <autoconf.h>
#include <stddef.h>
#include <utils/attribute.h>
#include <sotapi/sotapi.h>

/* ordered list of page sizes for this architecture */
static const UNUSED size_t sot_page_sizes[] = {
    sot_PageBits,
    sot_LargePageBits,
#if defined(CONFIG_ARCH_AARCH32)
    sot_SectionBits,
    sot_SuperSectionBits
#elif defined(CONFIG_ARCH_AARCH64)
    sot_HugePageBits
#endif
};

#define sot_ARCH_Uncached_VMAttributes 0

#define sot_ARCH_Page_Map             sot_ARM_Page_Map
#define sot_ARCH_Page_MapIO           sot_ARM_Page_MapIO
#define sot_ARCH_Page_Unmap           sot_ARM_Page_Unmap
#define sot_ARCH_Page_GetAddress      sot_ARM_Page_GetAddress
#define sot_ARCH_Page_GetAddress_t    sot_ARM_Page_GetAddress_t
#define sot_ARCH_PageTable_Map        sot_ARM_PageTable_Map
#define sot_ARCH_IOPageTable_Map      sot_ARM_IOPageTable_Map
#define sot_ARCH_PageTable_Unmap      sot_ARM_PageTable_Unmap
#define sot_ARCH_ASIDPool_Assign      sot_ARM_ASIDPool_Assign
#define sot_ARCH_ASIDControl_MakePool sot_ARM_ASIDControl_MakePool
#define sot_ARCH_PageTableObject      sot_ARM_PageTableObject
#define sot_ARCH_PageDirectoryObject  sot_ARM_PageDirectoryObject
#define sot_ARCH_Default_VMAttributes sot_ARM_Default_VMAttributes
#define sot_ARCH_VMAttributes         sot_ARM_VMAttributes
#define sot_ARCH_4KPage               sot_ARM_SmallPageObject
#define sot_ARCH_LargePageObject      sot_ARM_LargePageObject
/* for the size of a large page use sot_LargePageBits */
#define ARCHPageGetAddress             ARMPageGetAddress

