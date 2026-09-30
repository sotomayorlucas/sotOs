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
#ifdef CONFIG_HUGE_PAGE
    sot_HugePageBits,
#endif
};

#define sot_ARCH_Page_Map             sot_X86_Page_Map
#define sot_ARCH_Page_MapIO           sot_X86_Page_MapIO
#define sot_ARCH_Page_Unmap           sot_X86_Page_Unmap
#define sot_ARCH_Page_GetAddress      sot_X86_Page_GetAddress
#define sot_ARCH_Page_GetAddress_t    sot_X86_Page_GetAddress_t
#define sot_ARCH_PageTable_Map        sot_X86_PageTable_Map
#define sot_ARCH_IOPageTable_Map      sot_X86_IOPageTable_Map
#define sot_ARCH_PageTable_Unmap      sot_X86_PageTable_Unmap
#define sot_ARCH_ASIDPool_Assign      sot_X86_ASIDPool_Assign
#define sot_ARCH_ASIDControl_MakePool sot_X86_ASIDControl_MakePool
#define sot_ARCH_PageTableObject      sot_X86_PageTableObject
#define sot_ARCH_PageDirectoryObject  sot_X86_PageDirectoryObject
#define sot_ARCH_Default_VMAttributes sot_X86_Default_VMAttributes
#define sot_ARCH_VMAttributes         sot_X86_VMAttributes
#define sot_ARCH_4KPage               sot_X86_4K
#define sot_ARCH_Uncached_VMAttributes sot_X86_CacheDisabled
#define sot_ARCH_LargePageObject      sot_X86_LargePageObject
/* for size of a large page object use sot_LargePageBits */
#define ARCHPageGetAddress             X86PageGetAddress

