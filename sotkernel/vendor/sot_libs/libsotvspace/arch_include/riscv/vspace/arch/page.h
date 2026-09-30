/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <autoconf.h>
#include <stddef.h>
#include <utils/attribute.h>
#include <sotapi/sot_arch/constants.h>

/* ordered list of page sizes for this architecture */
static const UNUSED size_t sot_page_sizes[] = {
    sot_PageBits,
    sot_LargePageBits,
#if CONFIG_PT_LEVELS > 2
    sot_HugePageBits,
#endif
#if CONFIG_PT_LEVELS > 3
    sot_TeraPageBits,
#endif
};

#define sot_ARCH_Page_Map             sot_RISCV_Page_Map
#define sot_ARCH_Page_Unmap           sot_RISCV_Page_Unmap
#define sot_ARCH_Page_GetAddress      sot_RISCV_Page_GetAddress
#define sot_ARCH_Page_GetAddress_t    sot_RISCV_Page_GetAddress_t
#define sot_ARCH_PageTable_Map        sot_RISCV_PageTable_Map
#define sot_ARCH_PageTable_Unmap      sot_RISCV_PageTable_Unmap
#define sot_ARCH_ASIDPool_Assign      sot_RISCV_ASIDPool_Assign
#define sot_ARCH_ASIDControl_MakePool sot_RISCV_ASIDControl_MakePool
#define sot_ARCH_PageTableObject      sot_RISCV_PageTableObject
#define sot_ARCH_PageDirectoryObject  sot_RISCV_PageTableObject
#define sot_ARCH_Default_VMAttributes sot_RISCV_Default_VMAttributes
#define sot_ARCH_VMAttributes         sot_RISCV_VMAttributes
#define sot_ARCH_4KPage               sot_RISCV_4K_Page
#define sot_ARCH_Uncached_VMAttributes 0
#define sot_ARCH_LargePageObject      sot_RISCV_Mega_Page
/* for size of a large page object use sot_LargePageBits */
#define ARCHPageGetAddress             RISCVPageGetAddress
