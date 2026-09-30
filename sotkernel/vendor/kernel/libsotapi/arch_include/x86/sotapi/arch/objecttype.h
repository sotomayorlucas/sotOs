/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

typedef enum _object {
    sot_X86_4K = sot_ModeObjectTypeCount,
    sot_X86_LargePageObject,
    sot_X86_PageTableObject,
    sot_X86_PageDirectoryObject,
#ifdef CONFIG_IOMMU
    sot_X86_IOPageTableObject,
#endif
#ifdef CONFIG_VTX
    sot_X86_VCPUObject,
    sot_X86_EPTPML4Object,
    sot_X86_EPTPDPTObject,
    sot_X86_EPTPDObject,
    sot_X86_EPTPTObject,
#endif
    sot_ObjectTypeCount
} sot_ArchObjectType;
typedef sot_word_t object_t;

#ifndef CONFIG_IOMMU
#define sot_X86_IOPageTableObject 0xffffff
#endif

#ifndef CONFIG_VTX
#define sot_X86_VCPUObject 0xfffffe
#define sot_X86_EPTPML4Object 0xfffffd
#define sot_X86_EPTPDPTObject 0xfffffc
#define sot_X86_EPTPDObject 0xfffffb
#define sot_X86_EPTPTObject 0xfffffa
#endif
