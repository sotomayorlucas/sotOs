/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

typedef enum _object {
    sot_ARM_SmallPageObject = sot_ModeObjectTypeCount,
    sot_ARM_LargePageObject,
#ifdef CONFIG_ARCH_AARCH32
    sot_ARM_SectionObject,
    sot_ARM_SuperSectionObject,
#endif
    sot_ARM_PageTableObject,
#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
    sot_ARM_VCPUObject,
#endif
#ifdef CONFIG_TK1_SMMU
    sot_ARM_IOPageTableObject,
#endif
    sot_ObjectTypeCount
} sot_ArchObjectType;

typedef sot_word_t object_t;

#ifndef CONFIG_ARM_HYPERVISOR_SUPPORT
#define sot_ARM_VCPUObject 0xfffe
#endif

#ifndef CONFIG_TK1_SMMU
#define sot_ARM_IOPageTableObject 0xffff
#endif
