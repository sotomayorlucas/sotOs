/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

typedef enum _mode_object {
    sot_X86_PDPTObject = sot_NonArchObjectTypeCount,
    sot_X64_PML4Object,
#ifdef CONFIG_HUGE_PAGE
    sot_X64_HugePageObject,
#endif
    sot_ModeObjectTypeCount
} sot_seL4ArchObjectType;

/* allow sot_X86_PDPTObject and sot_IA32_PDPTObject to be used interchangeable */
#define sot_IA32_PDPTObject sot_X86_PDPTObject

#ifndef CONFIG_HUGE_PAGE
#define sot_X64_HugePageObject 0xfffffffe
#endif
