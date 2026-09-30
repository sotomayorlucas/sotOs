/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

#define SOT_MAPPING_LOOKUP_LEVEL 2

#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
#define SOT_MAPPING_LOOKUP_NO_PT 21
#else
#define SOT_MAPPING_LOOKUP_NO_PT 20
#endif

LIBSOT_INLINE_FUNC sot_word_t sot_MappingFailedLookupLevel(void)
{
    return sot_GetMR(SOT_MAPPING_LOOKUP_LEVEL);
}
