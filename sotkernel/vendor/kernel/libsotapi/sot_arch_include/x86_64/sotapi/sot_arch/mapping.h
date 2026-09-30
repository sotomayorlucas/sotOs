/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once
#define SOT_MAPPING_LOOKUP_LEVEL 2
#define SOT_MAPPING_LOOKUP_NO_PT 21
#define SOT_MAPPING_LOOKUP_NO_PD 30
#define SOT_MAPPING_LOOKUP_NO_PDPT 39

LIBSOT_INLINE_FUNC sot_word_t sot_MappingFailedLookupLevel(void)
{
    return sot_GetMR(SOT_MAPPING_LOOKUP_LEVEL);
}


