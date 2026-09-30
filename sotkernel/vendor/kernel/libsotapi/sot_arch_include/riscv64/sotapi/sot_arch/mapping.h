/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 * Copyright 2015, 2016 Hesham Almatary <heshamelmatary@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once
#include <sotapi/config.h>

#include <sotapi/sot_arch/mapping.h>

#define SOT_MAPPING_LOOKUP_LEVEL 2

LIBSOT_INLINE_FUNC sot_word_t sot_MappingFailedLookupLevel()
{
    return sot_GetMR(SOT_MAPPING_LOOKUP_LEVEL);
}

#define SOT_MAPPING_LOOKUP_NO_PT 21
