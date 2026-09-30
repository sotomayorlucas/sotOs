/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 * Copyright 2015, 2016 Hesham Almatary <heshamelmatary@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

typedef enum _object {
    sot_RISCV_4K_Page = sot_ModeObjectTypeCount,
    sot_RISCV_Mega_Page,
    sot_RISCV_PageTableObject,
    sot_ObjectTypeCount
} sot_ArchObjectType;

typedef sot_word_t object_t;
