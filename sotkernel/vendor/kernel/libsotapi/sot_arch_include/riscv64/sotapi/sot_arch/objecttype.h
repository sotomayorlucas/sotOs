/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 * Copyright 2015, 2016 Hesham Almatary <heshamelmatary@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

typedef enum _mode_object {
    sot_RISCV_Giga_Page = sot_NonArchObjectTypeCount,
#if CONFIG_PT_LEVELS > 3
    sot_RISCV_Tera_Page,
#endif
    sot_ModeObjectTypeCount
} sot_ModeObjectType;

#if CONFIG_PT_LEVELS <= 3
#define sot_RISCV_Tera_Page 0xffffffff
#endif
