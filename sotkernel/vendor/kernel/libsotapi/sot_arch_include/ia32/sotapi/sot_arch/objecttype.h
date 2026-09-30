/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

typedef enum _mode_object {
    sot_ModeObjectTypeCount = sot_NonArchObjectTypeCount,
} sot_ModeObjectType;

#define sot_IA32_PDPTObject 0xffffffff
