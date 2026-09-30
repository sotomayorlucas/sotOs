/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/types.h>
#include <sotapi/bootinfo_types.h>
#include <sotapi/macros.h>

void sot_InitBootInfo(sot_BootInfo *bi)
SOT_DEPRECATED("libsotapi management of bootinfo is deprecated, see the BootInfo Frame section of the manual");
sot_BootInfo *sot_GetBootInfo(void)
SOT_DEPRECATED("libsotapi management of bootinfo is deprecated, see the BootInfo Frame section of the manual");

