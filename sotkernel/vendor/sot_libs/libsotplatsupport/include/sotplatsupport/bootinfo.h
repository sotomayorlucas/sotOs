/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/sotapi.h>
#include <sotapi/macros.h>

/* Helper function for pulling the bootinfo pointer out of the environment. */
sot_BootInfo *platsupport_get_bootinfo(void);

/* Helper function for getting the value of sot_CapInitThreadTCB, which is an enum,
 * into assembly */
sot_cap_t sotps_get_sot_CapInitThreadTCB(void);
