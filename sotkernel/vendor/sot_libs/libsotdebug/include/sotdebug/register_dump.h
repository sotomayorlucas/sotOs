/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotdebug/arch/registers.h>

void sotdebug_dump_registers(sot_cap_t tcb);
void sotdebug_dump_registers_prefix(sot_cap_t tcb, char *prefix);
