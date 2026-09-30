/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#pragma once

#include <sotbench/sotbench.h>
#include "../../event_counters.h"

#define EVENT_COUNTER_FORMAT(id, name) [id] = name

extern const char* const sotbench_arch_event_counter_data[];
extern const char* const sotbench_cpu_event_counter_data[];

extern int sotbench_arch_get_num_counters(void);
extern int sotbench_cpu_get_num_counters(void);
