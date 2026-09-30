/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sotbench/sotbench.h>
#include "event_counters.h"

const char*
sotbench_get_counter_description(counter_t counter)
{
    return sotbench_arch_get_counter_description(counter);
}
