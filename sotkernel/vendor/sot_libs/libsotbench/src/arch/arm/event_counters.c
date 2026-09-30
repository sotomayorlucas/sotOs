/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "event_counters.h"

const char*
sotbench_arch_get_counter_description(counter_t counter)
{
    if (counter < 0) {
        return NULL;
    } else if (counter < sotbench_arch_get_num_counters()) {
        return sotbench_arch_event_counter_data[counter];
    } else if (counter < sotbench_cpu_get_num_counters()) {
        return sotbench_cpu_event_counter_data[counter];
    } else {
        return NULL;
    }
}
