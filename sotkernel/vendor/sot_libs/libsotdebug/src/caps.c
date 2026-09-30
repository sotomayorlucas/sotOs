/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <autoconf.h>
#include <sotdebug/gen_config.h>
#include <sotdebug/debug.h>
#include <sotapi/sotapi.h>
#include <stdio.h>

void debug_cap_identify(sot_cap_t cap)
{
#ifdef CONFIG_DEBUG_BUILD
    int type = sot_DebugCapIdentify(cap);
    printf("Cap %"SOT_PRIu_word" has type %d\n", cap, type);
#else
    printf("DEBUG_BUILD not set, can't get type of cap %"SOT_PRIu_word"\n", cap);
#endif
}
