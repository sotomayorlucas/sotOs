/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once
#include <sotapi/config.h>
#include <sotapi/types.h>
#include <sotapi/macros.h>
#include <sotapi/invocation.h>
#include <sotapi/constants.h>
#include <interfaces/sot_client.h>

/*
 * This file specifies virtual implementations of older invocations
 * that can be aliased directly to new invocations.
 */

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE sot_err_t sot_SchedControl_Configure(sot_SchedControl _service, sot_SchedContext schedcontext,
                                                      sot_Time budget, sot_Time period, sot_word_t extra_refills, sot_word_t badge)
{
    return sot_SchedControl_ConfigureFlags(_service, schedcontext, budget, period, extra_refills, badge,
                                            sot_SchedContext_NoFlag);
}
#endif
