/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <autoconf.h>

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

#include <sotapi/sotapi.h>

#include <simple-default/simple-default.h>

#include <vspace/page.h>

sot_err_t simple_default_get_irq(void *data, int irq, sot_CNode root, sot_word_t index, uint8_t depth)
{
    return sot_IRQControl_Get(sot_CapIRQControl, irq, root, index, depth);
}

sot_err_t simple_default_get_irq_trigger(void *data, int irq, int trigger, UNUSED int core, sot_CNode root,
                                          sot_word_t index, uint8_t depth)
{
    return sot_IRQControl_GetTrigger(sot_CapIRQControl, irq, trigger, root, index, depth);
}

void simple_default_init_arch_simple(arch_simple_t *simple, void *data)
{
    simple->data = data;
    simple->irq = simple_default_get_irq;
    simple->irq_trigger = simple_default_get_irq_trigger;
}

