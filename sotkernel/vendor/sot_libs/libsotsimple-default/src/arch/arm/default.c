/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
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
#if CONFIG_MAX_NUM_NODES > 1
    return sot_IRQControl_GetTriggerCore(sot_CapIRQControl, irq, trigger, root, index, depth, core);
#else
    return sot_IRQControl_GetTrigger(sot_CapIRQControl, irq, trigger, root, index, depth);
#endif
}

#ifdef CONFIG_TK1_SMMU
sot_err_t simple_default_get_iospace_cap_count(void *data, int *count)
{
    sot_BootInfo *bi = data;
    sot_SlotRegion reg;

    if (!bi) {
        ZF_LOGE("BootInfo pointer is NULL");
        *count = 0;
        return sot_InvalidArgument;
    }

    reg = bi->ioSpaceCaps;

    if (reg.end <= reg.start) {
        ZF_LOGE("BootInfo for iospace caps is incorrect");
        *count = 0;
        return sot_InvalidArgument;
    }

    *count = reg.end - reg.start;
    return sot_NoError;
}

sot_cap_t simple_default_get_iospace_nth_cap(void *data, int n)
{
    sot_BootInfo *bi = data;
    sot_SlotRegion reg;
    sot_cap_t cap;

    if (!bi) {
        ZF_LOGE("BootInfo pointer is NULL");
        return sot_CapNull;
    }

    reg = bi->ioSpaceCaps;

    if (reg.end <= reg.start) {
        ZF_LOGE("BootInfo for iospace caps is incorrect");
        return sot_CapNull;
    }

    cap = reg.start;
    cap += n;

    if (cap >= reg.end || cap < reg.start) {
        ZF_LOGE("Invalid IOSpace cap");
        return sot_CapNull;
    }

    return cap;
}

#endif

void simple_default_init_arch_simple(arch_simple_t *simple, void *data)
{
    simple->data = data;
    simple->irq = simple_default_get_irq;
    simple->irq_trigger = simple_default_get_irq_trigger;
#ifdef CONFIG_TK1_SMMU
    simple->iospace_cap_count = simple_default_get_iospace_cap_count;
    simple->iospace_get_nth_cap = simple_default_get_iospace_nth_cap;
#endif
}
