/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <autoconf.h>
#include <sotutils/gen_config.h>
#include <sotapi/types.h>
#include <sotutils/thread.h>
#include <sotutils/helpers.h>
#include <utils/zf_log.h>
#include <utils/stack.h>
#include <stdbool.h>

int sotutils_arch_init_context(void *entry_point, void *stack_top, sot_UserContext *context)
{
    context->pc = (sot_word_t) entry_point;
    context->sp = (sot_word_t) stack_top;
    if (!IS_ALIGNED((uintptr_t)stack_top, STACK_CALL_ALIGNMENT_BITS)) {
        ZF_LOGE("Initial stack pointer must be %d byte aligned", STACK_CALL_ALIGNMENT);
        return -1;
    }
    return 0;
}

int sotutils_arch_init_context_with_args(sotutils_thread_entry_fn entry_point,
                                          void *arg0, void *arg1, void *arg2,
                                          bool local_stack, void *stack_top,
                                          sot_UserContext *context,
                                          vka_t *vka, vspace_t *local_vspace, vspace_t *remote_vspace)
{

    context->x0 = (sot_word_t) arg0;
    context->x1 = (sot_word_t) arg1;
    context->x2 = (sot_word_t) arg2;

    return sotutils_arch_init_context(entry_point, stack_top, context);
}
