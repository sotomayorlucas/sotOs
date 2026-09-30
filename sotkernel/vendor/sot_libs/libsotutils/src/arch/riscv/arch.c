/*
 * Copyright 2018, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <autoconf.h>
#include <sotutils/gen_config.h>
#include <sotapi/types.h>
#include <sotutils/thread.h>
#include <stdbool.h>

int sotutils_arch_init_context(void *entry_point, void *stack_top, sot_UserContext *context)
{
    context->pc = (sot_word_t) entry_point;
    context->sp = (sot_word_t) stack_top;
    if ((uintptr_t) stack_top % (sizeof(sot_word_t) * 2) != 0) {
        ZF_LOGE("Stack %p not aligned on double word boundary", stack_top);
        return -1;
    }
    return 0;
}

int sotutils_arch_init_context_with_args(void *entry_point, void *arg0, void *arg1, void *arg2,
                                          bool local_stack, void *stack_top, sot_UserContext *context,
                                          vka_t *vka, vspace_t *local_vspace, vspace_t *remote_vspace)
{
    extern char __global_pointer$[];

    context->a0 = (sot_word_t) arg0;
    context->a1 = (sot_word_t) arg1;
    context->a2 = (sot_word_t) arg2;
    context->gp = (sot_word_t) __global_pointer$;

    return sotutils_arch_init_context(entry_point, stack_top, context);
}
