/*
 * Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sotapi/sotapi.h>
#include <sotruntime/thread_arch.h>

__attribute__((__visibility__("hidden")))
void *__aeabi_read_tp_c(void)
{
    return (void *)sotruntime_get_tls_base();
}
