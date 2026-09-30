/*
 * Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sotruntime/stdint.h>

static inline sotruntime_uintptr_t sotruntime_read_tp(void)
{
#ifdef __clang__
    sotruntime_uintptr_t reg;
    __asm__ __volatile__("or %0, tp, x0" : "=r"(reg));
#else
    register sotruntime_uintptr_t reg __asm__("tp");
#endif
    return reg;
}

static inline void sotruntime_write_tp(sotruntime_uintptr_t reg)
{
    __asm__ __volatile__("or tp, %0, x0" :: "r"(reg));
}

/*
 * Obtain the value of the TLS base for the current thread.
 */
static inline sotruntime_uintptr_t sotruntime_get_tls_base(void)
{
    return sotruntime_read_tp();
}

/*
 * Set the value of the TLS base for the current thread.
 */
static inline void sotruntime_set_tls_base(sotruntime_uintptr_t tls_base)
{
    sotruntime_write_tp(tls_base);
}

#define TLS_ABOVE_TP
