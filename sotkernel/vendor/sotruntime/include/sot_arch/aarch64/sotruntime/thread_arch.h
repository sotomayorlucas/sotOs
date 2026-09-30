/*
 * Copyright 2019, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <sotruntime/stdint.h>

/*
 * Obtain the value of the TLS base for the current thread.
 */
static inline sotruntime_uintptr_t sotruntime_read_tpidr_el0(void)
{
    sotruntime_uintptr_t reg;
    __asm__ __volatile__("mrs %0,tpidr_el0" : "=r"(reg));
    return reg;
}

static inline void sotruntime_write_tpidr_el0(sotruntime_uintptr_t reg)
{
    __asm__ __volatile__("msr tpidr_el0,%0" :: "r"(reg));
}

static inline sotruntime_uintptr_t sotruntime_read_tpidrro_el0(void)
{
    sotruntime_uintptr_t reg;
    __asm__ __volatile__("mrs %0,tpidrro_el0" : "=r"(reg));
    return reg;
}

/*
 * Obtain the value of the TLS base for the current thread.
 */
static inline sotruntime_uintptr_t sotruntime_get_tls_base(void)
{
#ifdef CONFIG_ARM_TLS_REG_TPIDRU
    return sotruntime_read_tpidr_el0();
#elif CONFIG_ARM_TLS_REG_TPIDRURO
    return sotruntime_read_tpidrro_el0();
#else
#error "TLS register not set."
#endif /* CONFIG_SET_TLS_BASE_SELF */
}

/*
 * Set the value of the TLS base for the current thread.
 */
static inline void sotruntime_set_tls_base(sotruntime_uintptr_t tls_base)
{
#if defined(CONFIG_ARM_TLS_REG_TPIDRU)
    sotruntime_write_tpidr_el0(tls_base);
#elif CONFIG_ARM_TLS_REG_TPIDRURO
    sot_SetTLSBase(tls_base);
#else
#error "TLS register not set."
#endif /* CONFIG_SET_TLS_BASE_SELF */
}

#define TLS_ABOVE_TP
#define GAP_ABOVE_TP 16
