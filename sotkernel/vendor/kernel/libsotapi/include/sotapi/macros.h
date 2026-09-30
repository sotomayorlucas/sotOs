/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

#ifndef CONST
#define CONST   __attribute__((__const__))
#endif

#ifndef PURE
#define PURE    __attribute__((__pure__))
#endif

#define SOT_PACKED             __attribute__((packed))
#define SOT_DEPRECATED(x)      __attribute__((deprecated(x)))
#define SOT_DEPRECATE_MACRO(x) _Pragma("deprecated") x

#define LIBSOT_UNUSED          __attribute__((unused))
#define LIBSOT_WEAK            __attribute__((weak))
#define LIBSOT_NOINLINE        __attribute__((noinline))


#ifdef CONFIG_LIB_SOT_INLINE_INVOCATIONS

#define LIBSOT_INLINE          static inline
#define LIBSOT_INLINE_FUNC     static inline

#elif defined(CONFIG_LIB_SOT_PUBLIC_SYMBOLS)

#define LIBSOT_INLINE          LIBSOT_UNUSED LIBSOT_WEAK
#define LIBSOT_INLINE_FUNC     LIBSOT_UNUSED LIBSOT_WEAK

#else

#define LIBSOT_INLINE          LIBSOT_NOINLINE LIBSOT_UNUSED LIBSOT_WEAK
#define LIBSOT_INLINE_FUNC     static inline

#endif

#if defined(CONFIG_LIB_SOT_USE_THREAD_LOCALS)
#define LIBSOT_THREAD_LOCAL    __thread
#else
#define LIBSOT_THREAD_LOCAL
#endif

/* _Static_assert() is a c11 feature. Since the kernel is currently compiled
 * with c99, we have to emulate it. */
#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
#define SOT_COMPILE_ASSERT(name, expr)   _Static_assert(expr, #name);
#else
#define SOT_COMPILE_ASSERT(name, expr) \
    typedef int __assert_failed_##name[(expr) ? 1 : -1] LIBSOT_UNUSED;
#endif


#define SOT_SIZE_SANITY(index, entry, size) \
    SOT_COMPILE_ASSERT(index##_##entry##_##size, (index) + (entry) == size)


/*
 * Some compilers attempt to pack enums into the smallest possible type.
 * For ABI compatibility with the kernel, we need to ensure they remain
 * the same size as a 'long'.
 */
#define SOT_FORCE_LONG_ENUM(type) \
    _enum_pad_ ## type = ((1ULL << ((sizeof(long)*8) - 1)) - 1)

#define LIBSOT_BIT(n)  (1ul<<(n))
