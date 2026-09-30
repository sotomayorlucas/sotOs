/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/*
 * This is a very naive implementation of stdint that should work for
 * most major platforms. This is the minimal subset needed for the
 * runtime.
 */

_Static_assert(sizeof(char)      == 1, "char is 8 bits");
_Static_assert(sizeof(short)     == 2, "short is 16 bits");
_Static_assert(sizeof(int)       == 4, "int is 32 bits");
_Static_assert(sizeof(long long) == 8, "long long is 64 bits");
_Static_assert(sizeof(long)      == sizeof(void *), "long is word size");

/* Fixed size integer types */
typedef signed char      sotruntime_int8_t;
typedef signed short     sotruntime_int16_t;
typedef signed int       sotruntime_int32_t;
typedef signed long long sotruntime_int64_t;

typedef unsigned char      sotruntime_uint8_t;
typedef unsigned short     sotruntime_uint16_t;
typedef unsigned int       sotruntime_uint32_t;
typedef unsigned long long sotruntime_uint64_t;

/* Word-sized integer types */
typedef signed long   sotruntime_intptr_t;
typedef unsigned long sotruntime_uintptr_t;
