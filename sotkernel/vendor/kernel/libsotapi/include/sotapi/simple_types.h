/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/macros.h>

/*
 * Data   | short | int | long | long | void*  | notes
 * model  |       |     |      | long | size_t |
 * -------+-------+-----+------+------+--------+----------------
 * IP16   | 16    | 16  | 32   | 64   | 16     | MS-DOS SMALL memory model
 * LP32   | 16    | 16  | 32   | 64   | 32     | MS-DOS LARGE memory model
 * ILP32  | 16    | 32  | 32   | 64   | 32     | common for a 32-bit OS
 * LLP64  | 16    | 32  | 32   | 64   | 64     | 64-bit Windows, VC++, MinGW
 * LP64   | 16    | 32  | 64   | 64   | 64     | most 64-bit Unix systems
 * ILP64  | 16    | 64  | 64   | 64   | 64     | SPARC64, Solaris
 * SILP64 | 64    | 64  | 64   | 64   | 64     | UNICOS
 *
 * libsotapi requires ILP32 on 32-bit systems and and LP64 on 64-bit systems
 */

/* Get the architectural definitions and types */
#include <sotapi/arch/simple_types.h>

#define sot_integer_size_assert(_type_, _size_) \
    SOT_COMPILE_ASSERT( \
        sizeof_##_type_##_is_##_size_##_byte, \
        sizeof(_type_) == _size_ )


/* C99 defines that this is at least 8-bit */
#define _sot_int8_type             char
typedef signed _sot_int8_type      sot_Int8;
typedef unsigned _sot_int8_type    sot_Uint8;

sot_integer_size_assert(sot_Int8, 1)
sot_integer_size_assert(sot_Uint8, 1)


/* C99 defines that a 'short int' is at least 16 bits. Note that 'short' is
 * no basic C type, but only a type modifier. If nothing else is given, the
 * default type is 'int' and thus it is often omitted.
 */
#define _sot_int16_type            short int
typedef signed _sot_int16_type     sot_Int16;
typedef unsigned _sot_int16_type   sot_Uint16;

sot_integer_size_assert(sot_Int16, 2)
sot_integer_size_assert(sot_Uint16, 2)


/* C99 does not define that an 'int' is 32-bit, it just has to be no smaller
 * than a 'short int'. We require ILP32 on 32-bit systems and and LP64 on 64-bit
 * systems, so 'int' is 32-bits. */
#define _sot_int32_type            int
typedef signed _sot_int32_type     sot_Int32;
typedef unsigned _sot_int32_type   sot_Uint32;

sot_integer_size_assert(sot_Int32, 4)
sot_integer_size_assert(sot_Uint32, 4)


/* There is no standard 64-bit type in C, so the architecture specific headers
 * must define what to use. C99 just defines that 'long' is at least 32 bits and
 * 'long long' at least 64-bit. Note that neither 'long' nor 'long long' are
 * basic C types, they are only type modifiers. If nothing else is given, the
 * default base type is 'int' and thus it is often omitted.
 */
#if defined(SOT_INT64_IS_LONG)
#define _sot_int64_type    long int
#define _sot_int64_fmt     l  // printf() formatting, integer suffix
#elif defined(SOT_INT64_IS_LONG_LONG)
#define _sot_int64_type    long long int
#define _sot_int64_fmt     ll  // printf() formatting, integer suffix
#else
#error missing definition for 64-bit types
#endif

typedef signed _sot_int64_type     sot_Int64;
typedef unsigned _sot_int64_type   sot_Uint64;

/* Define printf() format specifiers for sot_Int64 and sot_Uint64. The helper
 * macros ensure these format strings are atoms. The macros passed are evaluated
 * before the concatenation and stringizing happens.
 */
#define _macro_str_concat_helper2(x)    #x
#define _macro_str_concat_helper1(x,y)  _macro_str_concat_helper2(x ## y)
#define _macro_str_concat(x,y)          _macro_str_concat_helper1(x,y)

#define SOT_PRId64     _macro_str_concat(_sot_int64_fmt, d)
#define SOT_PRIi64     _macro_str_concat(_sot_int64_fmt, i)
#define SOT_PRIu64     _macro_str_concat(_sot_int64_fmt, u)
#define SOT_PRIx64     _macro_str_concat(_sot_int64_fmt, x)

/* Define boolean type and true/false */
#define sot_True   1
#define sot_False  0
typedef sot_Int8   sot_Bool;

/* Define sot_Null */
#ifdef __cplusplus
#define sot_Null   0L
#else
#define sot_Null   ((void*)0)
#endif // __cplusplus

/* Define sot_word_t */
#if defined(SOT_WORD_IS_UINT32)
typedef sot_Uint32 sot_word_t;
#define _sot_word_fmt /* empty */
#elif defined(SOT_WORD_IS_UINT64)
typedef sot_Uint64 sot_word_t;
#define _sot_word_fmt _sot_int64_fmt
#else
#error missing definition for SOT_WORD type
#endif
/* printf() format specifiers for sot_word_t */
#define SOT_PRId_word  _macro_str_concat(_sot_word_fmt, d)
#define SOT_PRIi_word  _macro_str_concat(_sot_word_fmt, i)
#define SOT_PRIu_word  _macro_str_concat(_sot_word_fmt, u)
#define SOT_PRIx_word  _macro_str_concat(_sot_word_fmt, x)
#define SOT_PRI_word   SOT_PRIu_word

typedef sot_word_t sot_cap_t;

/* sanity check that the sot_word_t matches the definitions of the constants */
#include <sotapi/sot_arch/constants.h>

SOT_COMPILE_ASSERT(
    sot_WordSizeBits_matches,
    sizeof(sot_word_t) == (1u << sot_WordSizeBits))

SOT_COMPILE_ASSERT(
    sot_WordBits_matches,
    8 * sizeof(sot_word_t) == sot_WordBits)
