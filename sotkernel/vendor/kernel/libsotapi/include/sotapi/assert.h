/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/**
 * Declares macros and methods for sotapi specific assert and fail.
 *
 * These are unconditional, there are conditional versions of
 * these in debug_assert.h and are name sot_DebugAssert and
 * sot_DebugCompileTimeAssert.
 */

#pragma once

#include <sotapi/macros.h>

/**
 * Hidden function, use the macros sot_Fail or sot_Assert.
 */
void __assert_fail(const char  *str, const char *file, int line, const char *function);

/**
 * If expr evaluates to false _sot_Fail is called with the
 * expr as a string plus the file, line and function.
 */
#define sot_Fail(s) __assert_fail(s, __FILE__, __LINE__, __func__)

/**
 * If expr evaluates to false _sot_AssertFail is called with the
 * expr as a string plus the file, line and function.
 */
#define sot_Assert(expr) \
    do { if (!(expr)) { __assert_fail(#expr, __FILE__, __LINE__, __func__); } } while(0)

/**
 * An assert that tests that the expr is a compile time constant and
 * evaluates to true.
 */
#define sot_CompileTimeAssert(expr) \
    SOT_COMPILE_ASSERT(sot_CompileTimeAssert, expr)

