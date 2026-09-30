/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/**
 * Declares macros and methods which are conditional based
 * on NDEBUG. If  NDEBUG is defined then sot_DebugAssert
 * is a NOP, otherwise it invokes the unconditional version
 * in sotapi/assert.h.
 */
#pragma once

#ifdef NDEBUG

/** NDEBUG is defined do nothing */
#define sot_DebugAssert(expr) ((void)(0))

#else // NDEBUG is not defined

#include <sotapi/assert.h>

/**
 * NDEBUG is not defined invoke sot_Assert(expr).
 */
#define sot_DebugAssert(expr) sot_Assert(expr)

#endif // NDEBUG

