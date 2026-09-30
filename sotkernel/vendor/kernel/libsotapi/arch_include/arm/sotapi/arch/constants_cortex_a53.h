/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

#if !defined(CONFIG_ARM_CORTEX_A53)
#error CONFIG_ARM_CORTEX_A53 is not defined
#endif

/* Cortex-A53 Manual, Section 11.6.1 */
#define sot_NumHWBreakpoints           10
#define sot_NumExclusiveBreakpoints     6
#define sot_NumExclusiveWatchpoints     4

#ifdef CONFIG_HARDWARE_DEBUG_API

#define sot_FirstBreakpoint             0
#define sot_FirstWatchpoint             6

#define sot_NumDualFunctionMonitors     0
#define sot_FirstDualFunctionMonitor    (-1)

#endif /* CONFIG_HARDWARE_DEBUG_API */
