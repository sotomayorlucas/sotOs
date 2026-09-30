/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>

/* Defined for each architecture: the number of hardware breakpoints
 * available.
 */
#ifdef CONFIG_HARDWARE_DEBUG_API
#define sot_NumHWBreakpoints (4)
#define sot_FirstBreakpoint (-1)
#define sot_NumExclusiveBreakpoints (0)
#define sot_FirstWatchpoint (-1)
#define sot_NumExclusiveWatchpoints (0)
#define sot_FirstDualFunctionMonitor (0)
#define sot_NumDualFunctionMonitors (4)
#endif
