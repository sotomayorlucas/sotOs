/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/* Include Kconfig variables. */
#include <autoconf.h>
#include <sottest/gen_config.h>
#include <sottest/testutil.h>

#define SOTTEST_PRINT_BUFFER 200

/**
 * When running a test suite, we want to output any output from the suite in a
 * <stdout></stdout> section. But for debugging we do not want this. Therefore
 * you should *disable* CONFIG_PRINT_XML while debugging tests.
 */
#ifdef CONFIG_PRINT_XML
#include <stdio.h>
#define printf(x, ...)  do {\
    char buffer[SOTTEST_PRINT_BUFFER];\
    snprintf(buffer, SOTTEST_PRINT_BUFFER, x, ##__VA_ARGS__);\
    sottest_printf(buffer);\
} while(0)
#endif /* CONFIG_PRINT_XML */

#define sottest_case_with_message(condition, message) do {\
    if(!(condition)) {\
        sottest_report_error(message);\
    }\
} while(0)
/**
 * Like an assert but does not crash the build.
 */
#define sottest_case(condition) do {\
    if(!(condition)) {\
        sottest_report_error("");\
    }\
} while(0)

/**
 * Report an error in the test
 */
#define sottest_report_error(x) _sottest_report_error(x, __FILE__, __LINE__)

/**
 * Report a failure in the test
 */
#define sottest_failure(x) _sottest_failure(x, __FILE__, __LINE__)
