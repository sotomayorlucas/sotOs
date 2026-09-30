/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/* Include Kconfig variables. */
#include <autoconf.h>
#include <sottest/gen_config.h>
#include <stdbool.h>

typedef enum test_result {
    /* test passed */
    SUCCESS,
    /* test failed */
    FAILURE,
    /* test corrupted environment, abort tests */
    ABORT,
    /* Start of the free slot/ID to be used to request
     * operations from sottest-test to sottest-driver
     * using the same end point
     */
    SOTTEST_RESULT_FREE
} test_result_t;

/* Communication codes/requests between a server and a client */
typedef enum _sottest_communication_codes {
    SOTTEST_TIME_MIN = SOTTEST_RESULT_FREE,
    /* Client: requests a timeout from the server
     * Server: Notify clients after the elapsed requested time.
     * Previous timeout requests will be overwritten (if ongoing) with
     * new timeout requests.
     */
    SOTTEST_TIME_TIMEOUT,
    /* Client: requests a timer reset and cancel previous requests
     * Server: Cleans up the resources used from previous requests
     * and stop notifying clients.
     */
    SOTTEST_TIME_RESET,
    SOTTEST_TIME_TIMESTAMP,

    SOTTEST_TIME_MAX,

    SOTTEST_PROTOBUF_RPC = SOTTEST_TIME_MAX,

    SOTTEST_OUTPUT_MAX
} sottest_output_t;

/* A buffered printf to avoid corrupting xml output */
void sottest_printf(const char *out);
/* enable printf buffering */
void sottest_start_printf_buffer(void);
/* dump the current buffer and disable printf buffering */
void sottest_end_printf_buffer(void);

/* reset the test environment for the next test */
void sottest_reset(void);

/**
 * Report an error in a test case.
 * Can report multiple errors.
 * This will fail a test case.
 */
void _sottest_report_error(const char *error, const char *file, int line);

/*
 * Mark the current test as failed. Should
 * only be called once per test case
 */
void _sottest_failure(const char *failure, const char *file, int line);

/*
 * Mark the current test as fatally failed. The test will be terminated and
 * will not proceed beyond this point.
 */
void _sottest_abort(const char *failure, const char *file, int line);

/*
 * Indicates if current test passed.
 */
test_result_t sottest_get_result(void);

static inline bool sottest_isTimerRPC(int output)
{
    return (output > SOTTEST_TIME_MIN && output < SOTTEST_TIME_MAX);
}
