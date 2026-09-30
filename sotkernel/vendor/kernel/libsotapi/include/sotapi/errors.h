/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

typedef enum {
    sot_NoError = 0,
    sot_InvalidArgument,
    sot_InvalidCapability,
    sot_IllegalOperation,
    sot_RangeError,
    sot_AlignmentError,
    sot_FailedLookup,
    sot_TruncatedMessage,
    sot_DeleteFirst,
    sot_RevokeFirst,
    sot_NotEnoughMemory,

    /* This should always be the last item in the list
     * so it gives a count of the number of errors in the
     * enum.
     */
    sot_NumErrors
} sot_Error;
