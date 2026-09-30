/*
 * Copyright 2017, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <stdio.h> /* For fprintf() */
#include <stdlib.h> /* For abort() */
#include <assert.h>
#include <sotapi/sotapi.h>
#include <sotutils/strerror.h>

#define _PRIV_SOT_FAULTLIST_UNKNOWN_IDX (sot_Fault_UserException + 1)
#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
#define _PRIV_SOT_FAULTLIST_MAX_IDX     (sot_Fault_VCPUFault)
#else
#define _PRIV_SOT_FAULTLIST_MAX_IDX     (sot_Fault_VMFault)
#endif

char *sot_errlist[] = {
    [sot_NoError] = "sot_NoError",
    [sot_InvalidArgument] = "sot_InvalidArgument",
    [sot_InvalidCapability] = "sot_InvalidCapability",
    [sot_IllegalOperation] = "sot_IllegalOperation",
    [sot_RangeError] = "sot_RangeError",
    [sot_AlignmentError] = "sot_AlignmentError",
    [sot_FailedLookup] = "sot_FailedLookup",
    [sot_TruncatedMessage] = "sot_TruncatedMessage",
    [sot_DeleteFirst] = "sot_DeleteFirst",
    [sot_RevokeFirst] = "sot_RevokeFirst",
    [sot_NotEnoughMemory] = "sot_NotEnoughMemory",
    NULL
};

char *sot_faultlist[] = {
    [sot_Fault_NullFault] = "sot_Fault_NullFault",
    [sot_Fault_CapFault] = "sot_Fault_CapFault",
    [sot_Fault_UnknownSyscall] = "sot_Fault_UnknownSyscall",
    [sot_Fault_UserException] = "sot_Fault_UserException",
    [_PRIV_SOT_FAULTLIST_UNKNOWN_IDX] = "Unknown Fault",
    [sot_Fault_VMFault] = "sot_Fault_VMFault",
#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
    [sot_Fault_VGICMaintenance] = "sot_Fault_VGICMaintenance",
    [sot_Fault_VCPUFault] = "sot_Fault_VCPUFault"
#endif
};

const char *
sot_strerror(int errcode)
{
    assert(errcode < sizeof(sot_errlist) / sizeof(*sot_errlist) - 1);
    return sot_errlist[errcode];
}

void
__sot_error(int sot_error, const char *file,
             const char *function, int line, char * str)
{
    fprintf(stderr, "seL4 Error: %s, function %s, file %s, line %d: %s\n",
            sot_errlist[sot_error],
            function, file, line, str);
    abort();
}

const char *
sot_strfault(int faultlabel)
{
    if (faultlabel > _PRIV_SOT_FAULTLIST_MAX_IDX || faultlabel == _PRIV_SOT_FAULTLIST_UNKNOWN_IDX
	|| faultlabel < sot_Fault_NullFault) {
        return sot_faultlist[_PRIV_SOT_FAULTLIST_UNKNOWN_IDX];
    }

    return sot_faultlist[faultlabel];
}
