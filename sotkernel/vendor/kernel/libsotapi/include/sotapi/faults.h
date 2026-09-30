/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/types.h>
#include <sotapi/sot_arch/faults.h>

LIBSOT_INLINE_FUNC sot_Fault_t sot_getFault(sot_MessageInfo_t tag)
{

    switch (sot_MessageInfo_get_label(tag)) {
    case sot_Fault_CapFault:
        return sot_Fault_CapFault_new(sot_GetMR(sot_CapFault_IP),
                                       sot_GetMR(sot_CapFault_Addr),
                                       sot_GetMR(sot_CapFault_InRecvPhase),
                                       sot_GetMR(sot_CapFault_LookupFailureType),
                                       sot_GetMR(sot_CapFault_BitsLeft),
                                       sot_GetMR(sot_CapFault_GuardMismatch_GuardFound),
                                       sot_GetMR(sot_CapFault_GuardMismatch_BitsFound));
#ifdef CONFIG_HARDWARE_DEBUG_API
    case sot_Fault_DebugException:
        return sot_Fault_DebugException_new(sot_GetMR(sot_DebugException_FaultIP),
                                             sot_GetMR(sot_DebugException_ExceptionReason),
                                             sot_GetMR(sot_DebugException_TriggerAddress),
                                             sot_GetMR(sot_DebugException_BreakpointNumber));
#endif
    default:
        return sot_getArchFault(tag);
    }
}

#ifdef CONFIG_HARDWARE_DEBUG_API
LIBSOT_INLINE_FUNC sot_Bool sot_isDebugException_tag(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_label(tag) == sot_Fault_DebugException;
}
#endif

LIBSOT_INLINE_FUNC sot_Bool sot_isVMFault_tag(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_label(tag) == sot_Fault_VMFault;
}

LIBSOT_INLINE_FUNC sot_Bool sot_isUnknownSyscall_tag(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_label(tag) == sot_Fault_UnknownSyscall;
}

LIBSOT_INLINE_FUNC sot_Bool sot_isUserException_tag(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_label(tag) == sot_Fault_UserException;
}

LIBSOT_INLINE_FUNC sot_Bool sot_isNullFault_tag(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_label(tag) == sot_Fault_NullFault;
}

LIBSOT_INLINE_FUNC sot_Bool sot_isCapFault_tag(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_label(tag) == sot_Fault_CapFault;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_Bool sot_isTimeoutFault_tag(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_label(tag) == sot_Fault_Timeout;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_TimeoutReply_new(sot_Bool resume, sot_UserContext regs, sot_word_t length)
{
    sot_MessageInfo_t info = sot_MessageInfo_new(!resume, 0, 0, length);
    for (sot_word_t i = 0; i < length; i++) {
        sot_SetMR(i, ((sot_word_t *) &regs)[i]);
    }

    return info;
}
#endif /* CONFIG_KERNEL_MCS */
