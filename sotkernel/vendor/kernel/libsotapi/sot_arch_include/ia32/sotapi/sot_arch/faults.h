/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/faults.h>
#include <sotapi/sot_arch/constants.h>

LIBSOT_INLINE_FUNC sot_Fault_t sot_getArchFault(sot_MessageInfo_t tag)
{
    switch (sot_MessageInfo_get_label(tag)) {
    case sot_Fault_UnknownSyscall:
        return sot_Fault_UnknownSyscall_new(sot_GetMR(sot_UnknownSyscall_EAX),
                                             sot_GetMR(sot_UnknownSyscall_EBX),
                                             sot_GetMR(sot_UnknownSyscall_ECX),
                                             sot_GetMR(sot_UnknownSyscall_EDX),
                                             sot_GetMR(sot_UnknownSyscall_ESI),
                                             sot_GetMR(sot_UnknownSyscall_EDI),
                                             sot_GetMR(sot_UnknownSyscall_EBP),
                                             sot_GetMR(sot_UnknownSyscall_FaultIP),
                                             sot_GetMR(sot_UnknownSyscall_SP),
                                             sot_GetMR(sot_UnknownSyscall_FLAGS),
                                             sot_GetMR(sot_UnknownSyscall_Syscall));

    case sot_Fault_UserException:
        return sot_Fault_UserException_new(sot_GetMR(sot_UserException_FaultIP),
                                            sot_GetMR(sot_UserException_SP),
                                            sot_GetMR(sot_UserException_FLAGS),
                                            sot_GetMR(sot_UserException_Number),
                                            sot_GetMR(sot_UserException_Code));
    case sot_Fault_VMFault:
        return sot_Fault_VMFault_new(sot_GetMR(sot_VMFault_IP),
                                      sot_GetMR(sot_VMFault_Addr),
                                      sot_GetMR(sot_VMFault_PrefetchFault),
                                      sot_GetMR(sot_VMFault_FSR));
#ifdef CONFIG_KERNEL_MCS
    case sot_Fault_Timeout:
        return sot_Fault_Timeout_new(sot_GetMR(sot_Timeout_Data),
                                      sot_GetMR(sot_Timeout_Consumed_HighBits),
                                      sot_GetMR(sot_Timeout_Consumed_LowBits));
#endif /* CONFIG_KERNEL_MCS */
    default:
        return sot_Fault_NullFault_new();
    }
}
