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
        return sot_Fault_UnknownSyscall_new(sot_GetMR(sot_UnknownSyscall_RAX),
                                             sot_GetMR(sot_UnknownSyscall_RBX),
                                             sot_GetMR(sot_UnknownSyscall_RCX),
                                             sot_GetMR(sot_UnknownSyscall_RDX),
                                             sot_GetMR(sot_UnknownSyscall_RSI),
                                             sot_GetMR(sot_UnknownSyscall_RDI),
                                             sot_GetMR(sot_UnknownSyscall_RBP),
                                             sot_GetMR(sot_UnknownSyscall_R8),
                                             sot_GetMR(sot_UnknownSyscall_R9),
                                             sot_GetMR(sot_UnknownSyscall_R10),
                                             sot_GetMR(sot_UnknownSyscall_R11),
                                             sot_GetMR(sot_UnknownSyscall_R12),
                                             sot_GetMR(sot_UnknownSyscall_R13),
                                             sot_GetMR(sot_UnknownSyscall_R14),
                                             sot_GetMR(sot_UnknownSyscall_R15),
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
                                      sot_GetMR(sot_Timeout_Consumed));
#endif /* CONFIG_KERNEL_MCS */
    default:
        return sot_Fault_NullFault_new();
    }
}

