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
        return sot_Fault_UnknownSyscall_new(sot_GetMR(sot_UnknownSyscall_X0),
                                             sot_GetMR(sot_UnknownSyscall_X1),
                                             sot_GetMR(sot_UnknownSyscall_X2),
                                             sot_GetMR(sot_UnknownSyscall_X3),
                                             sot_GetMR(sot_UnknownSyscall_X4),
                                             sot_GetMR(sot_UnknownSyscall_X5),
                                             sot_GetMR(sot_UnknownSyscall_X6),
                                             sot_GetMR(sot_UnknownSyscall_X7),
                                             sot_GetMR(sot_UnknownSyscall_FaultIP),
                                             sot_GetMR(sot_UnknownSyscall_SP),
                                             sot_GetMR(sot_UnknownSyscall_LR),
                                             sot_GetMR(sot_UnknownSyscall_SPSR),
                                             sot_GetMR(sot_UnknownSyscall_Syscall));

    case sot_Fault_UserException:
        return sot_Fault_UserException_new(sot_GetMR(sot_UserException_FaultIP),
                                            sot_GetMR(sot_UserException_SP),
                                            sot_GetMR(sot_UserException_SPSR),
                                            sot_GetMR(sot_UserException_Number),
                                            sot_GetMR(sot_UserException_Code));
    case sot_Fault_VMFault:
        return sot_Fault_VMFault_new(sot_GetMR(sot_VMFault_IP),
                                      sot_GetMR(sot_VMFault_Addr),
                                      sot_GetMR(sot_VMFault_PrefetchFault),
                                      sot_GetMR(sot_VMFault_FSR));
#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
    case sot_Fault_VGICMaintenance:
        return sot_Fault_VGICMaintenance_new(sot_GetMR(sot_VGICMaintenance_IDX));
    case sot_Fault_VCPUFault:
        return sot_Fault_VCPUFault_new(sot_GetMR(sot_VCPUFault_HSR));
    case sot_Fault_VPPIEvent:
        return sot_Fault_VPPIEvent_new(sot_GetMR(sot_VPPIEvent_IRQ));
#endif /* CONFIG_ARM_HYPERVISOR_SUPPORT */
#ifdef CONFIG_KERNEL_MCS
    case sot_Fault_Timeout:
        return sot_Fault_Timeout_new(sot_GetMR(sot_Timeout_Data),
                                      sot_GetMR(sot_Timeout_Consumed));
#endif /* CONFIG_KERNEL_MCS */
    default:
        return sot_Fault_NullFault_new();
    }
}
