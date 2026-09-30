/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

/* This header collects deprecated items that are no longer part of sotapi.h. */

#include <sotapi/sotapi.h>
#include <sotapi/arch/deprecated.h>
#include <sotapi/sot_arch/deprecated.h>

#define SOT_PFIPC_LABEL SOT_DEPRECATE_MACRO(sot_Fault_VMFault)
#define SOT_PFIPC_LENGTH SOT_DEPRECATE_MACRO(sot_VMFault_Length)
#define SOT_PFIPC_FAULT_IP SOT_DEPRECATE_MACRO(sot_VMFault_IP)
#define SOT_PFIPC_FAULT_ADDR SOT_DEPRECATE_MACRO(sot_VMFault_Addr)
#define SOT_PFIPC_PREFETCH_FAULT SOT_DEPRECATE_MACRO(sot_VMFault_PrefetchFault)
#define SOT_PFIPC_FSR SOT_DEPRECATE_MACRO(sot_VMFault_FSR)

#define SOT_EXCEPT_IPC_LABEL SOT_DEPRECATE_MACRO(sot_Fault_UnknownSyscall)
#define SOT_USER_EXCEPTION_LABEL SOT_DEPRECATE_MACRO(sot_Fault_UserException)
#define SOT_USER_EXCEPTION_LENGTH  SOT_DEPRECATE_MACRO(sot_UserException_Length)

#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
#define SOT_VGIC_MAINTENANCE_LENGTH SOT_DEPRECATE_MACRO(sot_VGICMaintenance_Length)
#define SOT_VGIC_MAINTENANCE_LABEL  SOT_DEPRECATE_MACRO(sot_Fault_VGICMaintenance)
#define SOT_VCPU_FAULT_LENGTH SOT_DEPRECATE_MACRO(sot_VCPUFault_Length)
#define SOT_VCPU_FAULT_LABEL SOT_DEPRECATE_MACRO(sot_Fault_VCPUFault)
#endif /* CONFIG_ARM_HYPERVISOR_SUPPORT */

#ifdef CONFIG_VTX
#define SOT_VMENTER_CALL_CONTROL_ENTRY_MR SOT_DEPRECATE_MACRO(SOT_VMENTER_CALL_INTERRUPT_INFO_MR)
#endif /* CONFIG_VTX */

typedef sot_CapRights_t sot_CapRights SOT_DEPRECATED("use sot_CapRights_t");

typedef union {
    struct {
        sot_word_t fault_ip;
        sot_word_t fault_addr;
        sot_word_t prefetch_fault;
        sot_word_t fsr;
    } regs;
    sot_word_t raw[4];
} sot_PageFaultIpcRegisters SOT_DEPRECATED("use sot_Fault_VMFault_new()");

typedef sot_Fault_tag_t sot_FaultType SOT_DEPRECATED("use sot_Fault_tag_t");

#define sot_NoFault SOT_DEPRECATE_MACRO(sot_Fault_NullFault)
#define sot_CapFault SOT_DEPRECATE_MACRO(sot_Fault_CapFault)
#define sot_UnknownSyscall SOT_DEPRECATE_MACRO(sot_Fault_UnknownSyscall)
#define sot_UserException SOT_DEPRECATE_MACRO(sot_Fault_UserException)
#define sot_VMFault SOT_DEPRECATE_MACRO(sot_Fault_VMFault)

static inline SOT_DEPRECATED("removed") sot_MessageInfo_t
sot_GetTag(void)
{
    return sot_GetIPCBuffer()->tag;
}

static inline SOT_DEPRECATED("removed") void
sot_SetTag(sot_MessageInfo_t tag)
{
    sot_GetIPCBuffer()->tag = tag;
}

static inline SOT_DEPRECATED("use sot_GetMR(sot_VMFault_IP)") sot_word_t
sot_PF_FIP(void)
{
    return sot_GetMR(sot_VMFault_IP);
}

static inline SOT_DEPRECATED("use sot_GetMR(sot_VMFault_Addr)") sot_word_t
sot_PF_Addr(void)
{
    return sot_GetMR(sot_VMFault_Addr);
}

static inline SOT_DEPRECATED("use sot_isVMFault_tag") sot_word_t
sot_isPageFault_MSG(void)
{
    return sot_isVMFault_tag(sot_GetIPCBuffer()->tag);
}

static inline SOT_DEPRECATED("use sot_isVMFault_tag") sot_word_t
sot_isPageFault_Tag(sot_MessageInfo_t tag)
{
    return sot_isVMFault_tag(tag);
}

static inline SOT_DEPRECATED("use sot_isUnknownSyscall_tag") sot_word_t
sot_isExceptIPC_Tag(sot_MessageInfo_t tag)
{
    return sot_isUnknownSyscall_tag(tag);
}

static inline SOT_DEPRECATED("use sot_GetMR") sot_word_t
sot_ExceptIPC_Get(sot_word_t mr)
{
    return sot_GetMR(mr);
}

static inline SOT_DEPRECATED("use sot_SetMR") void
sot_ExceptIPC_Set(sot_word_t index, sot_word_t val)
{
    sot_SetMR(index, val);
}

static inline SOT_DEPRECATED("") sot_word_t
sot_IsArchSyscallFrom(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_length(tag) == sot_UnknownSyscall_Length;
}

static inline SOT_DEPRECATED("") sot_word_t
sot_IsArchExceptionFrom(sot_MessageInfo_t tag)
{
    return sot_MessageInfo_get_length(tag) == sot_UnknownSyscall_Length;
}

typedef sot_word_t sot_CapData_t SOT_DEPRECATED("Badge and guard data are just sot_word_t type");

static inline SOT_DEPRECATED("Badges do not need to be constructed") sot_word_t sot_CapData_Badge_new(sot_word_t badge)
{
    return badge;
}

static inline SOT_DEPRECATED("Use sot_CNode_CapData_new().words[0]") sot_word_t sot_CapData_Guard_new(sot_word_t guard,
                                                                                                        sot_word_t bits)
{
    return sot_CNode_CapData_new(guard, bits).words[0];
}
