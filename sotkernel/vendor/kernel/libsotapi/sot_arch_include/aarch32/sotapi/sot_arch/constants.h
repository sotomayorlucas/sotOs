/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>

#ifndef __ASSEMBLER__

/* format of an unknown syscall message */
typedef enum {
    sot_UnknownSyscall_R0,
    sot_UnknownSyscall_R1,
    sot_UnknownSyscall_R2,
    sot_UnknownSyscall_R3,
    sot_UnknownSyscall_R4,
    sot_UnknownSyscall_R5,
    sot_UnknownSyscall_R6,
    sot_UnknownSyscall_R7,
    sot_UnknownSyscall_FaultIP,
    sot_UnknownSyscall_SP,
    sot_UnknownSyscall_LR,
    sot_UnknownSyscall_CPSR,
    sot_UnknownSyscall_Syscall,
    /* length of an unknown syscall message */
    sot_UnknownSyscall_Length,
    SOT_FORCE_LONG_ENUM(sot_UnknownSyscall_Msg),
} sot_UnknownSyscall_Msg;

/* format of a user exception message */
typedef enum {
    sot_UserException_FaultIP,
    sot_UserException_SP,
    sot_UserException_CPSR,
    sot_UserException_Number,
    sot_UserException_Code,
    /* length of a user exception */
    sot_UserException_Length,
    SOT_FORCE_LONG_ENUM(sot_UserException_Msg),
} sot_UserException_Msg;

/* format of a vm fault message */
typedef enum {
    sot_VMFault_IP,
    sot_VMFault_Addr,
    sot_VMFault_PrefetchFault,
    sot_VMFault_FSR,
    sot_VMFault_Length,
    SOT_FORCE_LONG_ENUM(sot_VMFault_Msg),
} sot_VMFault_Msg;

typedef enum {
    sot_VGICMaintenance_IDX,
    sot_VGICMaintenance_Length,
    SOT_FORCE_LONG_ENUM(sot_VGICMaintenance_Msg),
} sot_VGICMaintenance_Msg;

typedef enum {
    sot_VPPIEvent_IRQ,
    sot_VPPIEvent_Length,
    SOT_FORCE_LONG_ENUM(sot_VPPIEvent_Msg),
} sot_VPPIEvent_Msg;

typedef enum {
    sot_VCPUFault_HSR,
    sot_VCPUFault_Length,
    SOT_FORCE_LONG_ENUM(sot_VCPUFault_Msg),
} sot_VCPUFault_Msg;

typedef enum {
    sot_VCPUReg_SCTLR = 0,
    sot_VCPURegSaveRange_start, /* begin vcpu save/restore reg range */
    sot_VCPUReg_ACTLR = sot_VCPURegSaveRange_start,
    sot_VCPUReg_TTBCR,
    sot_VCPUReg_TTBR0,
    sot_VCPUReg_TTBR1,
    sot_VCPUReg_DACR,
    sot_VCPUReg_DFSR,
    sot_VCPUReg_IFSR,
    sot_VCPUReg_ADFSR,
    sot_VCPUReg_AIFSR,
    sot_VCPUReg_DFAR,
    sot_VCPUReg_IFAR,
    sot_VCPUReg_PRRR,
    sot_VCPUReg_NMRR,
    sot_VCPUReg_CIDR,
    sot_VCPUReg_TPIDRPRW,
    sot_VCPUReg_FPEXC,
    sot_VCPUReg_LRsvc,
    sot_VCPUReg_SPsvc,
    sot_VCPUReg_LRabt,
    sot_VCPUReg_SPabt,
    sot_VCPUReg_LRund,
    sot_VCPUReg_SPund,
    sot_VCPUReg_LRirq,
    sot_VCPUReg_SPirq,
    sot_VCPUReg_LRfiq,
    sot_VCPUReg_SPfiq,
    sot_VCPUReg_R8fiq,
    sot_VCPUReg_R9fiq,
    sot_VCPUReg_R10fiq,
    sot_VCPUReg_R11fiq,
    sot_VCPUReg_R12fiq,
    sot_VCPUReg_VMPIDR,
    sot_VCPUReg_SPSRsvc,
    sot_VCPUReg_SPSRabt,
    sot_VCPUReg_SPSRund,
    sot_VCPUReg_SPSRirq,
    sot_VCPUReg_SPSRfiq,
    sot_VCPUReg_PARhigh,
    sot_VCPUReg_PARlow,
    sot_VCPURegSaveRange_end = sot_VCPUReg_PARlow, /* end vcpu save/restore reg range */
    sot_VCPUReg_CNTV_CTL,
    sot_VCPUReg_CNTV_CVALhigh,
    sot_VCPUReg_CNTV_CVALlow,
    sot_VCPUReg_CNTVOFFhigh,
    sot_VCPUReg_CNTVOFFlow,
    sot_VCPUReg_CNTKCTL,
    sot_VCPUReg_Num,
    SOT_FORCE_LONG_ENUM(sot_VCPUReg),
} sot_VCPUReg;

#ifdef CONFIG_KERNEL_MCS
typedef enum {
    sot_Timeout_Data,
    /* consumed is 64 bits */
    sot_Timeout_Consumed_HighBits,
    sot_Timeout_Consumed_LowBits,
    sot_Timeout_Length,
    SOT_FORCE_LONG_ENUM(sot_Timeout_Msg)
} sot_Timeout_Msg;

typedef enum {
    sot_TimeoutReply_FaultIP,
    sot_TimeoutReply_SP,
    sot_TimeoutReply_CPSR,
    sot_TimeoutReply_R0,
    sot_TimeoutReply_R1,
    sot_TimeoutReply_R8,
    sot_TimeoutReply_R9,
    sot_TimeoutReply_R10,
    sot_TimeoutReply_R11,
    sot_TimeoutReply_R12,
    sot_TimeoutReply_R2,
    sot_TimeoutReply_R3,
    sot_TimeoutReply_R4,
    sot_TimeoutReply_R5,
    sot_TimeoutReply_R6,
    sot_TimeoutReply_R7,
    sot_TimeoutReply_R14,
    sot_TimeoutReply_Length,
    SOT_FORCE_LONG_ENUM(sot_TimeoutReply_Msg)
} sot_TimeoutReply_Msg;
#endif /* CONFIG_KERNEL_MCS */
#endif /* !__ASSEMBLER__ */

#define sot_DataFault 0
#define sot_InstructionFault 1
/* object sizes - 2^n */
#define sot_PageBits 12
#define sot_LargePageBits 16
#define sot_SlotBits 4

#if ( \
    defined(CONFIG_HAVE_FPU) && ( \
        (defined(CONFIG_ARM_HYPERVISOR_SUPPORT) && defined(CONFIG_ARM_HYP_ENABLE_VCPU_CP14_SAVE_AND_RESTORE)) || \
        defined(CONFIG_HARDWARE_DEBUG_API) \
    ) \
)
#define sot_TCBBits 11
#elif ( \
    defined(CONFIG_HAVE_FPU) || \
    (defined(CONFIG_ARM_HYPERVISOR_SUPPORT) && defined(CONFIG_ARM_HYP_ENABLE_VCPU_CP14_SAVE_AND_RESTORE)) || \
    defined(CONFIG_HARDWARE_DEBUG_API) \
)
#define sot_TCBBits 10
#else
#define sot_TCBBits 9
#endif

#define sot_EndpointBits 4
#ifdef CONFIG_KERNEL_MCS
#define sot_NotificationBits 5
#define sot_ReplyBits 4
#else
#define sot_NotificationBits 4
#endif

#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT
#define sot_PageTableBits 12
#define sot_PageTableEntryBits 3
#define sot_PageTableIndexBits 9
#define sot_SectionBits 21
#define sot_SuperSectionBits 25
#define sot_PageDirEntryBits 3
#define sot_PageDirIndexBits 11
#define sot_VCPUBits 12
#else
#define sot_PageTableBits 10
#define sot_PageTableEntryBits 2
#define sot_PageTableIndexBits 8
#define sot_SectionBits 20
#define sot_SuperSectionBits 24
#define sot_PageDirEntryBits 2
#define sot_PageDirIndexBits 12
#endif

#define sot_PageDirBits 14
#define sot_VSpaceBits sot_PageDirBits

#ifdef CONFIG_TK1_SMMU
#define sot_NumASIDPoolsBits 6
#else
#define sot_NumASIDPoolsBits 7
#endif
#define sot_ASIDPoolBits 12
#define sot_ASIDPoolIndexBits 10
#define sot_ARM_VCPUBits       12
#define sot_IOPageTableBits    12

/* bits in a word */
#define sot_WordBits (sizeof(sot_word_t) * 8)
/* log 2 bits in a word */
#define sot_WordSizeBits 2

#ifndef __ASSEMBLER__
SOT_SIZE_SANITY(sot_PageTableEntryBits, sot_PageTableIndexBits, sot_PageTableBits);
SOT_SIZE_SANITY(sot_PageDirEntryBits,   sot_PageDirIndexBits,   sot_PageDirBits);
SOT_SIZE_SANITY(sot_WordSizeBits, sot_ASIDPoolIndexBits, sot_ASIDPoolBits);
#ifdef sot_PGDBits
SOT_SIZE_SANITY(sot_PGDEntryBits, sot_PGDIndexBits, sot_PGDBits);
#endif
#endif

/* Untyped size limits */
#define sot_MinUntypedBits 4
#define sot_MaxUntypedBits 29

#ifdef CONFIG_ENABLE_BENCHMARKS
/* size of kernel log buffer in bytes */
#define sot_LogBufferSize (LIBSOT_BIT(20))
#endif /* CONFIG_ENABLE_BENCHMARKS */

#define sot_FastMessageRegisters 4

/* IPC buffer is 512 bytes, giving size bits of 9 */
#define sot_IPCBufferSizeBits 9
