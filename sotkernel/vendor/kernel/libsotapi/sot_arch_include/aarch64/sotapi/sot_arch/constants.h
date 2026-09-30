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
    sot_UnknownSyscall_X0,
    sot_UnknownSyscall_X1,
    sot_UnknownSyscall_X2,
    sot_UnknownSyscall_X3,
    sot_UnknownSyscall_X4,
    sot_UnknownSyscall_X5,
    sot_UnknownSyscall_X6,
    sot_UnknownSyscall_X7,
    sot_UnknownSyscall_FaultIP,
    sot_UnknownSyscall_SP,
    sot_UnknownSyscall_LR,
    sot_UnknownSyscall_SPSR,
    sot_UnknownSyscall_Syscall,
    /* length of an unknown syscall message */
    sot_UnknownSyscall_Length,
    SOT_FORCE_LONG_ENUM(sot_UnknownSyscall_Msg),
} sot_UnknownSyscall_Msg;

/* format of a user exception message */
typedef enum {
    sot_UserException_FaultIP,
    sot_UserException_SP,
    sot_UserException_SPSR,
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
    /* System control registers EL1 */
    sot_VCPUReg_SCTLR = 0,
    sot_VCPUReg_CPACR,
    sot_VCPURegSaveRange_start, /* begin vcpu save/restore reg range */
    sot_VCPUReg_TTBR0 = sot_VCPURegSaveRange_start,
    sot_VCPUReg_TTBR1,
    sot_VCPUReg_TCR,
    sot_VCPUReg_MAIR,
    sot_VCPUReg_AMAIR,
    sot_VCPUReg_CIDR,
    sot_VCPUReg_ACTLR,

    /* exception handling registers EL1 */
    sot_VCPUReg_AFSR0,
    sot_VCPUReg_AFSR1,
    sot_VCPUReg_ESR,
    sot_VCPUReg_FAR,
    sot_VCPUReg_PAR,
    sot_VCPUReg_VBAR,

    /* thread pointer/ID registers EL0/EL1 */
    sot_VCPUReg_TPIDR_EL1,

    /* Virtualisation Multiprocessor ID Register */
    sot_VCPUReg_VMPIDR_EL2,

    /* general registers x0 to x30 have been saved by traps.S */
    sot_VCPUReg_SP_EL1,
    sot_VCPUReg_ELR_EL1,
    sot_VCPUReg_SPSR_EL1, // 32-bit
    sot_VCPURegSaveRange_end = sot_VCPUReg_SPSR_EL1, /* end vcpu save/restore reg range */

    /* generic timer registers, to be completed */
    sot_VCPUReg_CNTV_CTL,
    sot_VCPUReg_CNTV_CVAL,
    sot_VCPUReg_CNTVOFF,
    sot_VCPUReg_CNTKCTL_EL1,

    sot_VCPUReg_Num,
    SOT_FORCE_LONG_ENUM(sot_VCPUReg),
} sot_VCPUReg;

#ifdef CONFIG_KERNEL_MCS
typedef enum {
    sot_TimeoutReply_FaultIP,
    sot_TimeoutReply_SP,
    sot_TimeoutReply_SPSR_EL1,
    sot_TimeoutReply_X0,
    sot_TimeoutReply_X1,
    sot_TimeoutReply_X2,
    sot_TimeoutReply_X3,
    sot_TimeoutReply_X4,
    sot_TimeoutReply_X5,
    sot_TimeoutReply_X6,
    sot_TimeoutReply_X7,
    sot_TimeoutReply_X8,
    sot_TimeoutReply_X16,
    sot_TimeoutReply_X17,
    sot_TimeoutReply_X18,
    sot_TimeoutReply_X29,
    sot_TimeoutReply_X30,
    sot_TimeoutReply_X9,
    sot_TimeoutReply_X10,
    sot_TimeoutReply_X11,
    sot_TimeoutReply_X12,
    sot_TimeoutReply_X13,
    sot_TimeoutReply_X14,
    sot_TimeoutReply_X15,
    sot_TimeoutReply_X19,
    sot_TimeoutReply_X20,
    sot_TimeoutReply_X21,
    sot_TimeoutReply_X22,
    sot_TimeoutReply_X23,
    sot_TimeoutReply_X24,
    sot_TimeoutReply_X25,
    sot_TimeoutReply_X26,
    sot_TimeoutReply_X27,
    sot_TimeoutReply_X28,
    sot_TimeoutReply_Length,
    SOT_FORCE_LONG_ENUM(sot_TimeoutReply_Msg)
} sot_TimeoutReply_Msg;

typedef enum {
    sot_Timeout_Data,
    sot_Timeout_Consumed,
    sot_Timeout_Length,
    SOT_FORCE_LONG_ENUM(sot_Timeout_Msg)
} sot_Timeout_Msg;
#endif
#endif /* !__ASSEMBLER__ */

#define sot_DataFault 0
#define sot_InstructionFault 1
/* object sizes - 2^n */
#define sot_PageBits 12
#define sot_LargePageBits 21
#define sot_HugePageBits 30
#define sot_SlotBits 5
#if defined(CONFIG_HARDWARE_DEBUG_API) || defined(CONFIG_ARM_HYP_ENABLE_VCPU_CP14_SAVE_AND_RESTORE) || \
    (defined(CONFIG_ARM_HYPERVISOR_SUPPORT) && defined(CONFIG_ENABLE_SMP_SUPPORT) && defined(CONFIG_BENCHMARK_TRACK_UTILISATION) && !defined(CONFIG_KERNEL_MCS))
#define sot_TCBBits 12
#else
#define sot_TCBBits 11
#endif
#define sot_EndpointBits 4
#ifdef CONFIG_KERNEL_MCS
#define sot_NotificationBits 6
#define sot_ReplyBits           5
#else
#define sot_NotificationBits 5
#endif

#define sot_PageTableBits 12
#define sot_PageTableEntryBits 3
#define sot_PageTableIndexBits 9

#define sot_NumASIDPoolsBits 7
#define sot_ASIDPoolBits 12
#define sot_ASIDPoolIndexBits 9
#define sot_IOPageTableBits 12
#define sot_WordSizeBits 3

#define sot_VSpaceEntryBits 3

#if defined(CONFIG_ARM_HYPERVISOR_SUPPORT) && defined (CONFIG_ARM_PA_SIZE_BITS_40)
/* for a 3 level translation, we skip the PGD */

#define sot_VSpaceBits 13
#define sot_VSpaceIndexBits 10
#else


#define sot_VSpaceBits 12
#define sot_VSpaceIndexBits 9
#endif

#define sot_ARM_VCPUBits   12
#define sot_VCPUBits       12

/* word size */
#define sot_WordBits (sizeof(sot_word_t) * 8)

/* Untyped size limits */
#define sot_MinUntypedBits 4
#define sot_MaxUntypedBits 47

#ifndef __ASSEMBLER__
SOT_SIZE_SANITY(sot_PageTableEntryBits, sot_PageTableIndexBits, sot_PageTableBits);
SOT_SIZE_SANITY(sot_WordSizeBits, sot_ASIDPoolIndexBits, sot_ASIDPoolBits);
SOT_SIZE_SANITY(sot_VSpaceEntryBits, sot_VSpaceIndexBits, sot_VSpaceBits);
#endif

#ifdef CONFIG_ENABLE_BENCHMARKS
/* size of kernel log buffer in bytes */
#define sot_LogBufferSize (LIBSOT_BIT(20))
#endif /* CONFIG_ENABLE_BENCHMARKS */

#define sot_FastMessageRegisters 4

/* IPC buffer is 1024 bytes, giving size bits of 10 */
#define sot_IPCBufferSizeBits 10

#ifdef CONFIG_ARM_HYPERVISOR_SUPPORT

/* The userspace occupies the range 0x0 to 0xfffffffffff.
 * The stage-1 translation is disabled, and the stage-2
 * translation input addree size is constrained by the
 * ID_AA64MMFR0_EL1.PARange which is 44 bits on TX1.
 * Anything address above the range above triggers an
 * address size fault.
 */
/* (Deprecated) Last address in the virtual address space that is accessible to user level */
#if defined(CONFIG_ARM_PA_SIZE_BITS_44)
#define sot_UserTop 0x00000fffffffffff
#elif defined(CONFIG_ARM_PA_SIZE_BITS_40)
#define sot_UserTop 0x000000ffffffffff
#else
#error "Unknown physical address width"
#endif

#else
/* (Deprecated) Last address in the virtual address space that is accessible to user level */
#define sot_UserTop 0x00007fffffffffff
#endif

/* Last address in the virtual address space that is accessible to user level */
#define sot_UserVSpaceTop sot_UserTop
