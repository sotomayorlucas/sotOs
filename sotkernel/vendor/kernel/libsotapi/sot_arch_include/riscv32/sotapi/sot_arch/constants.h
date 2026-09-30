/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 * Copyright 2015, 2016 Hesham Almatary <heshamelmatary@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>

#define sot_WordBits           32
/* log 2 bits in a word */
#define sot_WordSizeBits       2

#define sot_SlotBits           4
#ifdef CONFIG_KERNEL_MCS
#define sot_NotificationBits   5
#define sot_ReplyBits          4
#else
#define sot_NotificationBits   4
#endif
#define sot_EndpointBits       4
#define sot_IPCBufferSizeBits  9
#ifdef CONFIG_HAVE_FPU
#define sot_TCBBits            10
#else
#define sot_TCBBits            9
#endif

/* Untyped size limits */
#define sot_MinUntypedBits     4
#define sot_MaxUntypedBits     29

/* RISC-V Sv32 pages/ptes sizes */
#define sot_PageTableEntryBits 2
#define sot_PageTableIndexBits 10

#define sot_PageBits           12
#define sot_LargePageBits      22
#define sot_PageTableBits      12
#define sot_VSpaceBits         sot_PageTableBits

#define sot_NumASIDPoolsBits    5
#define sot_ASIDPoolIndexBits  4
#define sot_ASIDPoolBits       12
#ifndef __ASSEMBLER__

typedef enum {
    sot_VMFault_IP,
    sot_VMFault_Addr,
    sot_VMFault_PrefetchFault,
    sot_VMFault_FSR,
    sot_VMFault_Length,
} sot_VMFault_Msg;

typedef enum {
    sot_UnknownSyscall_FaultIP,
    sot_UnknownSyscall_SP,
    sot_UnknownSyscall_RA,
    sot_UnknownSyscall_A0,
    sot_UnknownSyscall_A1,
    sot_UnknownSyscall_A2,
    sot_UnknownSyscall_A3,
    sot_UnknownSyscall_A4,
    sot_UnknownSyscall_A5,
    sot_UnknownSyscall_A6,
    sot_UnknownSyscall_Syscall,
    sot_UnknownSyscall_Length,
} sot_UnknownSyscall_Msg;

typedef enum {
    sot_UserException_FaultIP,
    sot_UserException_SP,
    sot_UserException_Number,
    sot_UserException_Code,
    sot_UserException_Length,
} sot_UserException_Msg;

#ifdef CONFIG_KERNEL_MCS
typedef enum {
    sot_TimeoutReply_FaultIP,
    sot_TimeoutReply_LR,
    sot_TimeoutReply_SP,
    sot_TimeoutReply_GP,
    sot_TimeoutReply_s0,
    sot_TimeoutReply_s1,
    sot_TimeoutReply_s2,
    sot_TimeoutReply_s3,
    sot_TimeoutReply_s4,
    sot_TimeoutReply_s5,
    sot_TimeoutReply_s6,
    sot_TimeoutReply_s7,
    sot_TimeoutReply_s8,
    sot_TimeoutReply_s9,
    sot_TimeoutReply_s10,
    sot_TimeoutReply_s11,
    sot_TimeoutReply_a0,
    sot_TimeoutReply_a1,
    sot_TimeoutReply_a2,
    sot_TimeoutReply_a3,
    sot_TimeoutReply_a4,
    sot_TimeoutReply_a5,
    sot_TimeoutReply_a6,
    sot_TimeoutReply_a7,
    sot_TimeoutReply_t0,
    sot_TimeoutReply_t1,
    sot_TimeoutReply_t2,
    sot_TimeoutReply_t3,
    sot_TimeoutReply_t4,
    sot_TimeoutReply_t5,
    sot_TimeoutReply_t6,
    sot_TimeoutReply_TP,
    sot_TimeoutReply_Length,
} sot_TimeoutReply_Msg;

typedef enum {
    sot_Timeout_Data,
    sot_Timeout_Consumed_HighBits,
    sot_Timeout_Consumed_LowBits,
    sot_Timeout_Length,
} sot_Timeout_Msg;
#endif
#endif /* __ASSEMBLER__ */

/* (Deprecated) First address in the virtual address space that is not accessible to user level */
#define sot_UserTop 0x80000000lu

/* Last address in the virtual address space that is accessible to user level */
#define sot_UserVSpaceTop (sot_UserTop - 1)

#ifdef CONFIG_ENABLE_BENCHMARKS
/* size of kernel log buffer in bytes */
#define sot_LogBufferSize (LIBSOT_BIT(20))
#endif /* CONFIG_ENABLE_BENCHMARKS */
