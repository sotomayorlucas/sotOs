/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>

#define TLS_GDT_ENTRY 6
#define TLS_GDT_SELECTOR ((TLS_GDT_ENTRY << 3) | 3)

#define IPCBUF_GDT_ENTRY 7
#define IPCBUF_GDT_SELECTOR ((IPCBUF_GDT_ENTRY << 3) | 3)

#define sot_DataFault 0
#define sot_InstructionFault 1

#define sot_PageBits        12 /* 4K */
#define sot_SlotBits         4
#define sot_TCBBits         11
#define sot_EndpointBits     4
#ifdef CONFIG_KERNEL_MCS
#define sot_NotificationBits 5
#define sot_ReplyBits        4
#else
#define sot_NotificationBits 4
#endif

#define sot_PageTableBits   12
#define sot_PageTableEntryBits 2
#define sot_PageTableIndexBits 10

#define sot_PageDirBits     12
#define sot_PageDirEntryBits 2
#define sot_PageDirIndexBits 10
#define sot_VSpaceBits sot_PageDirBits

#define sot_NumASIDPoolsBits 2
#define sot_ASIDPoolBits    12
#define sot_ASIDPoolIndexBits 10
#define sot_WordSizeBits 2

#define sot_IOPageTableBits      12
#define sot_IOPageTableIndexBits 9
#define sot_IOPageTableEntryBits 3

#define sot_HugePageBits    30 /* 1GB */
#define sot_PDPTBits         0
#define sot_LargePageBits    22 /* 4MB */

#ifndef __ASSEMBLER__
SOT_SIZE_SANITY(sot_PageTableEntryBits, sot_PageTableIndexBits, sot_PageTableBits);
SOT_SIZE_SANITY(sot_PageDirEntryBits, sot_PageDirIndexBits, sot_PageDirBits);
SOT_SIZE_SANITY(sot_WordSizeBits, sot_ASIDPoolIndexBits, sot_ASIDPoolBits);
SOT_SIZE_SANITY(sot_IOPageTableEntryBits, sot_IOPageTableIndexBits, sot_IOPageTableBits);
#endif

/* Previously large frames were explicitly assumed to be 4M. If not using
 * PAE assuming a legacy environment and leave the old definition */
#define sot_4MBits           sot_LargePageBits

#define sot_WordBits (sizeof(sot_word_t) * 8)

/* Untyped size limits */
#define sot_MinUntypedBits 4
#define sot_MaxUntypedBits 29

#ifdef CONFIG_ENABLE_BENCHMARKS
/* size of kernel log buffer in bytes */
#define sot_LogBufferSize (LIBSOT_BIT(20))
#endif /* CONFIG_ENABLE_BENCHMARKS */

#ifndef __ASSEMBLER__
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
    sot_UnknownSyscall_EAX,
    sot_UnknownSyscall_EBX,
    sot_UnknownSyscall_ECX,
    sot_UnknownSyscall_EDX,
    sot_UnknownSyscall_ESI,
    sot_UnknownSyscall_EDI,
    sot_UnknownSyscall_EBP,
    sot_UnknownSyscall_FaultIP,
    sot_UnknownSyscall_SP,
    sot_UnknownSyscall_FLAGS,
    sot_UnknownSyscall_Syscall,
    sot_UnknownSyscall_Length,
    SOT_FORCE_LONG_ENUM(sot_UnknownSyscall_Msg),
} sot_UnknownSyscall_Msg;

typedef enum {
    sot_UserException_FaultIP,
    sot_UserException_SP,
    sot_UserException_FLAGS,
    sot_UserException_Number,
    sot_UserException_Code,
    sot_UserException_Length,
    SOT_FORCE_LONG_ENUM(sot_UserException_Msg)
} sot_UserException_Msg;

#ifdef CONFIG_KERNEL_MCS
typedef enum {
    sot_Timeout_Data,
    /* consumed is 64 bits */
    sot_Timeout_Consumed_HighBits,
    sot_Timeout_Consumed_LowBits,
    sot_Timeout_Length,
    SOT_FORCE_LONG_ENUM(sot_Timeout_Msg),
} sot_Timeout_Msg;

typedef enum {
    sot_TimeoutReply_FaultIP,
    sot_TimeoutReply_SP,
    sot_TimeoutReply_FLAGS,
    sot_TimeoutReply_EAX,
    sot_TimeoutReply_EBX,
    sot_TimeoutReply_ECX,
    sot_TimeoutReply_EDX,
    sot_TimeoutReply_ESI,
    sot_TimeoutReply_EDI,
    sot_TimeoutReply_EBP,
    sot_TimeoutReply_FS_BASE,
    sot_TimeoutReply_GS_BASE,
    sot_TimeoutReply_Length,
    SOT_FORCE_LONG_ENUM(sot_TimeoutReply_Msg)
} sot_TimeoutReply_Msg;
#endif
#endif /* __ASSEMBLER__ */
#ifdef CONFIG_KERNEL_MCS
#define sot_FastMessageRegisters 1
#else
#define sot_FastMessageRegisters 2
#endif

/* IPC buffer is 512 bytes, giving size bits of 9 */
#define sot_IPCBufferSizeBits 9

/* (Deprecated) First address in the virtual address space that is not accessible to user level */
#define sot_UserTop 0xe0000000

/* Last address in the virtual address space that is accessible to user level */
#define sot_UserVSpaceTop (sot_UserTop - 1)
