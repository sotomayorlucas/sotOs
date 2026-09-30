/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>

#define TLS_GDT_ENTRY   7
#define TLS_GDT_SELECTOR ((TLS_GDT_ENTRY << 3) | 3)

#define IPCBUF_GDT_ENTRY    8
#define IPCBUF_GDT_SELECTOR ((IPCBUF_GDT_ENTRY << 3) | 3)

#define sot_DataFault 0
#define sot_InstructionFault 1

/* for x86-64, the large page size is 2 MiB and huge page size is 1 GiB */
#define sot_WordBits           64
#define sot_WordSizeBits       3
#define sot_PageBits           12
#define sot_SlotBits           5
#if CONFIG_XSAVE_SIZE >= 832
#define sot_TCBBits            12
#else
#define sot_TCBBits            11
#endif
#define sot_EndpointBits       4
#ifdef CONFIG_KERNEL_MCS
#define sot_NotificationBits   6
#define sot_ReplyBits          5
#else
#define sot_NotificationBits   5
#endif

#define sot_PageTableBits      12
#define sot_PageTableEntryBits 3
#define sot_PageTableIndexBits 9

#define sot_PageDirBits        12
#define sot_PageDirEntryBits   3
#define sot_PageDirIndexBits   9

#define sot_PDPTBits           12
#define sot_PDPTEntryBits      3
#define sot_PDPTIndexBits      9

#define sot_PML4Bits           12
#define sot_PML4EntryBits      3
#define sot_PML4IndexBits      9
#define sot_VSpaceBits sot_PML4Bits

#define sot_IOPageTableBits      12
#define sot_IOPageTableIndexBits 9
#define sot_IOPageTableEntryBits 3

#define sot_LargePageBits      21
#define sot_HugePageBits       30
#define sot_NumASIDPoolsBits    3
#define sot_ASIDPoolBits       12
#define sot_ASIDPoolIndexBits 9

/* Untyped size limits */
#define sot_MinUntypedBits 4
#define sot_MaxUntypedBits 47

#ifndef __ASSEMBLER__

SOT_SIZE_SANITY(sot_PageTableEntryBits, sot_PageTableIndexBits, sot_PageTableBits);
SOT_SIZE_SANITY(sot_PageDirEntryBits, sot_PageDirIndexBits, sot_PageDirBits);
SOT_SIZE_SANITY(sot_PDPTEntryBits, sot_PDPTIndexBits, sot_PDPTBits);
SOT_SIZE_SANITY(sot_PML4EntryBits, sot_PML4IndexBits, sot_PML4Bits);
SOT_SIZE_SANITY(sot_WordSizeBits, sot_ASIDPoolIndexBits, sot_ASIDPoolBits);
SOT_SIZE_SANITY(sot_IOPageTableEntryBits, sot_IOPageTableIndexBits, sot_IOPageTableBits);

typedef enum {
    sot_VMFault_IP,
    sot_VMFault_Addr,
    sot_VMFault_PrefetchFault,
    sot_VMFault_FSR,
    sot_VMFault_Length,
    SOT_FORCE_LONG_ENUM(sot_VMFault_Msg),
} sot_VMFault_Msg;

typedef enum {
    sot_UnknownSyscall_RAX,
    sot_UnknownSyscall_RBX,
    sot_UnknownSyscall_RCX,
    sot_UnknownSyscall_RDX,
    sot_UnknownSyscall_RSI,
    sot_UnknownSyscall_RDI,
    sot_UnknownSyscall_RBP,
    sot_UnknownSyscall_R8,
    sot_UnknownSyscall_R9,
    sot_UnknownSyscall_R10,
    sot_UnknownSyscall_R11,
    sot_UnknownSyscall_R12,
    sot_UnknownSyscall_R13,
    sot_UnknownSyscall_R14,
    sot_UnknownSyscall_R15,
    sot_UnknownSyscall_FaultIP,
    sot_UnknownSyscall_SP,
    sot_UnknownSyscall_FLAGS,
    sot_UnknownSyscall_Syscall,
    sot_UnknownSyscall_Length,
    SOT_FORCE_LONG_ENUM(sot_UnknownSyscall_Msg)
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
    sot_Timeout_Consumed,
    sot_Timeout_Length,
    SOT_FORCE_LONG_ENUM(sot_Timeout_Msg)
} sot_Timeout_Msg;

typedef enum {
    sot_TimeoutReply_FaultIP,
    sot_TimeoutReply_RSP,
    sot_TimeoutReply_FLAGS,
    sot_TimeoutReply_RAX,
    sot_TimeoutReply_RBX,
    sot_TimeoutReply_RCX,
    sot_TimeoutReply_RDX,
    sot_TimeoutReply_RSI,
    sot_TimeoutReply_RDI,
    sot_TimeoutReply_RBP,
    sot_TimeoutReply_R8,
    sot_TimeoutReply_R9,
    sot_TimeoutReply_R10,
    sot_TimeoutReply_R11,
    sot_TimeoutReply_R12,
    sot_TimeoutReply_R13,
    sot_TimeoutReply_R14,
    sot_TimeoutReply_R15,
    sot_TimeoutReply_TLS_BASE,
    sot_TimeoutReply_Length,
    SOT_FORCE_LONG_ENUM(sot_TimeoutReply_Msg)
} sot_TimeoutReply_Msg;
#endif
#endif /* __ASSEMBLER__ */
#define sot_FastMessageRegisters 4

/* IPC buffer is 1024 bytes, giving size bits of 10 */
#define sot_IPCBufferSizeBits 10

/* (Deprecated) First address in the virtual address space that is not accessible to user level */
#define sot_UserTop 0x00007ffffffff000

/* Last address in the virtual address space that is accessible to user level */
#define sot_UserVSpaceTop (sot_UserTop - 1)
