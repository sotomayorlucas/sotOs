/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>

#ifndef __ASSEMBLER__
typedef sot_word_t sot_ExceptIPCRegister SOT_DEPRECATED("use sot_UnknownSyscall_Msg");

#define EXCEPT_IPC_SYS_MR_R0 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R0)
#define EXCEPT_IPC_SYS_MR_R1 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R1)
#define EXCEPT_IPC_SYS_MR_R2 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R2)
#define EXCEPT_IPC_SYS_MR_R3 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R3)
#define EXCEPT_IPC_SYS_MR_R4 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R4)
#define EXCEPT_IPC_SYS_MR_R5 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R5)
#define EXCEPT_IPC_SYS_MR_R6 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R6)
#define EXCEPT_IPC_SYS_MR_R7 SOT_DEPRECATE_MACRO(sot_UnknownSyscall_R7)
#define EXCEPT_IPC_SYS_MR_PC SOT_DEPRECATE_MACRO(sot_UnknownSyscall_FaultIP)
#define EXCEPT_IPC_SYS_MR_SP SOT_DEPRECATE_MACRO(sot_UnknownSyscall_SP)
#define EXCEPT_IPC_SYS_MR_LR SOT_DEPRECATE_MACRO(sot_UnknownSyscall_LR)
#define EXCEPT_IPC_SYS_MR_CPSR SOT_DEPRECATE_MACRO(sot_UnknownSyscall_CPSR)
#define EXCEPT_IPC_SYS_MR_SYSCALL SOT_DEPRECATE_MACRO(sot_UnknownSyscall_Syscall)
#define EXCEPT_IPC_LENGTH SOT_DEPRECATE_MACRO(sot_UnknownSyscall_Length)

#endif /*__ASSEMBLER__*/
