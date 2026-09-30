/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/macros.h>

#ifndef __ASSEMBLER__

#define EXCEPT_IPC_LENGTH SOT_DEPRECATE_MACRO(sot_UnknownSyscall_Length)

typedef sot_word_t sot_UserExceptIPCRegister SOT_DEPRECATED("use sot_UserException_Msg");

#define EXCEPT_IPC_USER_MR_FAULT_IP  SOT_DEPRECATE_MACRO(sot_UserException_FaultIP)
#define EXCEPT_IPC_USER_MR_ESP SOT_DEPRECATE_MACRO(sot_UserException_SP)
#define EXCEPT_IPC_USER_MR_EFLAGS SOT_DEPRECATE_MACRO(sot_UserException_EFLAGS)
#define EXCEPT_IPC_USER_MR_NUMBER SOT_DEPRECATE_MACRO(sot_UserException_Number)
#define EXCEPT_IPC_USER_MR_CODE SOT_DEPRECATE_MACRO(sot_UserException_Code)
#define SOT_USER_EXCEPT_IPC_LENGTH

typedef sot_word_t sot_ExceptIPCRegister SOT_DEPRECATED("use sot_UnknownSyscall_Msg");

#define EXCEPT_IPC_SYS_MR_EAX SOT_DEPRECATE_MACRO(sot_UnknownSyscall_EAX)
#define EXCEPT_IPC_SYS_MR_EBX SOT_DEPRECATE_MACRO(sot_UnknownSyscall_EBX)
#define EXCEPT_IPC_SYS_MR_ECX SOT_DEPRECATE_MACRO(sot_UnknownSyscall_ECX)
#define EXCEPT_IPC_SYS_MR_EDX SOT_DEPRECATE_MACRO(sot_UnknownSyscall_EDX)
#define EXCEPT_IPC_SYS_MR_ESI SOT_DEPRECATE_MACRO(sot_UnknownSyscall_ESI)
#define EXCEPT_IPC_SYS_MR_EDI SOT_DEPRECATE_MACRO(sot_UnknownSyscall_EDI)
#define EXCEPT_IPC_SYS_MR_EBP SOT_DEPRECATE_MACRO(sot_UnknownSyscall_EBP)
#define EXCEPT_IPC_SYS_MR_EIP SOT_DEPRECATE_MACRO(sot_UnknownSyscall_FaultIP)
#define EXCEPT_IPC_SYS_MR_ESP SOT_DEPRECATE_MACRO(sot_UnknownSyscall_SP)
#define EXCEPT_IPC_SYS_MR_EFLAGS SOT_DEPRECATE_MACRO(sot_UnknownSyscall_FLAGS)
#define EXCEPT_IPC_SYS_MR_SYSCALL SOT_DEPRECATE_MACRO(sot_UnknownSyscall_Syscall)
#define SOT_EXCEPT_IPC_LENGTH SOT_DEPRECATE_MACRO(sot_UnknownSyscall_Length)

typedef union {
    struct {
        sot_word_t fault_ip;
        sot_word_t esp;
        sot_word_t eflags;
        sot_word_t exception_number;
        sot_word_t exception_code;
    } regs;
    sot_word_t raw[5];
}   sot_UserExceptionIpcRegisters SOT_DEPRECATED("Use sot_Fault_t");

typedef union {
    struct {
        sot_word_t eax;
        sot_word_t ebx;
        sot_word_t ecx;
        sot_word_t edx;
        sot_word_t esi;
        sot_word_t edi;
        sot_word_t ebp;
        sot_word_t eip;
        sot_word_t esp;
        sot_word_t eflags;
        sot_word_t syscall;
    } regs;
    sot_word_t raw[11];
} sot_ExceptionIpcRegisters SOT_DEPRECATED("Use sot_Fault_t");


static inline SOT_DEPRECATED("") sot_Bool sot_Fault_isWriteFault(sot_word_t FaultStatusRegister)
{
    return (FaultStatusRegister & 0x2);
}

static inline SOT_DEPRECATED("") sot_Bool sot_Fault_isReadFault(sot_word_t FaultStatusRegister)
{
    return !(FaultStatusRegister & 0x2);
}

static inline SOT_DEPRECATED("") sot_Bool sot_Fault_isProtectionFault(sot_word_t FaultStatusRegister)
{
    return (FaultStatusRegister & 0x1);
}

static inline SOT_DEPRECATED("") sot_Bool sot_Fault_isNonPresentFault(sot_word_t FaultStatusRegister)
{
    return !(FaultStatusRegister & 0x1);
}

#endif /*__ASSEMBLER__*/
