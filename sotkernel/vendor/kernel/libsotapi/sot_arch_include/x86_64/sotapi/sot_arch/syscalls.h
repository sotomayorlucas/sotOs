/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#ifdef CONFIG_KERNEL_MCS
#define LIBSOT_MCS_REPLY reply
#else
#define LIBSOT_MCS_REPLY 0
#endif

#if defined(CONFIG_SYSENTER)
#include <sotapi/sot_arch/syscalls_sysenter.h>
#elif defined(CONFIG_SYSCALL)
#include <sotapi/sot_arch/syscalls_syscall.h>
#else
#error Unknown method for kernel syscalls
#endif

LIBSOT_INLINE_FUNC void sot_Send(sot_cap_t dest, sot_MessageInfo_t msgInfo)
{
    x64_sys_send(sot_SysSend, dest, msgInfo.words[0], sot_GetMR(0), sot_GetMR(1), sot_GetMR(2), sot_GetMR(3));
}

LIBSOT_INLINE_FUNC void sot_SendWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo,
                                          sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    x64_sys_send(sot_SysSend, dest, msgInfo.words[0],
                 (mr0 != sot_Null) ? *mr0 : 0,
                 (mr1 != sot_Null) ? *mr1 : 0,
                 (mr2 != sot_Null) ? *mr2 : 0,
                 (mr3 != sot_Null) ? *mr3 : 0
                );
}

LIBSOT_INLINE_FUNC void sot_NBSend(sot_cap_t dest, sot_MessageInfo_t msgInfo)
{
    x64_sys_send(sot_SysNBSend, dest, msgInfo.words[0], sot_GetMR(0), sot_GetMR(1), sot_GetMR(2), sot_GetMR(3));
}

LIBSOT_INLINE_FUNC void sot_NBSendWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo,
                                            sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    x64_sys_send(sot_SysNBSend, dest, msgInfo.words[0],
                 (mr0 != sot_Null) ? *mr0 : 0,
                 (mr1 != sot_Null) ? *mr1 : 0,
                 (mr2 != sot_Null) ? *mr2 : 0,
                 (mr3 != sot_Null) ? *mr3 : 0
                );
}

#ifndef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC void sot_Reply(sot_MessageInfo_t msgInfo)
{
    x64_sys_reply(sot_SysReply, msgInfo.words[0], sot_GetMR(0), sot_GetMR(1), sot_GetMR(2), sot_GetMR(3));
}

LIBSOT_INLINE_FUNC void sot_ReplyWithMRs(sot_MessageInfo_t msgInfo,
                                           sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    x64_sys_reply(sot_SysReply, msgInfo.words[0],
                  (mr0 != sot_Null) ? *mr0 : 0,
                  (mr1 != sot_Null) ? *mr1 : 0,
                  (mr2 != sot_Null) ? *mr2 : 0,
                  (mr3 != sot_Null) ? *mr3 : 0
                 );
}
#endif

LIBSOT_INLINE_FUNC void sot_Signal(sot_cap_t dest)
{
    x64_sys_send_null(sot_SysSend, dest, sot_MessageInfo_new(0, 0, 0, 1).words[0]);
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Recv(sot_cap_t src, sot_word_t *sender, sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Recv(sot_cap_t src, sot_word_t *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t mr0;
    sot_word_t mr1;
    sot_word_t mr2;
    sot_word_t mr3;

    x64_sys_recv(sot_SysRecv, src, &badge, &info.words[0], &mr0, &mr1, &mr2, &mr3, LIBSOT_MCS_REPLY);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_RecvWithMRs(sot_cap_t src, sot_word_t *sender,
                                                        sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3, sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_RecvWithMRs(sot_cap_t src, sot_word_t *sender,
                                                        sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    x64_sys_recv(sot_SysRecv, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, LIBSOT_MCS_REPLY);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
    if (mr2 != sot_Null) {
        *mr2 = msg2;
    }
    if (mr3 != sot_Null) {
        *mr3 = msg3;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBRecv(sot_cap_t src, sot_word_t *sender, sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBRecv(sot_cap_t src, sot_word_t *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t mr0;
    sot_word_t mr1;
    sot_word_t mr2;
    sot_word_t mr3;

    x64_sys_recv(sot_SysNBRecv, src, &badge, &info.words[0], &mr0, &mr1, &mr2, &mr3, LIBSOT_MCS_REPLY);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Wait(sot_cap_t src, sot_word_t *sender)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t mr0;
    sot_word_t mr1;
    sot_word_t mr2;
    sot_word_t mr3;

    x64_sys_recv(sot_SysWait, src, &badge, &info.words[0], &mr0, &mr1, &mr2, &mr3, 0);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_WaitWithMRs(sot_cap_t src, sot_word_t *sender,
                                                        sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    x64_sys_recv(sot_SysWait, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, 0);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
    if (mr2 != sot_Null) {
        *mr2 = msg2;
    }
    if (mr3 != sot_Null) {
        *mr3 = msg3;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBWait(sot_cap_t src, sot_word_t *sender)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t mr0;
    sot_word_t mr1;
    sot_word_t mr2;
    sot_word_t mr3;

    x64_sys_recv(sot_SysNBWait, src, &badge, &info.words[0], &mr0, &mr1, &mr2, &mr3, 0);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    if (sender) {
        *sender = badge;
    }

    return info;
}
#endif

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Call(sot_cap_t dest, sot_MessageInfo_t msgInfo)
{

    sot_MessageInfo_t info;
    sot_word_t mr0 = sot_GetMR(0);
    sot_word_t mr1 = sot_GetMR(1);
    sot_word_t mr2 = sot_GetMR(2);
    sot_word_t mr3 = sot_GetMR(3);

    x64_sys_send_recv(sot_SysCall, dest, &dest, msgInfo.words[0], &info.words[0], &mr0, &mr1, &mr2, &mr3, 0);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_CallWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo,
                                                        sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    sot_MessageInfo_t info;
    sot_word_t msg0 = 0;
    sot_word_t msg1 = 0;
    sot_word_t msg2 = 0;
    sot_word_t msg3 = 0;

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }
    if (mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 1) {
        msg1 = *mr1;
    }
    if (mr2 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 2) {
        msg2 = *mr2;
    }
    if (mr3 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 3) {
        msg3 = *mr3;
    }

    x64_sys_send_recv(sot_SysCall, dest, &dest, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3, 0);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
    if (mr2 != sot_Null) {
        *mr2 = msg2;
    }
    if (mr3 != sot_Null) {
        *mr3 = msg3;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecv(sot_cap_t dest, sot_MessageInfo_t msgInfo, sot_word_t *sender,
                                                      sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecv(sot_cap_t dest, sot_MessageInfo_t msgInfo, sot_word_t *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t mr0 = sot_GetMR(0);
    sot_word_t mr1 = sot_GetMR(1);
    sot_word_t mr2 = sot_GetMR(2);
    sot_word_t mr3 = sot_GetMR(3);

    x64_sys_send_recv(sot_SysReplyRecv, dest, &badge, msgInfo.words[0], &info.words[0], &mr0, &mr1, &mr2, &mr3,
                      LIBSOT_MCS_REPLY);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecvWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo,
                                                             sot_word_t *sender,
                                                             sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3, sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecvWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo,
                                                             sot_word_t *sender,
                                                             sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0 = 0;
    sot_word_t msg1 = 0;
    sot_word_t msg2 = 0;
    sot_word_t msg3 = 0;

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }
    if (mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 1) {
        msg1 = *mr1;
    }
    if (mr2 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 2) {
        msg2 = *mr2;
    }
    if (mr3 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 3) {
        msg3 = *mr3;
    }

    x64_sys_send_recv(sot_SysReplyRecv, dest, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3,
                      LIBSOT_MCS_REPLY);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
    if (mr2 != sot_Null) {
        *mr2 = msg2;
    }
    if (mr3 != sot_Null) {
        *mr3 = msg3;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendRecv(sot_cap_t dest, sot_MessageInfo_t msgInfo, sot_cap_t src,
                                                       sot_word_t *sender, sot_cap_t reply)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t mr0 = sot_GetMR(0);
    sot_word_t mr1 = sot_GetMR(1);
    sot_word_t mr2 = sot_GetMR(2);
    sot_word_t mr3 = sot_GetMR(3);

    x64_sys_nbsend_recv(sot_SysNBSendRecv, dest, src, &badge, msgInfo.words[0], &info.words[0], &mr0, &mr1, &mr2, &mr3,
                        reply);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendRecvWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo, sot_cap_t src,
                                                              sot_word_t *sender,
                                                              sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3, sot_cap_t reply)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0 = 0;
    sot_word_t msg1 = 0;
    sot_word_t msg2 = 0;
    sot_word_t msg3 = 0;

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }
    if (mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 1) {
        msg1 = *mr1;
    }
    if (mr2 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 2) {
        msg2 = *mr2;
    }
    if (mr3 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 3) {
        msg3 = *mr3;
    }

    x64_sys_nbsend_recv(sot_SysNBSendRecv, dest, src, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3,
                        reply);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
    if (mr2 != sot_Null) {
        *mr2 = msg2;
    }
    if (mr3 != sot_Null) {
        *mr3 = msg3;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendWait(sot_cap_t dest, sot_MessageInfo_t msgInfo, sot_cap_t src,
                                                       sot_word_t *sender)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t mr0 = sot_GetMR(0);
    sot_word_t mr1 = sot_GetMR(1);
    sot_word_t mr2 = sot_GetMR(2);
    sot_word_t mr3 = sot_GetMR(3);

    /* NBSendWait sends to the supplied reply cap, not to a supplied
     * notification object. So the "dest" argument to x64_sys_nbsend_recv is 0.
     *
     * See handleSyscall() in the kernel, especially the differences between
     * SysNBSendRecv and SysNBSendWait.
     */
    x64_sys_nbsend_recv(sot_SysNBSendWait, 0, src, &badge, msgInfo.words[0], &info.words[0], &mr0, &mr1, &mr2, &mr3, dest);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendWaitWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo, sot_cap_t src,
                                                              sot_word_t *sender,
                                                              sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0 = 0;
    sot_word_t msg1 = 0;
    sot_word_t msg2 = 0;
    sot_word_t msg3 = 0;

    /* See handleSyscall, specifically `SysReplyRecv`.
     *
     * This syscall (SysReplyRecv) sends to the reply cap passed in the replyRegister, and then
     * performs a receive on the capability in the capRegister, so this "src" argument is not
     * used.
     */
    (void)src;

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }
    if (mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 1) {
        msg1 = *mr1;
    }
    if (mr2 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 2) {
        msg2 = *mr2;
    }
    if (mr3 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 3) {
        msg3 = *mr3;
    }

    x64_sys_send_recv(sot_SysReplyRecv, dest, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3, dest);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
    if (mr2 != sot_Null) {
        *mr2 = msg2;
    }
    if (mr3 != sot_Null) {
        *mr3 = msg3;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}
#endif

LIBSOT_INLINE_FUNC void sot_Yield(void)
{
    x64_sys_null(sot_SysYield);
    asm volatile("" ::: "memory");
}

#ifdef CONFIG_VTX
LIBSOT_INLINE_FUNC sot_word_t sot_VMEnter(sot_word_t *sender)
{
    sot_word_t fault;
    sot_word_t badge;
    sot_word_t mr0 = sot_GetMR(0);
    sot_word_t mr1 = sot_GetMR(1);
    sot_word_t mr2 = sot_GetMR(2);
    sot_word_t mr3 = sot_GetMR(3);

    x64_sys_send_recv(sot_SysVMEnter, 0, &badge, 0, &fault, &mr0, &mr1, &mr2, &mr3, 0);

    sot_SetMR(0, mr0);
    sot_SetMR(1, mr1);
    sot_SetMR(2, mr2);
    sot_SetMR(3, mr3);
    if (!fault && sender) {
        *sender = badge;
    }
    return fault;
}
#endif

#ifdef CONFIG_PRINTING
LIBSOT_INLINE_FUNC void sot_DebugPutChar(char c)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    x64_sys_send_recv(sot_SysDebugPutChar, c, &unused0, 0, &unused1, &unused2, &unused3, &unused4, &unused5, 0);
}

LIBSOT_INLINE_FUNC void sot_DebugPutString(char *str)
{
    for (char *s = str; *s; s++) {
        sot_DebugPutChar(*s);
    }
    return;
}

LIBSOT_INLINE_FUNC void sot_DebugDumpScheduler(void)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    x64_sys_send_recv(sot_SysDebugDumpScheduler, 0, &unused0, 0, &unused1, &unused2, &unused3, &unused4, &unused5, 0);
}
#endif

#ifdef CONFIG_DEBUG_BUILD
LIBSOT_INLINE_FUNC void sot_DebugHalt(void)
{
    x64_sys_null(sot_SysDebugHalt);
    asm volatile("" :::"memory");
}
#endif

#if defined(CONFIG_KERNEL_X86_DANGEROUS_MSR)
LIBSOT_INLINE_FUNC void sot_X86DangerousWRMSR(sot_Uint32 msr, sot_Uint64 value)
{
    x64_sys_send(sot_SysX86DangerousWRMSR, msr, 0, value, 0, 0, 0);
}
LIBSOT_INLINE_FUNC sot_Uint64 sot_X86DangerousRDMSR(sot_Uint32 msr)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t val;
    x64_sys_recv(sot_SysX86DangerousRDMSR, msr, &unused0, &unused1, &val, &unused2, &unused3, &unused4, 0);
    return val;
}
#endif

#if defined(CONFIG_DEBUG_BUILD)
LIBSOT_INLINE_FUNC void sot_DebugSnapshot(void)
{
    x64_sys_null(sot_SysDebugSnapshot);
    asm volatile("" :::"memory");
}
#endif

#ifdef CONFIG_DEBUG_BUILD
LIBSOT_INLINE_FUNC sot_Uint32 sot_DebugCapIdentify(sot_cap_t cap)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    x64_sys_send_recv(sot_SysDebugCapIdentify, cap, &cap, 0, &unused0, &unused1, &unused2, &unused3, &unused4, 0);
    return (sot_Uint32)cap;
}
#endif

#ifdef CONFIG_DEBUG_BUILD
char *strcpy(char *, const char *);
LIBSOT_INLINE_FUNC void sot_DebugNameThread(sot_cap_t tcb, const char *name)
{

    strcpy((char *)sot_GetIPCBuffer()->msg, name);

    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    x64_sys_send_recv(sot_SysDebugNameThread, tcb, &unused0, 0, &unused1, &unused2, &unused3, &unused4, &unused5, 0);
}

#if CONFIG_ENABLE_SMP_SUPPORT
LIBSOT_INLINE_FUNC sot_word_t sot_DebugGetThreadAffinity(sot_cap_t tcb)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    sot_word_t affinity = 0;

    x64_sys_send_recv(sot_SysDebugGetThreadAffinity, tcb, &affinity, 0,
                      &unused0, &unused1, &unused2, &unused3, &unused4, 0);
    return affinity;
}
#endif /* CONFIG_ENABLE_SMP_SUPPORT */
#endif /* CONFIG_DEBUG_BUILD */

#if defined(CONFIG_DANGEROUS_CODE_INJECTION)
LIBSOT_INLINE_FUNC void sot_DebugRun(void (*userfn)(void *), void *userarg)
{
    x64_sys_send_null(sot_SysDebugRun, (sot_word_t)userfn, (sot_word_t)userarg);
    asm volatile("" ::: "memory");
}
#endif

#if CONFIG_ENABLE_BENCHMARKS
LIBSOT_INLINE_FUNC sot_err_t sot_BenchmarkResetLog(void)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    sot_word_t ret;

    x64_sys_send_recv(sot_SysBenchmarkResetLog, 0, &ret, 0, &unused0, &unused1, &unused2, &unused3, &unused4, 0);

    return (sot_err_t)ret;
}

LIBSOT_INLINE_FUNC sot_word_t sot_BenchmarkFinalizeLog(void)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t index_ret;
    x64_sys_send_recv(sot_SysBenchmarkFinalizeLog, 0, &index_ret, 0, &unused0, &unused1, &unused2, &unused3, &unused4, 0);

    return (sot_word_t)index_ret;
}

LIBSOT_INLINE_FUNC sot_err_t sot_BenchmarkSetLogBuffer(sot_word_t frame_cptr)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    x64_sys_send_recv(sot_SysBenchmarkSetLogBuffer, frame_cptr, &frame_cptr, 0, &unused0, &unused1, &unused2, &unused3,
                      &unused4, 0);

    return (sot_err_t) frame_cptr;
}

LIBSOT_INLINE_FUNC void sot_BenchmarkNullSyscall(void)
{
    x64_sys_null(sot_SysBenchmarkNullSyscall);
    asm volatile("" ::: "memory");
}

LIBSOT_INLINE_FUNC void sot_BenchmarkFlushCaches(void)
{
    x64_sys_null(sot_SysBenchmarkFlushCaches);
    asm volatile("" ::: "memory");
}

#ifdef CONFIG_BENCHMARK_TRACK_UTILISATION
LIBSOT_INLINE_FUNC void sot_BenchmarkGetThreadUtilisation(sot_word_t tcb_cptr)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    x64_sys_send_recv(sot_SysBenchmarkGetThreadUtilisation, tcb_cptr, &unused0, 0, &unused1, &unused2, &unused3, &unused4,
                      &unused5, 0);
}

LIBSOT_INLINE_FUNC void sot_BenchmarkResetThreadUtilisation(sot_word_t tcb_cptr)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    x64_sys_send_recv(sot_SysBenchmarkResetThreadUtilisation, tcb_cptr, &unused0, 0, &unused1, &unused2, &unused3,
                      &unused4, &unused5, 0);
}

#ifdef CONFIG_DEBUG_BUILD
LIBSOT_INLINE_FUNC void sot_BenchmarkDumpAllThreadsUtilisation(void)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    x64_sys_send_recv(sot_SysBenchmarkDumpAllThreadsUtilisation, 0, &unused0, 0, &unused1, &unused2, &unused3, &unused4,
                      &unused5, 0);
}

LIBSOT_INLINE_FUNC void sot_BenchmarkResetAllThreadsUtilisation(void)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    x64_sys_send_recv(sot_SysBenchmarkResetAllThreadsUtilisation, 0, &unused0, 0, &unused1, &unused2, &unused3, &unused4,
                      &unused5, 0);
}

#endif
#endif /* CONFIG_BENCHMARK_TRACK_UTILISATION */
#endif /* CONFIG_ENABLE_BENCHMARKS */

#ifdef CONFIG_SET_TLS_BASE_SELF
LIBSOT_INLINE_FUNC void sot_SetTLSBase(sot_word_t tls_base)
{
    x64_sys_send_null(sot_SysSetTLSBase, tls_base, 0);
    asm volatile("" ::: "memory");
}
#endif /* CONFIG_SET_TLS_BASE_SELF */

