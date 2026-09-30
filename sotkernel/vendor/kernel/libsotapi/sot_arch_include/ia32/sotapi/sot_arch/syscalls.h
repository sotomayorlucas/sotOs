/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/functions.h>
#include <sotapi/types.h>

/*
 * A general description of the x86_sys_ functions and what they do can be found in
 * the ARM aarch32 syscalls.h file (substituting ARM for x86)
 *
 * Further there are two version of every function, one that supports Position
 * Independent Code, and one that does not. The PIC variant works to preserve
 * EBX, which is used by the compiler, and has to do additional work to save/restore
 * and juggle the contents of EBX as the kernel ABI uses EBX
 */

#ifdef CONFIG_KERNEL_MCS
#define MCS_COND(a,b) a
#else
#define MCS_COND(a,b) b
#endif


#if defined(__pic__)

/* mr2 doesn't get used on CONFIG_KERNEL_MCS */
static inline void x86_sys_send(sot_Word sys, sot_Word dest, sot_Word info, sot_Word mr1,
                                LIBSOT_UNUSED sot_Word mr2)
{
    asm volatile(
        "pushl %%ebp       \n"
        "pushl %%ebx       \n"
        MCS_COND(, "movl %%ecx, %%ebp \n")
        "movl %%esp, %%ecx \n"
        "movl %%edx, %%ebx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "popl %%ebx        \n"
        "popl %%ebp        \n"
        : "+d"(dest)
        : "a"(sys),
        "S"(info),
        "D"(mr1)
#ifdef CONFIG_KERNEL_MCS
        : "%ecx"
#else
        , "c"(mr2)
#endif
    );
}

#ifndef CONFIG_KERNEL_MCS
static inline void x86_sys_reply(sot_Word sys, sot_Word info, sot_Word mr1, sot_Word mr2)
{
    asm volatile(
        "pushl %%ebp       \n"
        "pushl %%ebx       \n"
        "movl %%ecx, %%ebp \n"
        "movl %%esp, %%ecx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "popl %%ebx        \n"
        "popl %%ebp        \n"
        :
        : "a"(sys),
        "S"(info),
        "D"(mr1),
        "c"(mr2)
        : "%edx"
    );
}
#endif /* !CONFIG_KERNEL_MCS */

static inline void x86_sys_send_null(sot_Word sys, sot_Word src, sot_Word info)
{
    asm volatile(
        "pushl %%ebp       \n"
        "pushl %%ebx       \n"
        "movl %%esp, %%ecx \n"
        "movl %%edx, %%ebx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "popl %%ebx        \n"
        "popl %%ebp        \n"
        : "+d"(src)
        : "a"(sys),
        "S"(info)
        : "%ecx"
    );
}

static inline void x86_sys_recv(sot_Word sys, sot_Word src, sot_Word *out_badge, sot_Word *out_info,
                                sot_Word *out_mr1, MCS_COND(sot_Word reply, sot_Word *out_mr2))
{
    asm volatile(
        "pushl %%ebp       \n"
        "pushl %%ebx       \n"
        MCS_COND("movl %%ecx, %%ebp \n",)
        "movl %%esp, %%ecx \n"
        "movl %%edx, %%ebx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "movl %%ebx, %%edx \n"
        "popl %%ebx        \n"
        "movl %%ebp, %%ecx \n"
        "popl %%ebp        \n"
        :
        "=d"(*out_badge),
        "=S"(*out_info),
        "=D"(*out_mr1),
        MCS_COND("+c"(reply), "=c"(*out_mr2))
        : "a"(sys),
        "d"(src)
        : "memory"
    );
}

static inline void x86_sys_send_recv(sot_Word sys, sot_Word dest, sot_Word *out_badge, sot_Word info,
                                     sot_Word *out_info, sot_Word *in_out_mr1, MCS_COND(sot_Word reply, sot_Word *in_out_mr2))
{
    asm volatile(
        "pushl %%ebp       \n"
        "pushl %%ebx       \n"
        MCS_COND("movl %%ecx, %%ebp \n",)
        "movl %%esp, %%ecx \n"
        "movl %%edx, %%ebx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "movl %%ebx, %%edx \n"
        "popl %%ebx        \n"
        "movl %%ebp, %%ecx \n"
        "popl %%ebp        \n"
        :
        "=S"(*out_info),
        "=D"(*in_out_mr1),
        "=d"(*out_badge),
        MCS_COND("+c"(reply), "=c"(*in_out_mr2))
        : "a"(sys),
        "S"(info),
        "D"(*in_out_mr1),
#ifndef CONFIG_KERNEL_MCS
        "c"(*in_out_mr2),
#endif
        "d"(dest)
        : "memory"
    );
}

#ifdef CONFIG_KERNEL_MCS
static inline void x86_sys_nbsend_wait(sot_Word sys, sot_Word src, sot_Word *out_badge, sot_Word info,
                                       sot_Word *out_info, sot_Word *in_out_mr1, sot_Word reply)
{
    asm volatile(
        "pushl %%ebp       \n"
        "pushl %%ebx       \n"
        "movl %%ecx, %%ebp \n"
        "movl %%esp, %%ecx \n"
        "movl %%edx, %%ebx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "movl %%ebx, %%edx \n"
        "popl %%ebx        \n"
        "movl %%ebp, %%ecx \n"
        "popl %%ebp        \n"
        :
        "=S"(*out_info),
        "=D"(*in_out_mr1),
        "=d"(*out_badge)
        , "+c"(reply)
        : "a"(sys),
        "S"(info),
        "D"(*in_out_mr1),
        "d"(src)
        : "memory"
    );
}
#endif /* CONFIG_KERNEL_MCS */



static inline void x86_sys_null(sot_Word sys)
{
    asm volatile(
        "pushl %%ebp       \n"
        "pushl %%ebx       \n"
        "movl %%esp, %%ecx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "popl %%ebx        \n"
        "popl %%ebp        \n"
        :
        : "a"(sys)
        : "%ecx", "%edx"
    );
}

#else

static inline void x86_sys_send(sot_Word sys, sot_Word dest, sot_Word info, sot_Word mr1, sot_Word mr2)
{
    asm volatile(
        "pushl %%ebp       \n"
#ifndef CONFIG_KERNEL_MCS
        "movl %%ecx, %%ebp \n"
#endif
        "movl %%esp, %%ecx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "popl %%ebp        \n"
        :
        : "a"(sys),
        "b"(dest),
        "S"(info),
        "D"(mr1)
#ifdef CONFIG_KERNEL_MCS
        : "%ecx",
#else
        , "c"(mr2):
#endif
        "%edx"
    );
}

#ifndef CONFIG_KERNEL_MCS
static inline void x86_sys_reply(sot_Word sys, sot_Word info, sot_Word mr1, sot_Word mr2)
{
    asm volatile(
        "pushl %%ebp       \n"
        "movl %%ecx, %%ebp \n"
        "movl %%esp, %%ecx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "popl %%ebp        \n"
        :
        : "a"(sys),
        "S"(info),
        "D"(mr1),
        "c"(mr2)
        : "%ebx", "%edx"
    );
}
#endif

static inline void x86_sys_send_null(sot_Word sys, sot_Word dest, sot_Word info)
{
    asm volatile(\
                 "pushl %%ebp       \n"
                 "movl %%esp, %%ecx \n"
                 "leal 1f, %%edx    \n"
                 "1:                \n"
                 "sysenter          \n"
                 "popl %%ebp        \n"
                 :
                 : "a"(sys),
                 "b"(dest),
                 "S"(info)
                 : "%ecx", "edx"
                );
}

static inline void x86_sys_recv(sot_Word sys, sot_Word src, sot_Word *out_badge, sot_Word *out_info,
                                sot_Word *out_mr1, MCS_COND(sot_Word reply, sot_Word *out_mr2))
{
    asm volatile(\
                 "pushl %%ebp       \n"
                 MCS_COND("movl %%ecx, %%ebp \n",)
                 "movl %%esp, %%ecx \n"
                 "leal 1f, %%edx    \n"
                 "1:                \n"
                 "sysenter          \n"
                 "movl %%ebp, %%ecx \n"
                 "popl %%ebp        \n"
                 : "=b"(*out_badge),
                 "=S"(*out_info),
                 "=D"(*out_mr1),
                 MCS_COND("+c"(reply), "=c"(*out_mr2))
                 : "a"(sys),
                 "b"(src)
                 : "%edx", "memory"
                );
}

static inline void x86_sys_send_recv(sot_Word sys, sot_Word dest, sot_Word *out_badge, sot_Word info,
                                     sot_Word *out_info, sot_Word *in_out_mr1, MCS_COND(sot_Word reply, sot_Word *in_out_mr2))
{
    asm volatile(
        "pushl %%ebp       \n"
        "movl %%ecx, %%ebp \n"
        "movl %%esp, %%ecx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "movl %%ebp, %%ecx \n"
        "popl %%ebp        \n"
        : "=S"(*out_info),
        "=D"(*in_out_mr1),
        "=b"(*out_badge),
        MCS_COND("+c"(reply), "=c"(*in_out_mr2))
        : "a"(sys),
        "S"(info),
        "D"(*in_out_mr1),
#ifndef CONFIG_KERNEL_MCS
        "c"(*in_out_mr2),
#endif
        "b"(dest)
        : "%edx", "memory"
    );
}

#ifdef CONFIG_KERNEL_MCS
static inline void x86_sys_nbsend_wait(sot_Word sys, sot_Word src, sot_Word *out_badge, sot_Word info,
                                       sot_Word *out_info, sot_Word *in_out_mr1, sot_Word reply)
{
    asm volatile(
        "pushl %%ebp       \n"
        "movl %%ecx, %%ebp \n"
        "movl %%esp, %%ecx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "movl %%ebp, %%ecx \n"
        "popl %%ebp        \n"
        : "=S"(*out_info),
        "=D"(*in_out_mr1),
        "=b"(*out_badge),
        "+c"(reply)
        : "a"(sys),
        "S"(info),
        "D"(*in_out_mr1),
        "b"(src)
        : "%edx", "memory"
    );
}
#endif /* CONFIG_KERNEL_MCS */

static inline void x86_sys_null(sot_Word sys)
{
    asm volatile(
        "pushl %%ebp       \n"
        "movl %%esp, %%ecx \n"
        "leal 1f, %%edx    \n"
        "1:                \n"
        "sysenter          \n"
        "popl %%ebp        \n"
        :
        : "a"(sys)
        : "%ebx", "%ecx", "%edx"
    );
}

#endif /* defined(__pic__) */
#ifdef CONFIG_KERNEL_MCS
#define GET_MRS sot_GetMR(0), 0
#define MAYBE_GET_MRS mr0 != sot_Null ? *mr0 : 0
#define MR_ARGS sot_Word *mr0
#define RECV_MRS &mr0
#define REPLY &mr0
#else
#define MCS_MAYBE_GET_MR1 sot_GetMR(1)
#define MAYBE_GET_MRS mr0 != sot_Null ? *mr0 : 0, mr1 != sot_Null ? *mr1 : 0
#define MR_ARGS
#define RECV_MRS &mr0, &mr1
#endif

LIBSOT_INLINE_FUNC void sot_Send(sot_CPtr dest, sot_MessageInfo_t msgInfo)
{
    x86_sys_send(sot_SysSend, dest, msgInfo.words[0], sot_GetMR(0), MCS_COND(0, sot_GetMR(1)));
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC void sot_SendWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word *mr0)
#else
LIBSOT_INLINE_FUNC void sot_SendWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word *mr0, sot_Word *mr1)
#endif
{
    x86_sys_send(sot_SysSend, dest, msgInfo.words[0], mr0 != sot_Null ? *mr0 : 0, MCS_COND(0,
                                                                                             mr1 != sot_Null ? *mr1 : 0));
}

LIBSOT_INLINE_FUNC void sot_NBSend(sot_CPtr dest, sot_MessageInfo_t msgInfo)
{
    x86_sys_send(sot_SysNBSend, dest, msgInfo.words[0], sot_GetMR(0), MCS_COND(0, sot_GetMR(1)));
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC void sot_NBSendWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word *mr0)
#else
LIBSOT_INLINE_FUNC void sot_NBSendWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word *mr0, sot_Word *mr1)
#endif
{
    x86_sys_send(sot_SysNBSend, dest, msgInfo.words[0], mr0 != sot_Null ? *mr0 : 0, MCS_COND(0,
                                                                                               mr1 != sot_Null ? *mr1 : 0));
}

#ifndef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC void sot_Reply(sot_MessageInfo_t msgInfo)
{
    x86_sys_reply(sot_SysReply, msgInfo.words[0], sot_GetMR(0), sot_GetMR(1));
}

LIBSOT_INLINE_FUNC void sot_ReplyWithMRs(sot_MessageInfo_t msgInfo,
                                           sot_Word *mr0, sot_Word *mr1)
{
    x86_sys_reply(sot_SysReply, msgInfo.words[0], mr0 != sot_Null ? *mr0 : 0, mr1 != sot_Null ? *mr1 : 0);
}
#endif /* !CONFIG_KERNEL_MCS */

LIBSOT_INLINE_FUNC void sot_Signal(sot_CPtr dest)
{
    x86_sys_send_null(sot_SysSend, dest, sot_MessageInfo_new(0, 0, 0, 0).words[0]);
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Recv(sot_CPtr src, sot_Word *sender, sot_CPtr reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Recv(sot_CPtr src, sot_Word *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word mr0;
    LIBSOT_UNUSED sot_Word mr1;

    x86_sys_recv(sot_SysRecv, src, &badge, &info.words[0], &mr0, MCS_COND(reply, &mr1));

    sot_SetMR(0, mr0);
#ifndef CONFIG_KERNEL_MCS
    sot_SetMR(1, mr1);
#endif
    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_RecvWithMRs(sot_CPtr src, sot_Word *sender,
                                                        sot_Word *mr0, sot_CPtr reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_RecvWithMRs(sot_CPtr src, sot_Word *sender,
                                                        sot_Word *mr0, sot_Word *mr1)
#endif
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word msg0 = 0;
    LIBSOT_UNUSED sot_Word msg1 = 0;

    x86_sys_recv(sot_SysRecv, src, &badge, &info.words[0], &msg0, MCS_COND(reply, &msg1));

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }

#ifndef CONFIG_KERNEL_MCS
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
#endif

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBRecv(sot_CPtr src, sot_Word *sender, sot_CPtr reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBRecv(sot_CPtr src, sot_Word *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word mr0;
    LIBSOT_UNUSED sot_Word mr1;

    x86_sys_recv(sot_SysNBRecv, src, &badge, &info.words[0], &mr0, MCS_COND(reply, &mr1));

    sot_SetMR(0, mr0);
#ifndef CONFIG_KERNEL_MCS
    sot_SetMR(1, mr1);
#endif

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Wait(sot_CPtr src, sot_Word *sender)
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word mr0;

    x86_sys_recv(sot_SysWait, src, &badge, &info.words[0], &mr0, 0);

    sot_SetMR(0, mr0);

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_WaitWithMRs(sot_CPtr src, sot_Word *sender,
                                                        sot_Word *mr0)
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word msg0 = 0;

    x86_sys_recv(sot_SysWait, src, &badge, &info.words[0], &msg0, 0);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBWait(sot_CPtr src, sot_Word *sender)
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word mr0;

    x86_sys_recv(sot_SysNBWait, src, &badge, &info.words[0], &mr0, 0);

    sot_SetMR(0, mr0);

    if (sender) {
        *sender = badge;
    }

    return info;
}
#endif /* CONFIG_KERNEL_MCS */

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Call(sot_CPtr dest, sot_MessageInfo_t msgInfo)
{
    sot_MessageInfo_t info;
    sot_Word mr0 = sot_GetMR(0);
    LIBSOT_UNUSED sot_Word mr1 = MCS_COND(0, sot_GetMR(1));

    x86_sys_send_recv(sot_SysCall, dest, &dest, msgInfo.words[0], &info.words[0], &mr0, MCS_COND(0, &mr1));

    sot_SetMR(0, mr0);
#ifndef CONFIG_KERNEL_MCS
    sot_SetMR(1, mr1);
#endif

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_CallWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo,
                                                        sot_Word *mr0)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_CallWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo,
                                                        sot_Word *mr0, sot_Word *mr1)
#endif
{
    sot_MessageInfo_t info;
    sot_Word msg0 = 0;
    LIBSOT_UNUSED sot_Word msg1 = 0;

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }

#ifndef CONFIG_KERNEL_MCS
    if (mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 1) {
        msg1 = *mr1;
    }
#endif

    x86_sys_send_recv(sot_SysCall, dest, &dest, msgInfo.words[0], &info.words[0], &msg0, MCS_COND(0, &msg1));

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
#ifndef CONFIG_KERNEL_MCS
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
#endif

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecv(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word *sender,
                                                      sot_CPtr reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecv(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word mr0 = sot_GetMR(0);
    LIBSOT_UNUSED sot_Word mr1 = MCS_COND(0, sot_GetMR(1));

    x86_sys_send_recv(sot_SysReplyRecv, dest, &badge, msgInfo.words[0], &info.words[0], &mr0,
                      MCS_COND(reply, &mr1));

    sot_SetMR(0, mr0);
#ifndef CONFIG_KERNEL_MCS
    sot_SetMR(1, mr1);
#endif

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecvWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo,
                                                             sot_Word *sender,
                                                             sot_Word *mr0, sot_CPtr reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecvWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo,
                                                             sot_Word *sender,
                                                             sot_Word *mr0, sot_Word *mr1)
#endif
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word msg0 = 0;
    LIBSOT_UNUSED sot_Word msg1 = 0;

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }

#ifndef CONFIG_KERNEL_MCS
    if (mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 1) {
        msg1 = *mr1;
    }
#endif
    x86_sys_send_recv(sot_SysReplyRecv, dest, &badge, msgInfo.words[0], &info.words[0], &msg0, MCS_COND(0, &msg1));

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }
#ifndef CONFIG_KERNEL_MCS
    if (mr1 != sot_Null) {
        *mr1 = msg1;
    }
#endif

    if (sender) {
        *sender = badge;
    }

    return info;
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendRecv(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word src,
                                                       sot_Word *sender, sot_CPtr reply)
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word mr0 = sot_GetMR(0);

    /* no spare registers on ia32 -> must use ipc buffer */
    sot_SetUserData(dest);

    x86_sys_nbsend_wait(sot_SysNBSendRecv, src, &badge, msgInfo.words[0], &info.words[0], &mr0, reply);

    sot_SetMR(0, mr0);

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendRecvWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word src,
                                                              sot_Word *sender,
                                                              sot_Word *mr0, sot_CPtr reply)
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word msg0 = 0;

    /* no spare registers on ia32 -> must use ipc buffer */
    sot_SetUserData(dest);

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }

    x86_sys_nbsend_wait(sot_SysNBSendRecv, src, &badge, msgInfo.words[0], &info.words[0], &msg0, reply);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendWait(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word src,
                                                       sot_Word *sender)
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word mr0 = sot_GetMR(0);

    x86_sys_nbsend_wait(sot_SysNBSendWait, src, &badge, msgInfo.words[0], &info.words[0], &mr0, dest);

    sot_SetMR(0, mr0);

    if (sender) {
        *sender = badge;
    }

    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBSendWaitWithMRs(sot_CPtr dest, sot_MessageInfo_t msgInfo, sot_Word src,
                                                              sot_Word *sender,
                                                              sot_Word *mr0)
{
    sot_MessageInfo_t info;
    sot_Word badge;
    sot_Word msg0 = 0;

    if (mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0) {
        msg0 = *mr0;
    }

    x86_sys_nbsend_wait(sot_SysReplyRecv, src, &badge, msgInfo.words[0], &info.words[0], &msg0, dest);

    if (mr0 != sot_Null) {
        *mr0 = msg0;
    }

    if (sender) {
        *sender = badge;
    }

    return info;
}
#endif /* CONFIG_KERNEL_MCS */

LIBSOT_INLINE_FUNC void sot_Yield(void)
{
    x86_sys_null(sot_SysYield);
    asm volatile("" :::"%esi", "%edi", "memory");
}

#ifdef CONFIG_VTX
LIBSOT_INLINE_FUNC sot_Word sot_VMEnter(sot_Word *sender)
{
    sot_Word fault;
    sot_Word badge;
    sot_Word mr0 = sot_GetMR(0);
    LIBSOT_UNUSED sot_Word mr1 = MCS_COND(0, sot_GetMR(1));

    x86_sys_send_recv(sot_SysVMEnter, 0, &badge, 0, &fault, &mr0, MCS_COND(0, &mr1));

    sot_SetMR(0, mr0);
#ifndef CONFIG_KERNEL_MCS
    sot_SetMR(1, mr1);
#endif
    if (!fault && sender) {
        *sender = badge;
    }
    return fault;
}
#endif

#ifdef CONFIG_PRINTING
LIBSOT_INLINE_FUNC void sot_DebugPutChar(char c)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word unused2 = 0;
    LIBSOT_UNUSED sot_Word unused3 = 0;

    x86_sys_send_recv(sot_SysDebugPutChar, c, &unused0, 0, &unused1, &unused2, MCS_COND(0, &unused3));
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
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word unused2 = 0;
    LIBSOT_UNUSED sot_Word unused3 = 0;

    x86_sys_send_recv(sot_SysDebugDumpScheduler, 0, &unused0, 0, &unused1, &unused2, MCS_COND(0, &unused3));
}
#endif

#ifdef CONFIG_DEBUG_BUILD
LIBSOT_INLINE_FUNC void sot_DebugHalt(void)
{
    x86_sys_null(sot_SysDebugHalt);
    asm volatile("" :::"%esi", "%edi", "memory");
}
#endif

#if defined(CONFIG_DEBUG_BUILD)
LIBSOT_INLINE_FUNC void sot_DebugSnapshot(void)
{
    x86_sys_null(sot_SysDebugSnapshot);
    asm volatile("" :::"%esi", "%edi", "memory");
}
#endif

#ifdef CONFIG_DEBUG_BUILD
LIBSOT_INLINE_FUNC sot_Uint32 sot_DebugCapIdentify(sot_CPtr cap)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    LIBSOT_UNUSED sot_Word unused2 = 0;

    x86_sys_send_recv(sot_SysDebugCapIdentify, cap, &cap, 0, &unused0, &unused1, MCS_COND(0, &unused2));
    return (sot_Uint32)cap;
}

char *strcpy(char *, const char *);
LIBSOT_INLINE_FUNC void sot_DebugNameThread(sot_CPtr tcb, const char *name)
{
    strcpy((char *)sot_GetIPCBuffer()->msg, name);

    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word unused2 = 0;
    LIBSOT_UNUSED sot_Word unused3 = 0;

    x86_sys_send_recv(sot_SysDebugNameThread, tcb, &unused0, 0, &unused1, &unused2, MCS_COND(0, &unused3));
}

#if CONFIG_ENABLE_SMP_SUPPORT
LIBSOT_INLINE_FUNC sot_Word sot_DebugGetThreadAffinity(sot_CPtr tcb)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    LIBSOT_UNUSED sot_Word unused2 = 0;

    sot_Word affinity = 0;

    x86_sys_send_recv(sot_SysDebugGetThreadAffinity, tcb, &affinity, 0,
                      &unused0, &unused1, MCS_COND(0, &unused2));
    return affinity;
}
#endif /* CONFIG_ENABLE_SMP_SUPPORT */
#endif

#if defined(CONFIG_DANGEROUS_CODE_INJECTION)
LIBSOT_INLINE_FUNC void sot_DebugRun(void (*userfn)(void *), void *userarg)
{
    x86_sys_send_null(sot_SysDebugRun, (sot_Word)userfn, (sot_Word)userarg);
    asm volatile("" ::: "%edi", "memory");
}
#endif

#if defined(CONFIG_KERNEL_X86_DANGEROUS_MSR)
LIBSOT_INLINE_FUNC void sot_X86DangerousWRMSR(sot_Uint32 msr, sot_Uint64 value)
{
    sot_Uint32 value_low = value & 0xffffffff;
    sot_Uint32 value_high = value >> 32;
#ifdef CONFIG_KERNEL_MCS
    /* MR1 doesn't get passed through MRs on CONFIG_KERNEL_MCS */
    sot_SetMR(1, value_high);
#endif
    x86_sys_send(sot_SysX86DangerousWRMSR, msr, 0, value_low, value_high);
}
LIBSOT_INLINE_FUNC sot_Uint64 sot_X86DangerousRDMSR(sot_Word msr)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word low, high;
    x86_sys_recv(sot_SysX86DangerousRDMSR, msr, &unused0, &unused1, &low, MCS_COND(0, &high));
#ifdef CONFIG_KERNEL_MCS
    /* MR1 doesn't get passed through MRs on CONFIG_KERNEL_MCS */
    high = sot_GetMR(1);
#endif

    return ((sot_Uint64)low) | ((sot_Uint64)high << 32);
}
#endif

#ifdef CONFIG_ENABLE_BENCHMARKS
LIBSOT_INLINE_FUNC sot_Error sot_BenchmarkResetLog(void)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    LIBSOT_UNUSED sot_Word unused2 = 0;

    sot_Word ret;

    x86_sys_send_recv(sot_SysBenchmarkResetLog, 0, &ret, 0, &unused0, &unused1, MCS_COND(0, &unused2));

    return (sot_Error)ret;
}

LIBSOT_INLINE_FUNC sot_Word sot_BenchmarkFinalizeLog(void)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    LIBSOT_UNUSED sot_Word unused2 = 0;
    sot_Word index_ret;
    x86_sys_send_recv(sot_SysBenchmarkFinalizeLog, 0, &index_ret, 0, &unused0, &unused1, MCS_COND(0, &unused2));

    return (sot_Word)index_ret;
}

LIBSOT_INLINE_FUNC sot_Error sot_BenchmarkSetLogBuffer(sot_Word frame_cptr)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    LIBSOT_UNUSED sot_Word unused2 = 0;

    x86_sys_send_recv(sot_SysBenchmarkSetLogBuffer, frame_cptr, &frame_cptr, 0, &unused0, &unused1, MCS_COND(0, &unused2));

    return (sot_Error) frame_cptr;
}


LIBSOT_INLINE_FUNC void sot_BenchmarkNullSyscall(void)
{
    x86_sys_null(sot_SysBenchmarkNullSyscall);
    asm volatile("" :::"%esi", "%edi", "memory");
}

LIBSOT_INLINE_FUNC void sot_BenchmarkFlushCaches(void)
{
    x86_sys_null(sot_SysBenchmarkFlushCaches);
    asm volatile("" :::"%esi", "%edi", "memory");
}

#ifdef CONFIG_BENCHMARK_TRACK_UTILISATION
LIBSOT_INLINE_FUNC void sot_BenchmarkGetThreadUtilisation(sot_Word tcb_cptr)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word unused2 = 0;
    LIBSOT_UNUSED sot_Word unused3 = 0;

    x86_sys_send_recv(sot_SysBenchmarkGetThreadUtilisation, tcb_cptr, &unused0, 0, &unused1, &unused2, MCS_COND(0,
                                                                                                                 &unused3));
}

LIBSOT_INLINE_FUNC void sot_BenchmarkResetThreadUtilisation(sot_Word tcb_cptr)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word unused2 = 0;
    LIBSOT_UNUSED sot_Word unused3 = 0;

    x86_sys_send_recv(sot_SysBenchmarkResetThreadUtilisation, tcb_cptr, &unused0, 0, &unused1, &unused2, MCS_COND(0,
                                                                                                                   &unused3));
}

#ifdef CONFIG_DEBUG_BUILD
LIBSOT_INLINE_FUNC void sot_BenchmarkDumpAllThreadsUtilisation(void)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word unused2 = 0;
    LIBSOT_UNUSED sot_Word unused3 = 0;

    x86_sys_send_recv(sot_SysBenchmarkDumpAllThreadsUtilisation, 0, &unused0, 0, &unused1, &unused2, MCS_COND(0,
                                                                                                               &unused3));
}

LIBSOT_INLINE_FUNC sot_Word sot_BenchmarkResetAllThreadsUtilisation(void)
{
    sot_Word unused0 = 0;
    sot_Word unused1 = 0;
    sot_Word unused2 = 0;
    LIBSOT_UNUSED sot_Word unused3 = 0;

    x86_sys_send_recv(sot_SysBenchmarkResetAllThreadsUtilisation, 0, &unused0, 0, &unused1, &unused2, MCS_COND(0,
                                                                                                                &unused3));
}

#endif /* CONFIG_DEBUG_BUILD */
#endif /* CONFIG_BENCHMARK_TRACK_UTILISATION */
#endif /* CONFIG_ENABLE_BENCHMARKS */

#ifdef CONFIG_SET_TLS_BASE_SELF
LIBSOT_INLINE_FUNC void sot_SetTLSBase(sot_Word tls_base)
{
    x86_sys_send_null(sot_SysSetTLSBase, tls_base, 0);
    asm volatile("" ::: "memory");
}
#endif /* CONFIG_SET_TLS_BASE_SELF */
