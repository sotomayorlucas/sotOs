/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 * Copyright 2015, 2016 Hesham Almatary <heshamelmatary@gmail.com>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/functions.h>
#include <sotapi/sot_arch/syscalls.h>
#include <sotapi/types.h>

#ifdef CONFIG_KERNEL_MCS
#define MCS_PARAM_DECL(r)    register sot_word_t reply_reg asm(r) = reply
#define MCS_PARAM    , "r"(reply_reg)
#define LIBSOT_MCS_REPLY reply
#else
#define MCS_PARAM_DECL(r)
#define MCS_PARAM
#define LIBSOT_MCS_REPLY 0
#endif

static inline void riscv_sys_send(sot_word_t sys, sot_word_t dest, sot_word_t info_arg, sot_word_t mr0, sot_word_t mr1,
                                  sot_word_t mr2, sot_word_t mr3)
{
    register sot_word_t destptr asm("a0") = dest;
    register sot_word_t info asm("a1") = info_arg;

    /* Load beginning of the message into registers. */
    register sot_word_t msg0 asm("a2") = mr0;
    register sot_word_t msg1 asm("a3") = mr1;
    register sot_word_t msg2 asm("a4") = mr2;
    register sot_word_t msg3 asm("a5") = mr3;

    /* Perform the system call. */
    register sot_word_t scno asm("a7") = sys;
    asm volatile(
        "ecall"
        : "+r"(destptr), "+r"(msg0), "+r"(msg1), "+r"(msg2),
        "+r"(msg3), "+r"(info)
        : "r"(scno)
    );
}

#ifndef CONFIG_KERNEL_MCS
static inline void riscv_sys_reply(sot_word_t sys, sot_word_t info_arg, sot_word_t mr0, sot_word_t mr1, sot_word_t mr2,
                                   sot_word_t mr3)
{
    register sot_word_t info asm("a1") = info_arg;

    /* Load beginning of the message into registers. */
    register sot_word_t msg0 asm("a2") = mr0;
    register sot_word_t msg1 asm("a3") = mr1;
    register sot_word_t msg2 asm("a4") = mr2;
    register sot_word_t msg3 asm("a5") = mr3;

    /* Perform the system call. */
    register sot_word_t scno asm("a7") = sys;
    asm volatile(
        "ecall"
        : "+r"(msg0), "+r"(msg1), "+r"(msg2), "+r"(msg3),
        "+r"(info)
        : "r"(scno)
    );
}
#endif

static inline void riscv_sys_send_null(sot_word_t sys, sot_word_t src, sot_word_t info_arg)
{
    register sot_word_t destptr asm("a0") = src;
    register sot_word_t info asm("a1") = info_arg;

    /* Perform the system call. */
    register sot_word_t scno asm("a7") = sys;
    asm volatile(
        "ecall"
        : "+r"(destptr), "+r"(info)
        : "r"(scno)
    );
}

static inline void riscv_sys_recv(sot_word_t sys, sot_word_t src, sot_word_t *out_badge, sot_word_t *out_info, sot_word_t
                                  *out_mr0, sot_word_t *out_mr1, sot_word_t *out_mr2, sot_word_t *out_mr3, LIBSOT_UNUSED sot_word_t reply)
{
    register sot_word_t src_and_badge asm("a0") = src;
    register sot_word_t info asm("a1");

    /* Incoming message registers. */
    register sot_word_t msg0 asm("a2");
    register sot_word_t msg1 asm("a3");
    register sot_word_t msg2 asm("a4");
    register sot_word_t msg3 asm("a5");
    MCS_PARAM_DECL("a6");

    /* Perform the system call. */
    register sot_word_t scno asm("a7") = sys;
    asm volatile(
        "ecall"
        : "=r"(msg0), "=r"(msg1), "=r"(msg2), "=r"(msg3),
        "=r"(info), "+r"(src_and_badge)
        : "r"(scno) MCS_PARAM
        : "memory"
    );
    *out_badge = src_and_badge;
    *out_info = info;
    *out_mr0 = msg0;
    *out_mr1 = msg1;
    *out_mr2 = msg2;
    *out_mr3 = msg3;
}

static inline void riscv_sys_null(sot_word_t sys)
{
    register sot_word_t scno asm("a7") = sys;
    asm volatile(
        "ecall"
        : /* no outputs */
        : "r"(scno)
    );
}

static inline void riscv_sys_send_recv(sot_word_t sys, sot_word_t dest, sot_word_t *out_badge, sot_word_t info_arg,
                                       sot_word_t
                                       *out_info, sot_word_t *in_out_mr0, sot_word_t *in_out_mr1, sot_word_t *in_out_mr2,
                                       sot_word_t
                                       *in_out_mr3, LIBSOT_UNUSED sot_word_t reply)
{
    register sot_word_t destptr asm("a0") = dest;
    register sot_word_t info asm("a1") = info_arg;

    /* Load beginning of the message into registers. */
    register sot_word_t msg0 asm("a2") = *in_out_mr0;
    register sot_word_t msg1 asm("a3") = *in_out_mr1;
    register sot_word_t msg2 asm("a4") = *in_out_mr2;
    register sot_word_t msg3 asm("a5") = *in_out_mr3;
    MCS_PARAM_DECL("a6");

    /* Perform the system call. */
    register sot_word_t scno asm("a7") = sys;
    asm volatile(
        "ecall"
        : "+r"(msg0), "+r"(msg1), "+r"(msg2), "+r"(msg3),
        "+r"(info), "+r"(destptr)
        : "r"(scno) MCS_PARAM
        : "memory"
    );
    *out_info = info;
    *out_badge = destptr;
    *in_out_mr0 = msg0;
    *in_out_mr1 = msg1;
    *in_out_mr2 = msg2;
    *in_out_mr3 = msg3;
}

#ifdef CONFIG_KERNEL_MCS
static inline void riscv_sys_nbsend_recv(sot_word_t sys, sot_word_t dest, sot_word_t src, sot_word_t *out_badge,
                                         sot_word_t info_arg,
                                         sot_word_t *out_info, sot_word_t *in_out_mr0, sot_word_t *in_out_mr1, sot_word_t *in_out_mr2,
                                         sot_word_t *in_out_mr3, sot_word_t reply)
{
    register sot_word_t src_and_badge asm("a0") = src;
    register sot_word_t info asm("a1") = info_arg;

    /* Load the beginning of the message info registers */
    register sot_word_t msg0 asm("a2") = *in_out_mr0;
    register sot_word_t msg1 asm("a3") = *in_out_mr1;
    register sot_word_t msg2 asm("a4") = *in_out_mr2;
    register sot_word_t msg3 asm("a5") = *in_out_mr3;

    register sot_word_t reply_reg asm("a6") = reply;
    register sot_word_t dest_reg asm("t0") = dest;

    /* Perform the system call. */
    register sot_word_t scno asm("a7") = sys;
    asm volatile(
        "ecall"
        : "+r"(msg0), "+r"(msg1), "+r"(msg2), "+r"(msg3),
        "+r"(src_and_badge), "+r"(info)
        : "r"(scno), "r"(reply_reg), "r"(dest_reg)
        : "memory"
    );

    *out_badge = src_and_badge;
    *out_info = info;
    *in_out_mr0 = msg0;
    *in_out_mr1 = msg1;
    *in_out_mr2 = msg2;
    *in_out_mr3 = msg3;
}
#endif

LIBSOT_INLINE_FUNC void sot_Send(sot_cap_t dest, sot_MessageInfo_t msgInfo)
{
    riscv_sys_send(sot_SysSend, dest, msgInfo.words[0], sot_GetMR(0), sot_GetMR(1),
                   sot_GetMR(2), sot_GetMR(3));
}

LIBSOT_INLINE_FUNC void sot_SendWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo,
                                          sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    riscv_sys_send(sot_SysSend, dest, msgInfo.words[0],
                   mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr0 : 0,
                   mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr1 : 0,
                   mr2 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr2 : 0,
                   mr3 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr3 : 0
                  );

}

LIBSOT_INLINE_FUNC void sot_NBSend(sot_cap_t dest, sot_MessageInfo_t msgInfo)
{
    riscv_sys_send(sot_SysNBSend, dest, msgInfo.words[0], sot_GetMR(0), sot_GetMR(1),
                   sot_GetMR(2), sot_GetMR(3));

}

LIBSOT_INLINE_FUNC void sot_NBSendWithMRs(sot_cap_t dest, sot_MessageInfo_t msgInfo,
                                            sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    riscv_sys_send(sot_SysNBSend, dest, msgInfo.words[0],
                   mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr0 : 0,
                   mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr1 : 0,
                   mr2 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr2 : 0,
                   mr3 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr3 : 0
                  );

}

#ifndef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC void sot_Reply(sot_MessageInfo_t msgInfo)
{
    riscv_sys_reply(sot_SysReply, msgInfo.words[0], sot_GetMR(0), sot_GetMR(1), sot_GetMR(2),
                    sot_GetMR(3));
}

LIBSOT_INLINE_FUNC void sot_ReplyWithMRs(sot_MessageInfo_t msgInfo,
                                           sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
{
    riscv_sys_reply(sot_SysReply, msgInfo.words[0],
                    mr0 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr0 : 0,
                    mr1 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr1 : 0,
                    mr2 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr2 : 0,
                    mr3 != sot_Null && sot_MessageInfo_get_length(msgInfo) > 0 ? *mr3 : 0
                   );

}
#endif

LIBSOT_INLINE_FUNC void sot_Signal(sot_cap_t dest)
{
    riscv_sys_send_null(sot_SysSend, dest, sot_MessageInfo_new(0, 0, 0, 0).words[0]);
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Recv(sot_cap_t src, sot_word_t *sender, sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Recv(sot_cap_t src, sot_word_t *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    riscv_sys_recv(sot_SysRecv, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, LIBSOT_MCS_REPLY);

    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    /* Return back sender and message information. */
    if (sender) {
        *sender = badge;
    }
    return info;

}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_RecvWithMRs(sot_cap_t src, sot_word_t *sender, sot_cap_t reply,
                                                        sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_RecvWithMRs(sot_cap_t src, sot_word_t *sender,
                                                        sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0 = 0;
    sot_word_t msg1 = 0;
    sot_word_t msg2 = 0;
    sot_word_t msg3 = 0;

    riscv_sys_recv(sot_SysRecv, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, LIBSOT_MCS_REPLY);

    /* Write the message back out to memory. */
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

    /* Return back sender and message information. */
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
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    riscv_sys_recv(sot_SysNBRecv, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, LIBSOT_MCS_REPLY);

    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    /* Return back sender and message information. */
    if (sender) {
        *sender = badge;
    }
    return info;

}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Call(sot_cap_t dest, sot_MessageInfo_t msgInfo)
{
    sot_MessageInfo_t info;
    sot_word_t msg0 = sot_GetMR(0);
    sot_word_t msg1 = sot_GetMR(1);
    sot_word_t msg2 = sot_GetMR(2);
    sot_word_t msg3 = sot_GetMR(3);

    riscv_sys_send_recv(sot_SysCall, dest, &dest, msgInfo.words[0], &info.words[0], &msg0, &msg1,
                        &msg2, &msg3, 0);

    /* Write out the data back to memory. */
    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    return info;
}

#ifndef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC void sot_Wait(sot_cap_t src, sot_word_t *sender)
{
    sot_Recv(src, sender);
}
#endif

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Poll(sot_cap_t src, sot_word_t *sender)
{
#ifdef CONFIG_KERNEL_MCS
    return sot_NBWait(src, sender);
#else
    return sot_NBRecv(src, sender);
#endif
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

    riscv_sys_send_recv(sot_SysCall, dest, &dest, msgInfo.words[0], &info.words[0], &msg0, &msg1,
                        &msg2, &msg3, 0);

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
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecv(sot_cap_t src, sot_MessageInfo_t msgInfo, sot_word_t *sender,
                                                      sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecv(sot_cap_t src, sot_MessageInfo_t msgInfo, sot_word_t *sender)
#endif
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    /* Load beginning of the message into registers. */
    msg0 = sot_GetMR(0);
    msg1 = sot_GetMR(1);
    msg2 = sot_GetMR(2);
    msg3 = sot_GetMR(3);

    riscv_sys_send_recv(sot_SysReplyRecv, src, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3,
                        LIBSOT_MCS_REPLY);

    /* Write the message back out to memory. */
    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    /* Return back sender and message information. */
    if (sender) {
        *sender = badge;
    }

    return info;

}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecvWithMRs(sot_cap_t src, sot_MessageInfo_t msgInfo,
                                                             sot_word_t *sender,
                                                             sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3, sot_cap_t reply)
#else
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_ReplyRecvWithMRs(sot_cap_t src, sot_MessageInfo_t msgInfo,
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

    riscv_sys_send_recv(sot_SysReplyRecv, src, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3,
                        LIBSOT_MCS_REPLY);

    /* Write out the data back to memory. */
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

    /* Return back sender and message information. */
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
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    /* Load beginning of the message into registers. */
    msg0 = sot_GetMR(0);
    msg1 = sot_GetMR(1);
    msg2 = sot_GetMR(2);
    msg3 = sot_GetMR(3);

    riscv_sys_nbsend_recv(sot_SysNBSendRecv, dest, src, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2,
                          &msg3,
                          reply);

    /* Write the message back out to memory. */
    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    /* Return back sender and message information. */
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

    riscv_sys_nbsend_recv(sot_SysNBSendRecv, dest, src, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2,
                          &msg3,
                          reply);

    /* Write out the data back to memory. */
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

    /* Return back sender and message information. */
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
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    /* Load beginning of the message into registers. */
    msg0 = sot_GetMR(0);
    msg1 = sot_GetMR(1);
    msg2 = sot_GetMR(2);
    msg3 = sot_GetMR(3);

    riscv_sys_nbsend_recv(sot_SysNBSendWait, 0, src, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3,
                          dest);

    /* Write the message back out to memory. */
    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    /* Return back sender and message information. */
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

    riscv_sys_nbsend_recv(sot_SysNBSendRecv, 0, src, &badge, msgInfo.words[0], &info.words[0], &msg0, &msg1, &msg2, &msg3,
                          dest);

    /* Write out the data back to memory. */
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

    /* Return back sender and message information. */
    if (sender) {
        *sender = badge;
    }

    return info;
}
#endif

LIBSOT_INLINE_FUNC void sot_Yield(void)
{
    riscv_sys_null(sot_SysYield);
    asm volatile("" ::: "memory");
}

#ifdef CONFIG_KERNEL_MCS
LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_Wait(sot_cap_t src, sot_word_t *sender)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    riscv_sys_recv(sot_SysWait, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, 0);

    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    /* Return back sender and message information. */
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
    sot_word_t msg0 = 0;
    sot_word_t msg1 = 0;
    sot_word_t msg2 = 0;
    sot_word_t msg3 = 0;

    riscv_sys_recv(sot_SysWait, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, 0);

    /* Write the message back out to memory. */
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

    /* Return back sender and message information. */
    if (sender) {
        *sender = badge;
    }
    return info;
}

LIBSOT_INLINE_FUNC sot_MessageInfo_t sot_NBWait(sot_cap_t src, sot_word_t *sender)
{
    sot_MessageInfo_t info;
    sot_word_t badge;
    sot_word_t msg0;
    sot_word_t msg1;
    sot_word_t msg2;
    sot_word_t msg3;

    riscv_sys_recv(sot_SysNBWait, src, &badge, &info.words[0], &msg0, &msg1, &msg2, &msg3, 0);

    sot_SetMR(0, msg0);
    sot_SetMR(1, msg1);
    sot_SetMR(2, msg2);
    sot_SetMR(3, msg3);

    /* Return back sender and message information. */
    if (sender) {
        *sender = badge;
    }
    return info;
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

    riscv_sys_send_recv(sot_SysDebugPutChar, c, &unused0, 0, &unused1, &unused2, &unused3,
                        &unused4, &unused5, 0);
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

    riscv_sys_send_recv(sot_SysDebugDumpScheduler, 0, &unused0, 0, &unused1, &unused2, &unused3,
                        &unused4, &unused5, 0);
}
#endif

#ifdef CONFIG_DEBUG_BUILD
LIBSOT_INLINE_FUNC void sot_DebugHalt(void)
{
    register sot_word_t scno asm("a7") = sot_SysDebugHalt;
    asm volatile("ecall" :: "r"(scno) : "memory");
}

LIBSOT_INLINE_FUNC void sot_DebugSnapshot(void)
{
    register sot_word_t scno asm("a7") = sot_SysDebugSnapshot;
    asm volatile("ecall" ::"r"(scno) : "memory");
}

LIBSOT_INLINE_FUNC sot_Uint32 sot_DebugCapIdentify(sot_cap_t cap)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    riscv_sys_send_recv(sot_SysDebugCapIdentify, cap, &cap, 0, &unused0, &unused1, &unused2,
                        &unused3, &unused4, 0);
    return (sot_Uint32)cap;
}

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

    riscv_sys_send_recv(sot_SysDebugNameThread, tcb, &unused0, 0, &unused1, &unused2, &unused3,
                        &unused4, &unused5, 0);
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

    riscv_sys_send_recv(sot_SysDebugGetThreadAffinity, tcb, &affinity, 0,
                        &unused0, &unused1, &unused2, &unused3, &unused4, 0);
    return affinity;
}
#endif /* CONFIG_ENABLE_SMP_SUPPORT */
#endif /* CONFIG_DEBUG_BUILD */

#ifdef CONFIG_DANGEROUS_CODE_INJECTION
LIBSOT_INLINE_FUNC void sot_DebugRun(void (* userfn)(void *), void *userarg)
{
    register sot_word_t arg1 asm("a0") = (sot_word_t)userfn;
    register sot_word_t arg2 asm("a1") = (sot_word_t)userarg;
    register sot_word_t scno asm("a7") = sot_SysDebugRun;
    asm volatile("ecall" : "+r"(arg1) : "r"(arg2), "r"(scno));
}
#endif

#ifdef CONFIG_ENABLE_BENCHMARKS
/* set the log index back to 0 */
LIBSOT_INLINE_FUNC sot_err_t sot_BenchmarkResetLog(void)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    sot_word_t ret;
    riscv_sys_send_recv(sot_SysBenchmarkResetLog, 0, &ret, 0, &unused0, &unused1, &unused2, &unused3, &unused4, 0);

    return (sot_err_t) ret;
}

LIBSOT_INLINE_FUNC sot_word_t sot_BenchmarkFinalizeLog(void)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    sot_word_t index_ret;
    riscv_sys_send_recv(sot_SysBenchmarkFinalizeLog, 0, &index_ret, 0, &unused0, &unused1, &unused2, &unused3, &unused4,
                        0);

    return (sot_word_t) index_ret;
}

LIBSOT_INLINE_FUNC sot_err_t sot_BenchmarkSetLogBuffer(sot_word_t frame_cptr)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;

    riscv_sys_send_recv(sot_SysBenchmarkSetLogBuffer, frame_cptr, &frame_cptr, 0, &unused0, &unused1, &unused2, &unused3,
                        &unused4, 0);

    return (sot_err_t) frame_cptr;
}

LIBSOT_INLINE_FUNC void sot_BenchmarkNullSyscall(void)
{
    riscv_sys_null(sot_SysBenchmarkNullSyscall);
    asm volatile("" ::: "memory");
}

LIBSOT_INLINE_FUNC void sot_BenchmarkFlushCaches(void)
{
    riscv_sys_send_null(sot_SysBenchmarkFlushCaches, 0, 0);
    asm volatile("" ::: "memory");
}

LIBSOT_INLINE_FUNC void sot_BenchmarkFlushL1Caches(sot_word_t cache_type)
{
    riscv_sys_send_null(sot_SysBenchmarkFlushCaches, 1, cache_type);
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

    riscv_sys_send_recv(sot_SysBenchmarkGetThreadUtilisation, tcb_cptr, &unused0, 0, &unused1, &unused2, &unused3,
                        &unused4, &unused5, 0);
}

LIBSOT_INLINE_FUNC void sot_BenchmarkResetThreadUtilisation(sot_word_t tcb_cptr)
{
    sot_word_t unused0 = 0;
    sot_word_t unused1 = 0;
    sot_word_t unused2 = 0;
    sot_word_t unused3 = 0;
    sot_word_t unused4 = 0;
    sot_word_t unused5 = 0;

    riscv_sys_send_recv(sot_SysBenchmarkResetThreadUtilisation, tcb_cptr, &unused0, 0, &unused1, &unused2, &unused3,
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

    riscv_sys_send_recv(sot_SysBenchmarkDumpAllThreadsUtilisation, 0, &unused0, 0, &unused1, &unused2, &unused3, &unused4,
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

    riscv_sys_send_recv(sot_SysBenchmarkResetAllThreadsUtilisation, 0, &unused0, 0, &unused1, &unused2, &unused3, &unused4,
                        &unused5, 0);
}
#endif
#endif /* CONFIG_BENCHMARK_TRACK_UTILISATION */
#endif /* CONFIG_ENABLE_BENCHMARKS */

#ifdef CONFIG_SET_TLS_BASE_SELF
LIBSOT_INLINE_FUNC void sot_SetTLSBase(sot_word_t tls_base)
{
    riscv_sys_send_null(sot_SysSetTLSBase, tls_base, 0);
    asm volatile("" ::: "memory");
}
#endif /* CONFIG_SET_TLS_BASE_SELF */
