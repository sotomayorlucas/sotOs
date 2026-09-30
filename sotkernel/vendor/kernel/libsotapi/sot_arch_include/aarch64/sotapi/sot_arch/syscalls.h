/*
 * Copyright 2020, Data61, CSIRO (ABN 41 687 119 230)
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <sotapi/config.h>
#include <sotapi/functions.h>
#include <sotapi/types.h>

#ifdef CONFIG_KERNEL_MCS
#define MCS_PARAM_DECL(r)    register sot_word_t reply_reg asm(r) = reply
#define MCS_PARAM    , "r"(reply_reg)
#else
#define MCS_PARAM_DECL(r)
#define MCS_PARAM
#endif

/*
 * To simplify the definition of the various seL4 syscalls/syscall-wrappers we define
 * some helper assembly functions. These functions are designed to cover the different
 * cases of sending/receiving data in registers to/from the kernel. The most 'complex'
 * version is arm_sys_send_recv, and all other functions are limited versions that allow
 * for registers to not be unnecessarily clobbered
 *
 * arm_sys_send: Fills all registers into the kernel, expects nothing to be sent back
 *      by the kernel. Used for direction one way sends that contain data (e.g. sot_Send,
 *      sot_NBSend)
 *
 * arm_sys_send_null: Only fills metadata registers into the kernel (skips message
 *      registers). Expects nothing to be sent back by the kernel. Used by directional
 *      one way sends that do not contain data (e.g. sot_Notify)
 *
 * arm_sys_reply: Similar to arm_sys_send except it does not take a word for the
 *      destination register. Used for undirected one way sends that contain data
 *      (e.g. sot_Reply)
 *
 * arm_sys_recv: Sends one register (destination) to the kernel and expects all
 *      registers to be returned by the kernel. Used for directed receives that return
 *      data (e.g. sot_Recv)
 *
 * arm_sys_send_recv: Fills all registers into the kernel and expects all of them
 *      to be filled on return by the kernel. Used for directed send+receives
 *      where data flows both directions (e.g. sot_Call, sot_ReplyWait)
 *
 * arm_sys_nbsend_recv: Fills all registers into the kernel and expects all of them
 *      to be filled on return by the kernel. Used for directed send+receives
 *      where data flows both directions on separate caps (e.g. sot_NBSendRecv)
 *
 * arm_sys_null: Does not send any registers to the kernel or expect anything to
 *      be returned from the kernel. Used to trigger implicit kernel actions without
 *      any data (e.g. sot_Yield)
 */

static inline void arm_sys_send(sot_word_t sys, sot_word_t dest, sot_word_t info_arg, sot_word_t mr0, sot_word_t mr1,
                                sot_word_t mr2, sot_word_t mr3)
{
    register sot_word_t destptr asm("x0") = dest;
    register sot_word_t info asm("x1") = info_arg;

    /* Load beginning of the message into registers. */
    register sot_word_t msg0 asm("x2") = mr0;
    register sot_word_t msg1 asm("x3") = mr1;
    register sot_word_t msg2 asm("x4") = mr2;
    register sot_word_t msg3 asm("x5") = mr3;

    /* Perform the system call. */
    register sot_word_t scno asm("x7") = sys;
    asm volatile(
        "svc #0"
        : "+r"(destptr), "+r"(msg0), "+r"(msg1), "+r"(msg2),
        "+r"(msg3), "+r"(info)
        : "r"(scno)
    );
}

#ifndef CONFIG_KERNEL_MCS
static inline void arm_sys_reply(sot_word_t sys, sot_word_t info_arg, sot_word_t mr0, sot_word_t mr1, sot_word_t mr2,
                                 sot_word_t mr3)
{
    register sot_word_t info asm("x1") = info_arg;

    /* Load beginning of the message into registers. */
    register sot_word_t msg0 asm("x2") = mr0;
    register sot_word_t msg1 asm("x3") = mr1;
    register sot_word_t msg2 asm("x4") = mr2;
    register sot_word_t msg3 asm("x5") = mr3;

    /* Perform the system call. */
    register sot_word_t scno asm("x7") = sys;
    asm volatile(
        "svc #0"
        : "+r"(msg0), "+r"(msg1), "+r"(msg2), "+r"(msg3),
        "+r"(info)
        : "r"(scno)
    );
}
#endif

static inline void arm_sys_send_null(sot_word_t sys, sot_word_t src, sot_word_t info_arg)
{
    register sot_word_t destptr asm("x0") = src;
    register sot_word_t info asm("x1") = info_arg;

    /* Perform the system call. */
    register sot_word_t scno asm("x7") = sys;
    asm volatile(
        "svc #0"
        : "+r"(destptr), "+r"(info)
        : "r"(scno)
    );
}

static inline void arm_sys_recv(sot_word_t sys, sot_word_t src, sot_word_t *out_badge, sot_word_t *out_info,
                                sot_word_t *out_mr0, sot_word_t *out_mr1, sot_word_t *out_mr2, sot_word_t *out_mr3, LIBSOT_UNUSED sot_word_t reply)
{
    register sot_word_t src_and_badge asm("x0") = src;
    register sot_word_t info asm("x1");

    /* Incoming message registers. */
    register sot_word_t msg0 asm("x2");
    register sot_word_t msg1 asm("x3");
    register sot_word_t msg2 asm("x4");
    register sot_word_t msg3 asm("x5");
    MCS_PARAM_DECL("x6");

    /* Perform the system call. */
    register sot_word_t scno asm("x7") = sys;
    asm volatile(
        "svc #0"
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

static inline void arm_sys_send_recv(sot_word_t sys, sot_word_t dest, sot_word_t *out_badge, sot_word_t info_arg,
                                     sot_word_t *out_info, sot_word_t *in_out_mr0, sot_word_t *in_out_mr1, sot_word_t *in_out_mr2, sot_word_t *in_out_mr3,
                                     LIBSOT_UNUSED sot_word_t reply)
{
    register sot_word_t destptr asm("x0") = dest;
    register sot_word_t info asm("x1") = info_arg;

    /* Load beginning of the message into registers. */
    register sot_word_t msg0 asm("x2") = *in_out_mr0;
    register sot_word_t msg1 asm("x3") = *in_out_mr1;
    register sot_word_t msg2 asm("x4") = *in_out_mr2;
    register sot_word_t msg3 asm("x5") = *in_out_mr3;
    MCS_PARAM_DECL("x6");

    /* Perform the system call. */
    register sot_word_t scno asm("x7") = sys;
    asm volatile(
        "svc #0"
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
static inline void arm_sys_nbsend_recv(sot_word_t sys, sot_word_t dest, sot_word_t src, sot_word_t *out_badge,
                                       sot_word_t info_arg,
                                       sot_word_t *out_info, sot_word_t *in_out_mr0, sot_word_t *in_out_mr1, sot_word_t *in_out_mr2,
                                       sot_word_t *in_out_mr3, sot_word_t reply)
{
    register sot_word_t src_and_badge asm("x0") = src;
    register sot_word_t info asm("x1") = info_arg;

    /* Load the beginning of the message info registers */
    register sot_word_t msg0 asm("x2") = *in_out_mr0;
    register sot_word_t msg1 asm("x3") = *in_out_mr1;
    register sot_word_t msg2 asm("x4") = *in_out_mr2;
    register sot_word_t msg3 asm("x5") = *in_out_mr3;

    register sot_word_t reply_reg asm("x6") = reply;
    register sot_word_t dest_reg asm("x8") = dest;

    /* Perform the system call. */
    register sot_word_t scno asm("x7") = sys;
    asm volatile(
        "svc #0"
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

static inline void arm_sys_null(sot_word_t sys)
{
    register sot_word_t scno asm("x7") = sys;
    asm volatile(
        "svc #0"
        : /* no outputs */
        : "r"(scno)
    );
}
