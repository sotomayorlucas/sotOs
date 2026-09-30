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
#define MCS_REPLY_DECL register sot_word_t reply_reg asm("r12") = reply;
#define MCS_REPLY ,"r"(reply_reg)
#else
#define MCS_REPLY_DECL
#define MCS_REPLY
#endif


static inline void x64_sys_send(sot_word_t sys, sot_word_t dest, sot_word_t info, sot_word_t msg0, sot_word_t msg1,
                                sot_word_t msg2, sot_word_t msg3)
{
    register sot_word_t mr0 asm("r10") = msg0;
    register sot_word_t mr1 asm("r8") = msg1;
    register sot_word_t mr2 asm("r9") = msg2;
    register sot_word_t mr3 asm("r15") = msg3;

    asm volatile(
        "movq   %%rsp, %%rcx        \n"
        "leaq   1f, %%rdx           \n"
        "1:                         \n"
        "sysenter                   \n"
        :
        : "a"(sys),
        "D"(dest),
        "S"(info),
        "r"(mr0),
        "r"(mr1),
        "r"(mr2),
        "r"(mr3)
        : "%rcx", "%rdx"
    );
}

#ifndef CONFIG_KERNEL_MCS
static inline void x64_sys_reply(sot_word_t sys, sot_word_t info, sot_word_t msg0, sot_word_t msg1, sot_word_t msg2,
                                 sot_word_t msg3)
{
    register sot_word_t mr0 asm("r10") = msg0;
    register sot_word_t mr1 asm("r8") = msg1;
    register sot_word_t mr2 asm("r9") = msg2;
    register sot_word_t mr3 asm("r15") = msg3;

    asm volatile(
        "movq   %%rsp, %%rcx        \n"
        "leaq   1f, %%rdx           \n"
        "1:                         \n"
        "sysenter                   \n"
        :
        : "a"(sys),
        "S"(info),
        "r"(mr0),
        "r"(mr1),
        "r"(mr2),
        "r"(mr3)
        : "%rdx", "%rcx"
    );
}
#endif

static inline void x64_sys_send_null(sot_word_t sys, sot_word_t dest, sot_word_t info)
{
    asm volatile(
        "movq   %%rsp, %%rcx        \n"
        "leaq   1f, %%rdx           \n"
        "1:                         \n"
        "sysenter                   \n"
        :
        : "a"(sys),
        "D"(dest),
        "S"(info)
        : "%rcx", "%rdx"
    );
}

static inline void x64_sys_recv(sot_word_t sys, sot_word_t src, sot_word_t *out_badge, sot_word_t *out_info,
                                sot_word_t *out_mr0, sot_word_t *out_mr1, sot_word_t *out_mr2, sot_word_t *out_mr3, LIBSOT_UNUSED sot_word_t reply)
{
    register sot_word_t mr0 asm("r10");
    register sot_word_t mr1 asm("r8");
    register sot_word_t mr2 asm("r9");
    register sot_word_t mr3 asm("r15");
    MCS_REPLY_DECL;

    asm volatile(
        "movq   %%rsp, %%rcx    \n"
        "leaq   1f, %%rdx       \n"
        "1:                     \n"
        "sysenter               \n"
        : "=D"(*out_badge),
        "=S"(*out_info),
        "=r"(mr0),
        "=r"(mr1),
        "=r"(mr2),
        "=r"(mr3)
        : "a"(sys),
        "D"(src)
        MCS_REPLY
        : "%rcx", "%rdx", "memory"
    );

    *out_mr0 = mr0;
    *out_mr1 = mr1;
    *out_mr2 = mr2;
    *out_mr3 = mr3;
}

static inline void x64_sys_send_recv(sot_word_t sys, sot_word_t dest, sot_word_t *out_dest, sot_word_t info,
                                     sot_word_t *out_info, sot_word_t *in_out_mr0, sot_word_t *in_out_mr1, sot_word_t *in_out_mr2, sot_word_t *in_out_mr3,
                                     LIBSOT_UNUSED sot_word_t reply)
{
    register sot_word_t mr0 asm("r10") = *in_out_mr0;
    register sot_word_t mr1 asm("r8") = *in_out_mr1;
    register sot_word_t mr2 asm("r9") = *in_out_mr2;
    register sot_word_t mr3 asm("r15") = *in_out_mr3;
    MCS_REPLY_DECL;

    asm volatile(
        "movq   %%rsp, %%rcx    \n"
        "leaq   1f, %%rdx       \n"
        "1:                     \n"
        "sysenter               \n"
        : "=S"(*out_info),
        "=r"(mr0),
        "=r"(mr1),
        "=r"(mr2),
        "=r"(mr3),
        "=D"(*out_dest)
        : "a"(sys),
        "D"(dest),
        "S"(info),
        "r"(mr0),
        "r"(mr1),
        "r"(mr2),
        "r"(mr3)
        MCS_REPLY
        : "%rcx", "%rdx", "memory"
    );

    *in_out_mr0 = mr0;
    *in_out_mr1 = mr1;
    *in_out_mr2 = mr2;
    *in_out_mr3 = mr3;
}

#ifdef CONFIG_KERNEL_MCS
static inline void x64_sys_nbsend_recv(sot_word_t sys, sot_word_t dest, sot_word_t src, sot_word_t *out_dest,
                                       sot_word_t info, sot_word_t *out_info, sot_word_t *in_out_mr0, sot_word_t *in_out_mr1, sot_word_t *in_out_mr2,
                                       sot_word_t *in_out_mr3, sot_word_t reply)
{
    register sot_word_t mr0 asm("r10") = *in_out_mr0;
    register sot_word_t mr1 asm("r8") = *in_out_mr1;
    register sot_word_t mr2 asm("r9") = *in_out_mr2;
    register sot_word_t mr3 asm("r15") = *in_out_mr3;
    register sot_word_t reply_reg asm("r12") = reply;
    register sot_word_t dest_reg asm("r13") = dest;

    asm volatile(
        "movq   %%rsp, %%rcx    \n"
        "leaq   1f, %%rdx       \n"
        "1:                     \n"
        "sysenter               \n"
        : "=S"(*out_info),
        "=r"(mr0),
        "=r"(mr1),
        "=r"(mr2),
        "=r"(mr3),
        "=D"(*out_dest)
        : "a"(sys),
        "D"(src),
        "S"(info),
        "r"(mr0),
        "r"(mr1),
        "r"(mr2),
        "r"(mr3),
        "r"(reply_reg),
        "r"(dest_reg)
        : "%rcx", "%rdx", "memory"
    );

    *in_out_mr0 = mr0;
    *in_out_mr1 = mr1;
    *in_out_mr2 = mr2;
    *in_out_mr3 = mr3;
}
#endif

static inline void x64_sys_null(sot_word_t sys)
{
    asm volatile(
        "movq   %%rsp, %%rcx    \n"
        "leaq   1f, %%rdx       \n"
        "1:                     \n"
        "sysenter               \n"
        :
        : "a"(sys)
        : "%rbx", "%rcx", "%rdx", "%rsi", "%rdi", "memory"
    );
}

