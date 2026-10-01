/*
 * syscalls_syscall.h -- sotKernel's replacement for libsotapi's x86_64 syscall helpers.
 *
 * libsotapi's send/call/recv wrappers (sot_Send, sot_Call, sot_Recv, ...) are inline functions over a handful of
 * `x64_sys_*` primitives that load the message registers and execute `syscall` with a legacy syscall number in rdx.
 * Everything above them (MessageInfo, MRs in the IPC buffer, the WithMRs variants) stays exactly as libsotapi has it;
 * only these primitives change: they translate the legacy syscall number into sotKernel's and load rsi = info,
 * rdx/r8/r9 = MR0..MR2.  MR3 and above travel through the IPC buffer, which the kernel reads and writes itself
 * (a thread registers its buffer with TCB_Configure / SOT_OBJ_SET_IPCBUF).
 */
#pragma once

#include <sotapi/config.h>
#include <sotapi/functions.h>
#include <sotapi/types.h>

#define SOTK_SYS_WRITE	1
#define SOTK_SYS_YIELD	5
#define SOTK_SYS_CALL	7
#define SOTK_SYS_RECV	8
#define SOTK_SYS_REPLY	9
#define SOTK_SYS_SEND	10
#define SOTK_SYS_OBJ	14
#define SOTK_IPC_NB	(1ULL << 62)

/* rax = number, rdi = slot, rsi = info, rdx/r8/r9 = MR0..2; results come back in the same registers */
static inline sot_word_t sotk_ipc(sot_word_t nr, sot_word_t slot, sot_word_t *info, sot_word_t *m0, sot_word_t *m1, sot_word_t *m2,
                                 sot_word_t *badge)
{
    sot_word_t rax = nr, rdi = slot, rsi = *info, rdx = *m0;
    register sot_word_t r8 asm("r8") = *m1;
    register sot_word_t r9 asm("r9") = *m2;

    asm volatile("syscall"
                 : "+a"(rax), "+D"(rdi), "+S"(rsi), "+d"(rdx), "+r"(r8), "+r"(r9)
                 :
                 : "%rcx", "%r11", "memory");
    *info = rsi;
    *m0 = rdx;
    *m1 = r8;
    *m2 = r9;
    if (badge != sot_Null) {
        *badge = rdi;
    }
    return rax;
}

static inline sot_word_t sotk_obj4(sot_word_t op, sot_word_t a, sot_word_t b, sot_word_t c, sot_word_t d)
{
    sot_word_t rax = SOTK_SYS_OBJ;
    register sot_word_t r8 asm("r8") = c;
    register sot_word_t r9 asm("r9") = d;

    asm volatile("syscall" : "+a"(rax), "+D"(op), "+S"(a), "+d"(b), "+r"(r8), "+r"(r9) : : "%rcx", "%r11", "memory");
    return rax;
}

/* compat/src/sotk_invoke.c: turns a libsotapi invocation message into sotKernel calls; returns the reply's info */
extern sot_word_t sotk_invoke(sot_word_t dest, sot_word_t info, sot_word_t *mr0, sot_word_t *mr1, sot_word_t *mr2, sot_word_t *mr3);

static inline void x64_sys_send(sot_word_t sys, sot_word_t dest, sot_word_t info, sot_word_t msg0, sot_word_t msg1,
                                sot_word_t msg2, sot_word_t msg3)
{
    sot_SetMR(3, msg3);		/* the kernel reads word 3 and up from the IPC buffer */
    sotk_ipc(SOTK_SYS_SEND, dest | (sys == (sot_word_t)sot_SysNBSend ? SOTK_IPC_NB : 0), &info, &msg0, &msg1, &msg2, sot_Null);
}

static inline void x64_sys_reply(LIBSOT_UNUSED sot_word_t sys, sot_word_t info, sot_word_t msg0, sot_word_t msg1,
                                 sot_word_t msg2, sot_word_t msg3)
{
    sot_SetMR(3, msg3);
    sotk_ipc(SOTK_SYS_REPLY, 0, &info, &msg0, &msg1, &msg2, sot_Null);
}

/* sot_Signal and friends: a send of an empty message */
static inline void x64_sys_send_null(sot_word_t sys, sot_word_t dest, sot_word_t info)
{
    sot_word_t z = 0;

    if (sys == (sot_word_t)-30 /* sot_SysSetTLSBase */) {
        sotk_obj4(32 /* SOT_OBJ_SET_TLS */, dest, 0, 0, 0);
        return;
    }
    sotk_ipc(SOTK_SYS_SEND, dest | (sys == (sot_word_t)sot_SysNBSend ? SOTK_IPC_NB : 0), &info, &z, &z, &z, sot_Null);
}

static inline void x64_sys_recv(sot_word_t sys, sot_word_t src, sot_word_t *out_badge, sot_word_t *out_info,
                                sot_word_t *out_mr0, sot_word_t *out_mr1, sot_word_t *out_mr2, sot_word_t *out_mr3,
                                LIBSOT_UNUSED sot_word_t reply)
{
    sot_word_t info = 0, m0 = 0, m1 = 0, m2 = 0;

    sotk_ipc(SOTK_SYS_RECV, src | (sys == (sot_word_t)sot_SysNBRecv ? SOTK_IPC_NB : 0), &info, &m0, &m1, &m2, out_badge);
    *out_info = info;
    *out_mr0 = m0;
    *out_mr1 = m1;
    *out_mr2 = m2;
    *out_mr3 = sot_GetMR(3);		/* the kernel wrote word 3 straight into the buffer */
}

/* Call, ReplyRecv, and (through the same door) the debug console */
static inline void x64_sys_send_recv(sot_word_t sys, sot_word_t dest, sot_word_t *out_dest, sot_word_t info,
                                     sot_word_t *out_info, sot_word_t *in_out_mr0, sot_word_t *in_out_mr1,
                                     sot_word_t *in_out_mr2, sot_word_t *in_out_mr3, LIBSOT_UNUSED sot_word_t reply)
{
    sot_word_t badge = 0;

    if (sys == (sot_word_t)sot_SysCall || sys == (sot_word_t)sot_SysReplyRecv) {
        sot_SetMR(3, *in_out_mr3);		/* the kernel reads word 3 and up from the IPC buffer (only for real messages: the debug console
                                         * passes zeros, and must not clobber a message being read) */
    }
    if (sys == (sot_word_t)sot_SysDebugPutChar) {
        char c = (char)dest;
        register sot_word_t rax asm("rax") = SOTK_SYS_WRITE;
        register sot_word_t rdi asm("rdi") = (sot_word_t)&c;
        register sot_word_t rsi asm("rsi") = 1;

        asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "%rcx", "%r11", "%rdx", "memory");
        *out_info = 0;
        return;
    }
    if (sys == (sot_word_t)sot_SysCall) {
        sot_word_t rc = sotk_ipc(SOTK_SYS_CALL, dest, &info, in_out_mr0, in_out_mr1, in_out_mr2, sot_Null);

        if (rc == (sot_word_t) - 253) {		/* not an endpoint: a kernel object -- decode the invocation in user space */
            *out_info = sotk_invoke(dest, info, in_out_mr0, in_out_mr1, in_out_mr2, in_out_mr3);
            *out_dest = 0;
            return;
        }
    } else if (sys == (sot_word_t)sot_SysReplyRecv) {
        sot_word_t m0 = *in_out_mr0, m1 = *in_out_mr1, m2 = *in_out_mr2, i2 = info;

        sotk_ipc(SOTK_SYS_REPLY, 0, &i2, &m0, &m1, &m2, sot_Null);
        info = 0;
        m0 = m1 = m2 = 0;
        sotk_ipc(SOTK_SYS_RECV, dest, &info, &m0, &m1, &m2, &badge);
        *in_out_mr0 = m0;
        *in_out_mr1 = m1;
        *in_out_mr2 = m2;
    } else if (sys == (sot_word_t)(-12) /* sot_SysDebugCapIdentify */) {
        *out_dest = (sot_word_t)sotk_obj4(41 /* SOT_OBJ_SLOT_TYPE */, dest, 0, 0, 0);
        *out_info = 0;
        return;
    } else {
        *out_info = 0;			/* every other debug/benchmark call: nothing to do */
        return;
    }
    *out_info = info;
    *out_dest = badge;
    *in_out_mr3 = sot_GetMR(3);
}

static inline void x64_sys_null(sot_word_t sys)
{
    if (sys == (sot_word_t)sot_SysYield) {
        sot_word_t rax = SOTK_SYS_YIELD;

        asm volatile("syscall" : "+a"(rax) : : "%rcx", "%r11", "%rdx", "%rdi", "%rsi", "memory");
    }
}
