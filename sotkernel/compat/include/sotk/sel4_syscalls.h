/*
 * syscalls_syscall.h -- sotKernel's replacement for libsel4's x86_64 syscall helpers.
 *
 * libsel4's send/call/recv wrappers (seL4_Send, seL4_Call, seL4_Recv, ...) are inline functions over a handful of
 * `x64_sys_*` primitives that load the message registers and execute `syscall` with a seL4 syscall number in rdx.
 * Everything above them (MessageInfo, MRs in the IPC buffer, the WithMRs variants) stays exactly as libsel4 has it;
 * only these primitives change: they translate the seL4 syscall number into sotKernel's and load rsi = info,
 * rdx/r8/r9 = MR0..MR2.  MR3 and above travel through the IPC buffer, which the kernel reads and writes itself
 * (a thread registers its buffer with TCB_Configure / SOT_OBJ_SET_IPCBUF).
 */
#pragma once

#include <sel4/config.h>
#include <sel4/functions.h>
#include <sel4/types.h>

#define SOTK_SYS_WRITE	1
#define SOTK_SYS_YIELD	5
#define SOTK_SYS_CALL	7
#define SOTK_SYS_RECV	8
#define SOTK_SYS_REPLY	9
#define SOTK_SYS_SEND	10
#define SOTK_SYS_OBJ	14
#define SOTK_IPC_NB	(1ULL << 62)

/* rax = number, rdi = slot, rsi = info, rdx/r8/r9 = MR0..2; results come back in the same registers */
static inline seL4_Word sotk_ipc(seL4_Word nr, seL4_Word slot, seL4_Word *info, seL4_Word *m0, seL4_Word *m1, seL4_Word *m2,
                                 seL4_Word *badge)
{
    seL4_Word rax = nr, rdi = slot, rsi = *info, rdx = *m0;
    register seL4_Word r8 asm("r8") = *m1;
    register seL4_Word r9 asm("r9") = *m2;

    asm volatile("syscall"
                 : "+a"(rax), "+D"(rdi), "+S"(rsi), "+d"(rdx), "+r"(r8), "+r"(r9)
                 :
                 : "%rcx", "%r11", "memory");
    *info = rsi;
    *m0 = rdx;
    *m1 = r8;
    *m2 = r9;
    if (badge != seL4_Null) {
        *badge = rdi;
    }
    return rax;
}

static inline seL4_Word sotk_obj4(seL4_Word op, seL4_Word a, seL4_Word b, seL4_Word c, seL4_Word d)
{
    seL4_Word rax = SOTK_SYS_OBJ;
    register seL4_Word r8 asm("r8") = c;
    register seL4_Word r9 asm("r9") = d;

    asm volatile("syscall" : "+a"(rax), "+D"(op), "+S"(a), "+d"(b), "+r"(r8), "+r"(r9) : : "%rcx", "%r11", "memory");
    return rax;
}

/* compat/src/sotk_invoke.c: turns a libsel4 invocation message into sotKernel calls; returns the reply's info */
extern seL4_Word sotk_invoke(seL4_Word dest, seL4_Word info, seL4_Word *mr0, seL4_Word *mr1, seL4_Word *mr2, seL4_Word *mr3);

static inline void x64_sys_send(seL4_Word sys, seL4_Word dest, seL4_Word info, seL4_Word msg0, seL4_Word msg1,
                                seL4_Word msg2, seL4_Word msg3)
{
    seL4_SetMR(3, msg3);		/* the kernel reads word 3 and up from the IPC buffer */
    sotk_ipc(SOTK_SYS_SEND, dest | (sys == (seL4_Word)seL4_SysNBSend ? SOTK_IPC_NB : 0), &info, &msg0, &msg1, &msg2, seL4_Null);
}

static inline void x64_sys_reply(LIBSEL4_UNUSED seL4_Word sys, seL4_Word info, seL4_Word msg0, seL4_Word msg1,
                                 seL4_Word msg2, seL4_Word msg3)
{
    seL4_SetMR(3, msg3);
    sotk_ipc(SOTK_SYS_REPLY, 0, &info, &msg0, &msg1, &msg2, seL4_Null);
}

/* seL4_Signal and friends: a send of an empty message */
static inline void x64_sys_send_null(seL4_Word sys, seL4_Word dest, seL4_Word info)
{
    seL4_Word z = 0;

    if (sys == (seL4_Word)-30 /* seL4_SysSetTLSBase */) {
        sotk_obj4(32 /* SOT_OBJ_SET_TLS */, dest, 0, 0, 0);
        return;
    }
    sotk_ipc(SOTK_SYS_SEND, dest | (sys == (seL4_Word)seL4_SysNBSend ? SOTK_IPC_NB : 0), &info, &z, &z, &z, seL4_Null);
}

static inline void x64_sys_recv(seL4_Word sys, seL4_Word src, seL4_Word *out_badge, seL4_Word *out_info,
                                seL4_Word *out_mr0, seL4_Word *out_mr1, seL4_Word *out_mr2, seL4_Word *out_mr3,
                                LIBSEL4_UNUSED seL4_Word reply)
{
    seL4_Word info = 0, m0 = 0, m1 = 0, m2 = 0;

    sotk_ipc(SOTK_SYS_RECV, src | (sys == (seL4_Word)seL4_SysNBRecv ? SOTK_IPC_NB : 0), &info, &m0, &m1, &m2, out_badge);
    *out_info = info;
    *out_mr0 = m0;
    *out_mr1 = m1;
    *out_mr2 = m2;
    *out_mr3 = seL4_GetMR(3);		/* the kernel wrote word 3 straight into the buffer */
}

/* Call, ReplyRecv, and (through the same door) the debug console */
static inline void x64_sys_send_recv(seL4_Word sys, seL4_Word dest, seL4_Word *out_dest, seL4_Word info,
                                     seL4_Word *out_info, seL4_Word *in_out_mr0, seL4_Word *in_out_mr1,
                                     seL4_Word *in_out_mr2, seL4_Word *in_out_mr3, LIBSEL4_UNUSED seL4_Word reply)
{
    seL4_Word badge = 0;

    if (sys == (seL4_Word)seL4_SysCall || sys == (seL4_Word)seL4_SysReplyRecv) {
        seL4_SetMR(3, *in_out_mr3);		/* the kernel reads word 3 and up from the IPC buffer (only for real messages: the debug console
                                         * passes zeros, and must not clobber a message being read) */
    }
    if (sys == (seL4_Word)seL4_SysDebugPutChar) {
        char c = (char)dest;
        register seL4_Word rax asm("rax") = SOTK_SYS_WRITE;
        register seL4_Word rdi asm("rdi") = (seL4_Word)&c;
        register seL4_Word rsi asm("rsi") = 1;

        asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi) : "%rcx", "%r11", "%rdx", "memory");
        *out_info = 0;
        return;
    }
    if (sys == (seL4_Word)seL4_SysCall) {
        seL4_Word rc = sotk_ipc(SOTK_SYS_CALL, dest, &info, in_out_mr0, in_out_mr1, in_out_mr2, seL4_Null);

        if (rc == (seL4_Word) - 253) {		/* not an endpoint: a kernel object -- decode the invocation in user space */
            *out_info = sotk_invoke(dest, info, in_out_mr0, in_out_mr1, in_out_mr2, in_out_mr3);
            *out_dest = 0;
            return;
        }
    } else if (sys == (seL4_Word)seL4_SysReplyRecv) {
        seL4_Word m0 = *in_out_mr0, m1 = *in_out_mr1, m2 = *in_out_mr2, i2 = info;

        sotk_ipc(SOTK_SYS_REPLY, 0, &i2, &m0, &m1, &m2, seL4_Null);
        info = 0;
        m0 = m1 = m2 = 0;
        sotk_ipc(SOTK_SYS_RECV, dest, &info, &m0, &m1, &m2, &badge);
        *in_out_mr0 = m0;
        *in_out_mr1 = m1;
        *in_out_mr2 = m2;
    } else if (sys == (seL4_Word)(-12) /* seL4_SysDebugCapIdentify */) {
        *out_dest = (seL4_Word)sotk_obj4(41 /* SOT_OBJ_SLOT_TYPE */, dest, 0, 0, 0);
        *out_info = 0;
        return;
    } else {
        *out_info = 0;			/* every other debug/benchmark call: nothing to do */
        return;
    }
    *out_info = info;
    *out_dest = badge;
    *in_out_mr3 = seL4_GetMR(3);
}

static inline void x64_sys_null(seL4_Word sys)
{
    if (sys == (seL4_Word)seL4_SysYield) {
        seL4_Word rax = SOTK_SYS_YIELD;

        asm volatile("syscall" : "+a"(rax) : : "%rcx", "%r11", "%rdx", "%rdi", "%rsi", "memory");
    }
}
