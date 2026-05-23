/*
 * sotOs · LUCAS · U2 · threading helpers.
 *
 * Two responsibilities:
 *
 *   1. Futex waiter queue · enqueue / dequeue by userspace address.
 *      Bounded array (state.futex_waiters[16]).  enqueue saves a reply
 *      cap so a later FUTEX_WAKE can seL4_Send to it.
 *
 *   2. TCB allocation for clone(CLONE_VM | CLONE_THREAD) · alloc a fresh
 *      TCB that shares the caller's vspace and cnode, set IP/SP/TLS,
 *      Resume.  Bookkeeping (cap stored in state.thread_list[]) lets the
 *      sotbox tear them down later.  Each thread also gets a unique
 *      fake_tid from state.next_tid.
 *
 * NOTE: per coordinator convention these helpers are top-of-file in this
 * NEW file · the handlers (handlers_python.c / handlers_proc.c) must
 * stay free of file-scope additions, so we expose entry points here.
 */

#include "state.h"
#include <lucas/syscalls.h>
#include <sel4/sel4.h>
#include <sel4utils/api.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <simple/simple.h>
#include <stdio.h>
#include <string.h>

/* --- futex waiter queue ------------------------------------------------- */

/* Enqueue (uaddr, reply_cap, owner_slot) on the futex waiter queue.
 * Returns 0 on success, -1 if the queue is full. */
int lucas_futex_enqueue(lucas_state_t *st, uint64_t uaddr,
                        seL4_CPtr reply_cap, int owner_slot) {
    for (int i = 0; i < 16; ++i) {
        if (!st->futex_waiters[i].in_use) {
            st->futex_waiters[i].addr       = uaddr;
            st->futex_waiters[i].reply_cap  = reply_cap;
            st->futex_waiters[i].owner_slot = owner_slot;
            st->futex_waiters[i].in_use     = 1;
            if (st->n_futex_waiters < 16) ++st->n_futex_waiters;
            return 0;
        }
    }
    return -1;
}

/* Wake up to `max_wake` waiters on `uaddr`.  Each woken waiter is
 * removed from the queue, a 0-reply is sent on its saved cap, and the
 * cslot is freed.  Returns the number of waiters actually woken. */
int lucas_futex_wake(lucas_state_t *st, uint64_t uaddr, int max_wake) {
    int woken = 0;
    for (int i = 0; i < 16 && woken < max_wake; ++i) {
        if (!st->futex_waiters[i].in_use) continue;
        if (st->futex_waiters[i].addr != uaddr) continue;

        seL4_CPtr cap = st->futex_waiters[i].reply_cap;

        /* Bump the waiter's RIP past `syscall` and set rax=0 so the
         * waiter sees a clean FUTEX_WAIT return value (Linux returns 0
         * on a normal wake).  Look up the waiter's TCB via slot table. */
        extern lucas_state_t *sotbox_get_slot(int idx);
        lucas_state_t *waiter = sotbox_get_slot(st->futex_waiters[i].owner_slot);
        if (waiter) {
            seL4_UserContext regs;
            int rerr = seL4_TCB_ReadRegisters(waiter->client_tcb, false, 0, 18, &regs);
            if (rerr == 0) {
                regs.rax = 0;
                regs.rip += 2;
                regs.rcx = regs.rip;
                regs.r11 = regs.rflags;
                seL4_TCB_WriteRegisters(waiter->client_tcb, false, 0, 18, &regs);
            }
            /* Restore state machine. */
            if (waiter->state == SOTBOX_STATE_WAITING_FOR_FUTEX) {
                waiter->state             = SOTBOX_STATE_RUNNING;
                waiter->waiting_reply_cap = 0;
            }
        }

        /* Reply to unblock the waiter. */
        seL4_Send(cap, seL4_MessageInfo_new(0, 0, 0, 0));

        /* Free the cslot we minted for SaveCaller. */
        vka_cspace_free(st->vka, cap);

        st->futex_waiters[i].in_use     = 0;
        st->futex_waiters[i].addr       = 0;
        st->futex_waiters[i].reply_cap  = 0;
        st->futex_waiters[i].owner_slot = -1;
        if (st->n_futex_waiters > 0) --st->n_futex_waiters;
        ++woken;
    }
    return woken;
}

/* --- thread create via CLONE_VM | CLONE_THREAD -------------------------- */

/* Allocate + configure a new TCB sharing parent->client_vspace and
 * parent->client_cnode.  IP = entry_pc (typically child_stack address
 * holding a return helper, but Linux convention is that child_stack is
 * already-allocated stack memory · the user code at the address pointed
 * to by *child_stack normally is the thread entry).  We follow what musl
 * expects: SP = child_stack, IP comes from the caller's clone return path.
 *
 * Linux pthread create uses a wrapper: clone() returns 0 in the child,
 * and __clone's stub then jumps to the start_routine.  For our model the
 * NEW thread MUST start executing at the same RIP as the parent's clone
 * syscall + 2 (post-syscall), but with rax = 0 and rsp = child_stack ·
 * exactly the fork semantics, only with vspace shared.
 *
 * Returns the new fake_tid on success, or -errno on failure. */
int64_t lucas_thread_clone(lucas_state_t *st,
                           uint64_t newsp, uint64_t tls,
                           uint64_t flags) {
    (void)flags;

    if (st->n_threads >= 8) {
        printf("[clone] thread_list full · -EAGAIN\n");
        return -(int64_t)11;  /* -EAGAIN */
    }

    /* Allocate a fresh TCB. */
    vka_object_t tcb_obj;
    int err = vka_alloc_tcb(st->vka, &tcb_obj);
    if (err) {
        printf("[clone] vka_alloc_tcb failed err=%d · -ENOMEM\n", err);
        return -(int64_t)12;  /* -ENOMEM */
    }
    seL4_CPtr new_tcb = tcb_obj.cptr;

    /* Configure: share parent's CSpace + VSpace + an IPC buffer.
     * We reuse the parent's IPC buffer (a single sotbox · single buffer
     * is fine; the new TCB does not race on it because for L11-α-4 we
     * only use threading for compute-bound work that doesn't IPC).
     * Mirror lucas_client_setup: skip (64 - 4) bits for a 4-bit CNode. */
    seL4_Word cspace_root_data = api_make_guard_skip_word(seL4_WordBits - 4);

    err = seL4_TCB_Configure(new_tcb,
                              /* fault_ep slot in client CSpace */ 1,
                              st->client_cnode,
                              cspace_root_data,
                              st->client_vspace,
                              seL4_NilData,
                              /* reuse parent's IPC buffer vaddr */
                              0x7ffff1000000UL,
                              st->client_ipc_buffer_frame);
    if (err) {
        printf("[clone] TCB_Configure failed err=%d\n", err);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)5;  /* -EIO */
    }

    err = seL4_TCB_SetPriority(new_tcb,
                                simple_get_init_cap(st->simple, seL4_CapInitThreadTCB),
                                seL4_MaxPrio);
    if (err) {
        printf("[clone] SetPriority failed err=%d · non-fatal\n", err);
    }

    /* Read parent's current registers to clone the post-syscall PC. */
    seL4_UserContext p_regs;
    err = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                  sizeof(p_regs)/sizeof(seL4_Word), &p_regs);
    if (err) {
        printf("[clone] ReadRegisters(parent) failed err=%d\n", err);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)5;
    }

    /* The new thread runs the caller's post-syscall code path with
     * rax = 0 (clone returns 0 in the child) and rsp = newsp. */
    p_regs.rax = 0;
    p_regs.rip = p_regs.rip + 2;   /* skip `syscall` */
    p_regs.rcx = p_regs.rip;
    p_regs.r11 = p_regs.rflags;
    if (newsp) p_regs.rsp = (seL4_Word)newsp;

    err = seL4_TCB_WriteRegisters(new_tcb, false, 0,
                                   sizeof(p_regs)/sizeof(seL4_Word), &p_regs);
    if (err) {
        printf("[clone] WriteRegisters(new) failed err=%d\n", err);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)5;
    }

    /* If CLONE_SETTLS, set the new TCB's FS base to `tls`. */
    if (tls) {
        int terr = seL4_TCB_SetTLSBase(new_tcb, tls);
        if (terr) {
            printf("[clone] SetTLSBase(tls=0x%lx) failed err=%d · continuing\n",
                   (unsigned long)tls, terr);
        }
    }

    /* Resume the new TCB. */
    int rerr = seL4_TCB_Resume(new_tcb);
    if (rerr) {
        printf("[clone] TCB_Resume failed err=%d\n", rerr);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)5;
    }

    /* Bookkeeping: record cap + allocate fake_tid. */
    int tid = ++st->next_tid;
    if (tid == 0) tid = ++st->next_tid;   /* avoid 0 */
    st->thread_list[st->n_threads++] = new_tcb;

    printf("[clone] thread create tid=%d shared_vspace=cap_%lu newsp=0x%lx tls=0x%lx\n",
           tid, (unsigned long)st->client_vspace,
           (unsigned long)newsp, (unsigned long)tls);

    return (int64_t)tid;
}
