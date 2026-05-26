/*
 * sotOs · LUCAS · U2 · threading helpers.
 *
 * Two responsibilities:
 *
 *   1. Futex waiter queue · enqueue / dequeue by userspace address.
 *      Bounded array (state.futex_waiters[32]).  enqueue saves a reply
 *      cap so a later FUTEX_WAKE can seL4_Send to it.
 *
 *      PR 12 widened the queue to 32 slots (was 16 · too tight for
 *      pthread_cond_broadcast with 3+ waiters), added a per-waiter
 *      bitset filter for FUTEX_WAIT_BITSET/WAKE_BITSET, and grew
 *      helpers for FUTEX_REQUEUE / CMP_REQUEUE / WAKE_OP so glibc/musl
 *      pthread_cond_* + pthread_rwlock fast paths terminate.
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
#include <sel4utils/mapping.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <simple/simple.h>
#include <stdio.h>
#include <string.h>

/* M2-bug-1 · Per-thread IPC buffer.
 *
 * The primary TCB's IPC buffer lives at 0x7ffff1000000 (see
 * lucas_client_setup).  Each additional thread cloned via
 * CLONE_VM|CLONE_THREAD gets its own page at
 *   THREAD_IPC_BASE + n_threads * THREAD_IPC_STRIDE
 * mapped into the same (shared) client vspace, so parent + children
 * can ride the seL4 IPC fastpath concurrently without trashing each
 * other's message registers / extra caps.
 *
 * 8 slots reserved (matching state.thread_list[8]) · final mapped
 * range is 0x7ffff1001000..0x7ffff1009000, comfortably below the
 * stack region. */
#define THREAD_IPC_BASE   0x7ffff1001000UL
#define THREAD_IPC_STRIDE 0x1000UL

/* OBSD-ε OMALLOC · bounded-array alignment asserts (defense-in-depth).
 * Verify the threading tables are sized so memset on release is well-
 * defined, and that the bounds in this file (literal 8 / 16) match the
 * actual array sizes declared in state.h. */
_Static_assert((sizeof(((lucas_state_t *)0)->thread_list) % 8) == 0,
               "OBSD-ε: thread_list must be 8-byte aligned");
_Static_assert((sizeof(((lucas_state_t *)0)->thread_list) /
                 sizeof(((lucas_state_t *)0)->thread_list[0])) == 8,
               "OBSD-ε: thread_list must have 8 slots");
/* PR 12 · pthread_cond_broadcast with N threads enqueues N waiters
 * simultaneously on the cond.  glibc/musl cap unique cond waiters at
 * runtime via thread count, but a single fixture can stack 8+ waiters
 * across mutex + cond + rwlock fast paths.  Bumping from 16 → 32 keeps
 * the bounded-no-malloc invariant while giving headroom for the
 * pthread_cond_broadcast smoke + future rwlock fixtures.  Whenever
 * this constant is changed, update both the array literal in state.h
 * AND the literal `32` in the loop bounds below. */
_Static_assert((sizeof(((lucas_state_t *)0)->futex_waiters) /
                 sizeof(((lucas_state_t *)0)->futex_waiters[0])) == 32,
               "OBSD-ε: futex_waiters must have 32 slots");
#define LUCAS_FUTEX_WAITERS_MAX 32

/* --- futex waiter queue ------------------------------------------------- */

/* PR 12 · internal helper · wake the i-th waiter (already known matching
 * uaddr + bitset by caller).  Sends the 0-reply on the saved cap, bumps
 * the waiter's RIP past syscall + sets rax=0, restores state machine,
 * frees the cslot, and zeroes the queue entry.  No-op if the slot is
 * already free.  Extracted from the body of the original lucas_futex_wake
 * so it can be reused by REQUEUE (which wakes some waiters then moves
 * others to a different uaddr).  Returns 1 if a waiter was woken, 0
 * otherwise (slot already free). */
static int futex_wake_slot(lucas_state_t *st, int i) {
    if (!st->futex_waiters[i].in_use) return 0;

    seL4_CPtr cap = st->futex_waiters[i].reply_cap;

    /* Look up the waiter's logical sotbox state via slot table.
     *
     * PR 12 · the TCB register fixup below (rax=0, rip+=2) is only
     * applied when the waiter is a SINGLE-THREADED sotbox (n_threads
     * == 0).  In single-thread mode `waiter->client_tcb` IS the
     * waiter's TCB and the fixup matches the seL4_Send unblock path.
     *
     * In multi-thread mode (n_threads > 0, e.g. procd-cond-test or any
     * pthread_cond_broadcast) ALL threads share the same lucas_state ·
     * `waiter->client_tcb` is the PARENT's TCB, NOT the worker's TCB
     * that's actually parked.  The worker's reply cap (saved at
     * FUTEX_WAIT enqueue time) targets the correct TCB, so the
     * subsequent seL4_Send already handles rip/rax for the receiver.
     * Doing the register fixup on the parent's TCB at this moment
     * corrupts the parent's running state (the main thread that just
     * called WAKE) and prevents post-wake forward progress.
     *
     * The state-machine reset (WAITING_FOR_FUTEX → RUNNING + clear
     * waiting_reply_cap) is benign in both modes because it operates
     * on the shared sotbox state and only affects the wait4 deferred
     * reply path · we still skip it when state != WAITING_FOR_FUTEX. */
    extern lucas_state_t *sotbox_get_slot(int idx);
    lucas_state_t *waiter = sotbox_get_slot(st->futex_waiters[i].owner_slot);
    if (waiter) {
        if (waiter->n_threads == 0) {
            seL4_UserContext regs;
            int rerr = seL4_TCB_ReadRegisters(waiter->client_tcb, false, 0, 18, &regs);
            if (rerr == 0) {
                regs.rax = 0;
                regs.rip += 2;
                regs.rcx = regs.rip;
                regs.r11 = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
                printf("[l:wr-threading:91] tcb=%lu rax=0x%lx rip=0x%lx (futex_wake)\n",
                       (unsigned long)waiter->client_tcb,
                       (unsigned long)regs.rax,
                       (unsigned long)regs.rip);
#endif
                seL4_TCB_WriteRegisters(waiter->client_tcb, false, 0, 18, &regs);
            }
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
    st->futex_waiters[i].bitset     = 0;
    if (st->n_futex_waiters > 0) --st->n_futex_waiters;
    /* OBSD-ε OMALLOC · junk on free · zero the whole waiter slot AFTER
     * the queue bookkeeping above so a future UAF cannot misuse a stale
     * reply_cap or owner_slot index.  Defense-in-depth. */
    memset(&st->futex_waiters[i], 0, sizeof(st->futex_waiters[i]));
    return 1;
}

/* Enqueue (uaddr, reply_cap, owner_slot, bitset) on the futex waiter
 * queue.  Returns 0 on success, -1 if the queue is full.
 *
 * PR 12 · bitset defaults to ~0u when callers pass 0 (legacy FUTEX_WAIT
 * path · "match every WAKE/WAKE_BITSET").  WAIT_BITSET callers pass the
 * uapi val3 verbatim. */
int lucas_futex_enqueue(lucas_state_t *st, uint64_t uaddr,
                        seL4_CPtr reply_cap, int owner_slot,
                        uint32_t bitset) {
    if (bitset == 0) bitset = ~(uint32_t)0;
    for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
        if (!st->futex_waiters[i].in_use) {
            st->futex_waiters[i].addr       = uaddr;
            st->futex_waiters[i].reply_cap  = reply_cap;
            st->futex_waiters[i].owner_slot = owner_slot;
            st->futex_waiters[i].in_use     = 1;
            st->futex_waiters[i].bitset     = bitset;
            if (st->n_futex_waiters < LUCAS_FUTEX_WAITERS_MAX)
                ++st->n_futex_waiters;
            return 0;
        }
    }
    return -1;
}

/* PR 12 · WAKE_BITSET path · wake up to `max_wake` waiters on `uaddr`
 * whose stored bitset has any bit in common with `bitset`.  The legacy
 * lucas_futex_wake() is a thin wrapper that passes ~0u so every waiter
 * matches.  Returns the number of waiters actually woken. */
int lucas_futex_wake_bitset(lucas_state_t *st, uint64_t uaddr,
                              int max_wake, uint32_t bitset) {
    if (bitset == 0) return 0;
    int woken = 0;
    for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX && woken < max_wake; ++i) {
        if (!st->futex_waiters[i].in_use) continue;
        if (st->futex_waiters[i].addr != uaddr) continue;
        if ((st->futex_waiters[i].bitset & bitset) == 0) continue;
        if (futex_wake_slot(st, i)) ++woken;
    }
    return woken;
}

/* Legacy FUTEX_WAKE wrapper · matches every waiter regardless of bitset.
 * Kept for binary compatibility with the original signature; new call
 * sites should use lucas_futex_wake_bitset directly. */
int lucas_futex_wake(lucas_state_t *st, uint64_t uaddr, int max_wake) {
    return lucas_futex_wake_bitset(st, uaddr, max_wake, ~(uint32_t)0);
}

/* PR 12 · FUTEX_REQUEUE / FUTEX_CMP_REQUEUE.
 *
 * Wake `nr_wake` waiters on `uaddr` (full bitset match), then move up
 * to `nr_requeue` remaining waiters from `uaddr` to `uaddr2` (no wake,
 * just rewrite their `addr` field).  CMP_REQUEUE additionally requires
 * that the current value at `uaddr` equals `cmpval` · returns -EAGAIN
 * otherwise to match the kernel's drop-on-race semantics.
 *
 * Linux returns the SUM (woken + requeued).  Glibc/musl pthread_cond
 * uses this to splice the cond's wait queue onto the mutex's wait queue
 * on signal/broadcast so woken waiters contend on the mutex rather than
 * thundering. */
int lucas_futex_requeue(lucas_state_t *st, uint64_t uaddr, int nr_wake,
                          uint64_t uaddr2, int nr_requeue,
                          int check_cmp, uint32_t cmpval) {
    if (check_cmp) {
        /* Read the userspace value at uaddr · if it doesn't equal
         * cmpval, the cond may have been signaled before us, return
         * -EAGAIN so the caller spins.  We read via the client's
         * copy_from helper which validates the address. */
        extern int lucas_copy_from_client(lucas_state_t *st,
                                            uintptr_t client_vaddr,
                                            void *buf, size_t size);
        uint32_t cur = 0;
        if (lucas_copy_from_client(st, (uintptr_t)uaddr,
                                    &cur, sizeof(cur)) != 0) {
            return -14;  /* -EFAULT */
        }
        if (cur != cmpval) return -11;  /* -EAGAIN */
    }

    int woken = 0, requeued = 0;
    for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
        if (!st->futex_waiters[i].in_use) continue;
        if (st->futex_waiters[i].addr != uaddr) continue;
        if (woken < nr_wake) {
            if (futex_wake_slot(st, i)) ++woken;
        } else if (requeued < nr_requeue) {
            /* Move this waiter to uaddr2 · do NOT wake.  A later WAKE
             * on uaddr2 will fire futex_wake_slot on this entry. */
            st->futex_waiters[i].addr = uaddr2;
            ++requeued;
        } else {
            break;
        }
    }
    return woken + requeued;
}

/* PR 12 · FUTEX_WAKE_OP.
 *
 * Atomic op on `uaddr2` then wake `nr_wake` on `uaddr1`; if a predicate
 * on the pre-op value at `uaddr2` holds, additionally wake `nr_wake2`
 * on `uaddr2`.  val3 encodes (opcode, oparg, cmp, cmparg) per
 * include/uapi/linux/futex.h:
 *
 *   bits 28-31 : opcode  (SET / ADD / OR / ANDN / XOR; high bit = shift)
 *   bits 24-27 : cmp     (EQ / NE / LT / LE / GT / GE)
 *   bits 12-23 : oparg   (12-bit)
 *   bits  0-11 : cmparg  (12-bit)
 *
 * If the top bit of the opcode field is set, oparg is interpreted as a
 * shift amount (op = 1 << oparg).
 *
 * Returns total wakeups (sum of both addrs) on success, -EINVAL on bad
 * opcode/cmp.  Used by glibc pthread_cond_signal/broadcast plus a few
 * rwlock variants. */
int lucas_futex_wake_op(lucas_state_t *st, uint64_t uaddr, int nr_wake,
                         uint64_t uaddr2, int nr_wake2, uint32_t val3) {
    extern int lucas_copy_from_client(lucas_state_t *st,
                                        uintptr_t client_vaddr,
                                        void *buf, size_t size);
    extern int lucas_copy_to_client(lucas_state_t *st,
                                      uintptr_t client_vaddr,
                                      const void *host_buf, size_t len);

    uint32_t old = 0;
    if (lucas_copy_from_client(st, (uintptr_t)uaddr2,
                                &old, sizeof(old)) != 0) {
        return -14;  /* -EFAULT */
    }

    int opcode = (int)((val3 >> 28) & 0xf);
    int oparg  = (int)((val3 >> 12) & 0xfff);
    int cmp    = (int)((val3 >> 24) & 0xf);
    int cmparg = (int)(val3 & 0xfff);

    /* High bit of opcode (bit 31 of val3, bit 3 of the 4-bit opcode
     * field) means "interpret oparg as a shift amount". */
    int shift = (opcode & 0x8);
    opcode &= 0x7;
    if (shift) oparg = 1 << oparg;

    /* PR 12 code review · validate BOTH opcode AND cmp upfront, BEFORE
     * mutating uaddr2.  Previously a cmp out of range (>5) caused us to
     * write newv to uaddr2 and then return -EINVAL, leaving torn state
     * visible to userspace.  Catch the invalid case while uaddr2 is
     * still untouched. */
    if (opcode > 4) return -22;  /* -EINVAL */
    if (cmp > 5)    return -22;  /* -EINVAL */

    uint32_t newv = old;
    switch (opcode) {
        case 0: newv = (uint32_t)oparg;          break;  /* FUTEX_OP_SET */
        case 1: newv = old + (uint32_t)oparg;    break;  /* FUTEX_OP_ADD */
        case 2: newv = old | (uint32_t)oparg;    break;  /* FUTEX_OP_OR  */
        case 3: newv = old & ~(uint32_t)oparg;   break;  /* FUTEX_OP_ANDN */
        case 4: newv = old ^ (uint32_t)oparg;    break;  /* FUTEX_OP_XOR */
    }
    if (lucas_copy_to_client(st, (uintptr_t)uaddr2,
                              &newv, sizeof(newv)) != 0) {
        return -14;  /* -EFAULT */
    }

    int ret = lucas_futex_wake_bitset(st, uaddr, nr_wake, ~(uint32_t)0);

    int cond;
    switch (cmp) {
        case 0: cond = (old == (uint32_t)cmparg); break;  /* CMP_EQ */
        case 1: cond = (old != (uint32_t)cmparg); break;  /* CMP_NE */
        case 2: cond = (old <  (uint32_t)cmparg); break;  /* CMP_LT */
        case 3: cond = (old <= (uint32_t)cmparg); break;  /* CMP_LE */
        case 4: cond = (old >  (uint32_t)cmparg); break;  /* CMP_GT */
        case 5: cond = (old >= (uint32_t)cmparg); break;  /* CMP_GE */
        default: cond = 0;  /* unreachable · validated above */
    }
    if (cond) {
        ret += lucas_futex_wake_bitset(st, uaddr2, nr_wake2, ~(uint32_t)0);
    }
    return ret;
}

/* --- thread cleanup on sotBox exit --------------------------------------- */

/* L7 · suspend all child TCBs created via CLONE_VM | CLONE_THREAD.
 *
 * Without this, child threads created by pthread fixtures (e.g. M2 pthread
 * test) outlive the parent sotBox.  Their TCBs share the parent's fault
 * endpoint cap (badge = parent's slot_index + 1).  When the parent exits
 * and the slot is reused for a new sotBox (e.g. Python), the leftover
 * child's syscalls land in the new sotBox's badged endpoint and the orch
 * processes them as if they came from the new sotBox.
 *
 * The visible symptom (PR #65 L6 boot log) is a futex(FUTEX_WAKE, 0x402030)
 * storm "from Python" that is actually pthread_test's child stuck in a
 * tight loop after parent exit_group.  Suspending child TCBs cleanly stops
 * the loop and prevents the cross-sotBox contamination.
 *
 * We only Suspend, not Delete · the TCB object capabilities are still
 * referenced from thread_list[] and full teardown would require unmapping
 * each thread's IPC buffer page and freeing both the TCB and frame caps.
 * For now suspending is enough to silence the WAKE storm. */
void lucas_threads_suspend_all(lucas_state_t *st) {
    for (int i = 0; i < 8; ++i) {
        seL4_CPtr t = st->thread_list[i];
        if (t == 0) continue;
        int err = seL4_TCB_Suspend(t);
        if (err) {
            printf("[lucas] threads_suspend_all: TCB_Suspend(cap=%lu) failed err=%d\n",
                   (unsigned long)t, err);
        }
        /* Clear the slot so a re-entry into the same sotBox doesn't try
         * to suspend a stale cap. */
        st->thread_list[i] = 0;
    }
    if (st->n_threads > 0) {
        printf("[lucas] threads_suspend_all · suspended %d child TCBs (slot=%d pid=%d)\n",
               st->n_threads, st->slot_index, st->fake_pid);
    }
    st->n_threads = 0;
    /* OBSD-ε OMALLOC · junk on free · zero the entire thread_list array
     * AFTER the per-slot Suspend + bookkeeping above.  The per-element
     * zero on line 157 is enough today (thread_list[] is just caps), but
     * an explicit array memset guarantees a future addition to the
     * "thread cleanup" path can't accidentally leave residue and keeps
     * the OBSD-ε contract uniform across all release sites. */
    memset(st->thread_list, 0, sizeof(st->thread_list));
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
    /* PR 8 · the caller may need the clear_child_tid for the procd
     * OP_CLONE announce (PR 13 will use it for futex wake on exit).
     * For PR 8 we have no convenient access to ctid through this entry
     * point · the announce just passes 0 for child_tid_ptr.  Wider
     * surgery in PR 13 will plumb ctid through · today the announce is
     * informational (THREAD_BORN event payload). */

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

    /* M2-bug-1 · allocate a DEDICATED IPC buffer frame for the new TCB
     * and map it into the shared client vspace at a distinct vaddr.
     * Mirror lucas_client_setup: 4 KiB frame (12-bit size_bits) +
     * sel4utils_map_page_leaky.
     *
     * Previously this path reused the parent's IPC buffer
     * (st->client_ipc_buffer_frame @ 0x7ffff1000000), which is unsafe as
     * soon as either thread issues an IPC (the kernel writes message
     * registers / extra caps into the buffer).  Documented in
     * docs/M2-pthread-verification.md §4·A as the prime suspect for
     * the pthread fixture's parent rax=-9 corruption. */
    vka_object_t ipc_frame_obj;
    err = vka_alloc_frame(st->vka, 12, &ipc_frame_obj);
    if (err) {
        printf("[clone] IPC frame alloc failed err=%d · -ENOMEM\n", err);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)12;
    }
    seL4_CPtr ipc_frame_cap = ipc_frame_obj.cptr;

    uintptr_t ipc_vaddr =
        THREAD_IPC_BASE + (uintptr_t)st->n_threads * THREAD_IPC_STRIDE;
    err = sel4utils_map_page_leaky(st->vka, st->client_vspace,
                                    ipc_frame_cap, (void *)ipc_vaddr,
                                    seL4_ReadWrite, 1);
    if (err) {
        printf("[clone] IPC buffer map at 0x%lx failed err=%d\n",
               (unsigned long)ipc_vaddr, err);
        vka_free_object(st->vka, &ipc_frame_obj);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)5;  /* -EIO */
    }

    /* Configure: share parent's CSpace + VSpace, but bind a PRIVATE
     * IPC buffer.  Mirror lucas_client_setup: skip (64 - 4) bits for a
     * 4-bit CNode. */
    seL4_Word cspace_root_data = api_make_guard_skip_word(seL4_WordBits - 4);

    err = seL4_TCB_Configure(new_tcb,
                              /* fault_ep slot in client CSpace */ 1,
                              st->client_cnode,
                              cspace_root_data,
                              st->client_vspace,
                              seL4_NilData,
                              ipc_vaddr,
                              ipc_frame_cap);
    if (err) {
        printf("[clone] TCB_Configure failed err=%d\n", err);
        /* Frame is leaky-mapped · we cannot cleanly unmap without a
         * reservation.  Free the frame cap regardless; the orphaned PTE
         * will be cleared at sotbox teardown. */
        vka_free_object(st->vka, &ipc_frame_obj);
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
        vka_free_object(st->vka, &ipc_frame_obj);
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

#ifdef LUCAS_TRACE_L2_WR
    printf("[l:wr-threading:233] tcb=%lu rax=0x%lx rip=0x%lx (clone child)\n",
           (unsigned long)new_tcb,
           (unsigned long)p_regs.rax,
           (unsigned long)p_regs.rip);
#endif
    err = seL4_TCB_WriteRegisters(new_tcb, false, 0,
                                   sizeof(p_regs)/sizeof(seL4_Word), &p_regs);
    if (err) {
        printf("[clone] WriteRegisters(new) failed err=%d\n", err);
        vka_free_object(st->vka, &ipc_frame_obj);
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
        vka_free_object(st->vka, &ipc_frame_obj);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)5;
    }

    /* Bookkeeping: record cap + allocate fake_tid. */
    int tid = ++st->next_tid;
    if (tid == 0) tid = ++st->next_tid;   /* avoid 0 */
    st->thread_list[st->n_threads++] = new_tcb;

    printf("[clone] thread create tid=%d shared_vspace=cap_%lu newsp=0x%lx tls=0x%lx ipc_buf=0x%lx\n",
           tid, (unsigned long)st->client_vspace,
           (unsigned long)newsp, (unsigned long)tls,
           (unsigned long)ipc_vaddr);

    /* PR 8 · shadow-announce the new thread to procd so it can allocate
     * the thread_t entry, bump owner.n_threads under the seqlock, and
     * publish PROCD_EV_THREAD_BORN.  The seL4 mechanics above are the
     * source of truth for the thread's actual execution · the announce
     * is informational for procd accounting + audit subscribers.
     *
     * PR 8 scope reduction · we do NOT plumb child_tid_ptr through this
     * entry point yet (lucas_sys_clone has it as `ctid` but the helper
     * signature stops at flags/newsp/tls).  PR 13 will widen the helper
     * to also receive ctid so robust_list cleanup can wake the joiner
     * via the recorded clear_tid_ptr.  Passing 0 today means the
     * thread_t entry records "no clear_tid waiter" · safe because PR 8
     * doesn't act on the value yet.
     *
     * The OP_THREAD_EXIT announce is similarly deferred to PR 13 since
     * lucas has no per-thread exit detection today (only the parent
     * exit_group sweep via lucas_threads_suspend_all).  PR 13 adds the
     * per-thread exit path and announces both endpoints. */
    if (st->procd_slot != 0) {
        extern int orch_procd_clone_thread(uint32_t caller_slot, uint64_t flags,
                                            uint64_t tls_, uint64_t child_tid_ptr,
                                            uint32_t *out_tid);
        uint32_t pd_tid = 0;
        int pd_rc = orch_procd_clone_thread(st->procd_slot, flags,
                                             tls, /* child_tid_ptr */ 0,
                                             &pd_tid);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_CLONE announce failed rc=%d · thread continues\n",
                   pd_rc);
        } else {
            printf("[lucas] procd thread announced pd_tid=%u (owner_slot=%u local_tid=%d)\n",
                   pd_tid, st->procd_slot, tid);
        }
    }

    return (int64_t)tid;
}
