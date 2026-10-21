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
 *      synthetic_tid from state.next_tid.
 *
 * NOTE: per coordinator convention these helpers are top-of-file in this
 * NEW file · the handlers (handlers_python.c / handlers_proc.c) must
 * stay free of file-scope additions, so we expose entry points here.
 */

#include <lucas/linuxabi_flag.h>
#include "state.h"
#include <lucas/syscalls.h>
#include <lucas/linux_abi.h>
#include <lucas/clock.h>
#include <orch/sotbox.h>
#include <sel4/sel4.h>
#include <sel4utils/api.h>
#include <sel4utils/mapping.h>
#include <vka/object.h>
#include <vka/capops.h>
#include <orch/cap_invariants.h>   /* espejo de formal/tla/CSpaceLifecycle.tla */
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
 * LUCAS_MAX_THREADS slots reserved, one page each · the mapped range is
 * 0x7ffff1001000 .. +LUCAS_MAX_THREADS pages, comfortably below the stack
 * region.  Indexed by SLOT, so a retired thread's page is reused only when its
 * slot is. */
#define THREAD_IPC_BASE   0x7ffff1001000UL
#define THREAD_IPC_STRIDE 0x1000UL

/* OBSD- OMALLOC · bounded-array alignment asserts (defense-in-depth).
 * Verify the threading tables are sized so memset on release is well-
 * defined, and that the bounds in this file (literal 8 / 16) match the
 * actual array sizes declared in state.h.
 *
 * PR 13 · thread_list[] is now a struct array (was bare seL4_CPtr[8]) so
 * each slot also carries procd_tid / robust_list_head / clear_tid_ptr.
 * The 8-slot bound stays the same so the IPC-buffer stride below (and
 * the n_threads <= 8 fast path) continues to apply.  The "aligned to 8
 * bytes" assert remains valid because every field in the struct is at
 * least 4-byte aligned and the largest field is 8-byte. */
_Static_assert((sizeof(((lucas_state_t *)0)->thread_list) % 8) == 0,
               "OBSD-: thread_list must be 8-byte aligned");
_Static_assert((sizeof(((lucas_state_t *)0)->thread_list) /
                 sizeof(((lucas_state_t *)0)->thread_list[0])) == LUCAS_MAX_THREADS,
               "OBSD-: thread_list size must match LUCAS_MAX_THREADS");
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
               "OBSD-: futex_waiters must have 32 slots");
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
/* INSTRUMENTATION · five diagnoses of the invalid-capability invocation have
 * been wrong, every one of them reasoned from reading code.  seL4 reports the
 * faulting instruction pointer but that resolves to the shared syscall stub, so
 * it names the KIND of operation (an invocation) and not the site.
 *
 * This prints the capability every invocation in the retire path is about to
 * use, immediately before using it.  Whichever line precedes
 * "Invocation of invalid cap" in the next run is the answer, with no inference
 * in between. */
#define CAPTRACE(cap, site)                                                    \
    printf("[captrace] %s cap=0x%lx%s\n", (site), (unsigned long)(cap),         \
           ((cap) == 0 || (cap) == (seL4_CPtr)-1) ? "  <<< BAD" : "")

static int futex_wake_slot_rc(lucas_state_t *st, int i, int64_t rc);
static int futex_wake_slot_mode(lucas_state_t *st, int i, int64_t rc, int sig_restart);

/* Wake as "someone signalled you": FUTEX_WAIT returns 0. */
static int futex_wake_slot(lucas_state_t *st, int i) {
    return futex_wake_slot_rc(st, i, 0);
}

/* The real body.  `rc` is what the waiter's FUTEX_WAIT returns -- 0 for a
 * genuine wake, -ETIMEDOUT when its deadline passed.  Parameterised rather
 * than duplicated because everything else about the two cases is identical,
 * and the parts that are easy to get wrong (which TCB to restore, the
 * rip/rcx/r11 fixup, the state-machine reset) are exactly the parts that must
 * not be written twice. */
static int futex_wake_slot_rc(lucas_state_t *st, int i, int64_t rc) {
    return futex_wake_slot_mode(st, i, rc, -1);
}

/* FUTEX_WAIT cortado por una señal con handler: EINTR, o con SA_RESTART reejecutado al volver del handler (signal(7)
 * lo pone en la lista desde Linux 2.6.22).  Con PLAZO no se reinicia nunca: Linux lo retoma por restart_block
 * (-ERESTART_RESTARTBLOCK), y eso con un handler que corrio es EINTR aunque haya SA_RESTART (medido en el host: la
 * sonda daba ETIMEDOUT aca y EINTR alla).  glibc y musl ya tratan un EINTR de futex como despertar espurio, asi que
 * un mutex o una condicion vuelven a esperar solos.  El hilo cortado es uno que no tiene la señal bloqueada. */
int lucas_futex_cut_for_signal(lucas_state_t *st, int sig, int restart) {
    extern int lucas_signal_runs_on(lucas_state_t *, seL4_CPtr, int);
    if (!st || st->n_futex_waiters <= 0) return 0;
    for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
        if (!st->futex_waiters[i].in_use || st->futex_waiters[i].owner_slot != st->slot_index) continue;
        seL4_CPtr t = st->futex_waiters[i].parked_tcb ? st->futex_waiters[i].parked_tcb : st->client_tcb;
        if (!lucas_signal_runs_on(st, t, sig)) continue;
        printf("[futex] WAIT pid=%d addr=0x%lx · %s por una señal\n", st->synthetic_pid,
               (unsigned long)st->futex_waiters[i].addr,
               restart && st->futex_waiters[i].deadline_ms == 0 ? "reiniciado (SA_RESTART)" : "cortado (EINTR)");
        return futex_wake_slot_mode(st, i, -(int64_t)LX_EINTR, restart && st->futex_waiters[i].deadline_ms == 0);
    }
    return 0;
}

/* sig_restart: -1 = un despertar normal (rc en rax, rip pasado el syscall); 0/1 = cortado por una señal, sin y con
 * SA_RESTART (lucas_signal_cut_regs, que ademas arma el marco del handler). */
static int futex_wake_slot_mode(lucas_state_t *st, int i, int64_t rc, int sig_restart) {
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
        /* Restore the WOKEN THREAD's registers so its FUTEX_WAIT returns 0
         * (woken) and resumes on its OWN preserved stack.  Use the per-waiter
         * parked TCB — in a multi-thread box the parked thread may be a worker,
         * NOT client_tcb (the main thread).
         *
         * This MUST run in multi-thread mode too: the old code skipped it for
         * n_threads>0 and relied on the bare seL4_Send below to resume the
         * thread "unchanged" so it re-executes the syscall — but a bare fault
         * reply does NOT restore the GP registers, so the woken thread came
         * back with rsp=0 and faulted on its next `call` (the GTK3 pthread
         * wall: a worker WAKEs the main thread → main resumed rsp=0 → VMFault).
         * Writing the full register set here (as the single-thread path always
         * did) is what makes the resume correct. */
        seL4_CPtr ptcb = st->futex_waiters[i].parked_tcb;
        if (!ptcb) ptcb = waiter->client_tcb;   /* legacy entries / single-thread */
        seL4_UserContext regs;
        CAPTRACE(ptcb, "futex_wake_slot/ReadRegisters(parked_tcb)");
        int rerr = seL4_TCB_ReadRegisters(ptcb, false, 0, 18, &regs);
        if (rerr == 0 && sig_restart >= 0) {
            extern void lucas_signal_cut_regs(lucas_state_t *, seL4_CPtr, seL4_UserContext *, int64_t, int);
            lucas_signal_cut_regs(waiter, ptcb, &regs, rc, sig_restart);
            seL4_TCB_WriteRegisters(ptcb, false, 0, 18, &regs);
        } else if (rerr == 0) {
            regs.rax = (seL4_Word)rc;
            regs.rip += 2;
            regs.rcx = regs.rip;
            regs.r11 = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
            printf("[l:wr-threading:91] tcb=%lu rax=0x%lx rip=0x%lx (futex_wake)\n",
                   (unsigned long)ptcb,
                   (unsigned long)regs.rax,
                   (unsigned long)regs.rip);
#endif
            seL4_TCB_WriteRegisters(ptcb, false, 0, 18, &regs);
        }
        /* Restore state machine.
         *
         * Clear the shared waiting_reply_cap ONLY if it is the cap being woken.
         * There is one such field per sotbox and an arbitrary number of threads
         * can be parked on futexes at once, so zeroing it unconditionally
         * erased the record belonging to a DIFFERENT still-parked thread — after
         * which sotbox_drop_waiting_reply_cap would free a cslot that a live
         * futex entry still owned.  vka then handed the same cslot to the next
         * park (observed: two consecutive FUTEX_WAITs both reporting
         * cslot=122626) and the stale entry's cap became invalid.  Invoking it
         * is what produced
         *   seL4 [handleInvocation]: Invocation of invalid cap #…5615
         * — the supervisor using a capability it had already released. */
        if (waiter->state == SOTBOX_STATE_WAITING_FOR_FUTEX) {
            sotbox_set_state(waiter, SOTBOX_STATE_RUNNING);
            if (waiter->waiting_reply_cap == cap) waiter->waiting_reply_cap = 0;
        }
    }

    /* Reply to unblock the waiter. */
    CAPTRACE(cap, "futex_wake_slot/Send");
    /* Teorema 1a · el chequeo va pegado al Send, sin nada en el medio. */
    SOTOS_ASSERT_CAP_LIVE(st, cap, "futex_wake_slot/Send");
    seL4_Send(cap, seL4_MessageInfo_new(0, 0, 0, 0));

    /* Free the cslot we minted for SaveCaller. */
    sotos_cap_release(st, cap, "futex_wake_slot/free");
    vka_cspace_free(st->vka, cap);

    st->futex_waiters[i].in_use     = 0;
    st->futex_waiters[i].addr       = 0;
    st->futex_waiters[i].reply_cap  = 0;
    st->futex_waiters[i].owner_slot = -1;
    st->futex_waiters[i].bitset     = 0;
    if (st->n_futex_waiters > 0) --st->n_futex_waiters;
    /* OBSD- OMALLOC · junk on free · zero the whole waiter slot AFTER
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
/* Is `cap` already recorded as a LIVE waiter's saved reply capability?
 * Used by the FUTEX_WAIT park to detect the allocator handing out a slot that
 * is still in use — see the call site for why this is checked rather than
 * inferred from log ordering. */
int lucas_futex_cap_already_parked(lucas_state_t *st, seL4_CPtr cap)
{
    if (!st || cap == 0) return 0;
    for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i)
        if (st->futex_waiters[i].in_use && st->futex_waiters[i].reply_cap == cap)
            return 1;
    return 0;
}

int lucas_futex_enqueue(lucas_state_t *st, uint64_t uaddr,
                        seL4_CPtr reply_cap, int owner_slot,
                        uint32_t bitset, seL4_CPtr parked_tcb,
                        uint64_t deadline_ms) {
    if (bitset == 0) bitset = ~(uint32_t)0;
    for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
        if (!st->futex_waiters[i].in_use) {
            st->futex_waiters[i].addr       = uaddr;
            st->futex_waiters[i].reply_cap  = reply_cap;
            st->futex_waiters[i].owner_slot = owner_slot;
            st->futex_waiters[i].in_use     = 1;
            st->futex_waiters[i].bitset     = bitset;
            st->futex_waiters[i].parked_tcb = parked_tcb;  /* the waiting THREAD */
            st->futex_waiters[i].deadline_ms = deadline_ms; /* 0 = no timeout */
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

/* PR 13 · walk the dying thread's robust_list, mark every owned futex
 * with FUTEX_OWNER_DIED (bit 30, 0x40000000), and wake one waiter on
 * each.  Linux ABI · include/uapi/linux/futex.h:
 *
 *   struct robust_list_head {
 *       struct robust_list *list;           // +0
 *       long                futex_offset;   // +8
 *       struct robust_list *list_op_pending;// +16
 *   };
 *   struct robust_list { struct robust_list *next; };
 *
 * Each entry's lock word lives at (entry_addr + futex_offset).  We bound
 * the walk by ROBUST_WALK_LIMIT to defend against a malicious circular
 * list.  All copies use lucas_copy_{from,to}_client which validate the
 * userspace mapping · a missing page just stops the walk early. */
#define ROBUST_WALK_LIMIT 2048
#define FUTEX_OWNER_DIED  0x40000000u
#define FUTEX_TID_MASK    0x3FFFFFFFu

void lucas_walk_robust_list(lucas_state_t *st, uint64_t head_ptr,
                              uint32_t dying_tid) {
    if (head_ptr == 0) return;
    extern int lucas_copy_from_client(lucas_state_t *st,
                                        uintptr_t client_vaddr,
                                        void *buf, size_t size);
    extern int lucas_copy_to_client(lucas_state_t *st,
                                      uintptr_t client_vaddr,
                                      const void *src_buf, size_t size);
    extern int lucas_futex_wake_bitset(lucas_state_t *st, uint64_t uaddr,
                                         int max_wake, uint32_t bitset);
    /* head[0] = list, head[1] = futex_offset, head[2] = list_op_pending */
    uint64_t head[3] = { 0 };
    if (lucas_copy_from_client(st, (uintptr_t)head_ptr,
                                 head, sizeof(head)) != 0) {
        printf("[lucas] robust_walk · head 0x%lx unreadable · skip\n",
               (unsigned long)head_ptr);
        return;
    }
    uint64_t cur     = head[0];
    int64_t  ofs     = (int64_t)head[1];
    uint64_t pending = head[2];
    int marked = 0;
    int safety = 0;
    while (cur != 0 && cur != head_ptr && safety < ROBUST_WALK_LIMIT) {
        uint64_t lock_addr = (uint64_t)((int64_t)cur + ofs);
        uint32_t lock_word = 0;
        if (lucas_copy_from_client(st, (uintptr_t)lock_addr,
                                     &lock_word, sizeof(lock_word)) == 0) {
            uint32_t holder = lock_word & FUTEX_TID_MASK;
            if (holder == dying_tid) {
                /* Set OWNER_DIED bit, write back, then wake one. */
                lock_word |= FUTEX_OWNER_DIED;
                if (lucas_copy_to_client(st, (uintptr_t)lock_addr,
                                           &lock_word, sizeof(lock_word)) == 0) {
                    (void)lucas_futex_wake_bitset(st, lock_addr, 1, ~0u);
                    ++marked;
                }
            }
        }
        /* Advance to the next entry · read the `next` pointer at cur+0. */
        uint64_t next = 0;
        if (lucas_copy_from_client(st, (uintptr_t)cur,
                                     &next, sizeof(next)) != 0) {
            break;
        }
        cur = next;
        ++safety;
    }
    if (marked > 0) {
        printf("[lucas] robust_walk tid=%u head=0x%lx · marked %d futexes OWNER_DIED\n",
               dying_tid, (unsigned long)head_ptr, marked);
    }
    (void)pending;
}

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
 * PR 13 · before suspending, walk each thread's robust_list to mark owned
 * mutexes FUTEX_OWNER_DIED + wake one waiter (for join-on-exit semantics
 * in glibc/musl), and shadow-announce OP_THREAD_EXIT to procd so the
 * proc_t.n_threads counter + thread_t table stay coherent.  The
 * procd-side announce is best-effort (failure is logged, not fatal).
 *
 * We only Suspend, not Delete · the TCB object capabilities are still
 * referenced from thread_list[] and full teardown would require unmapping
 * each thread's IPC buffer page and freeing both the TCB and frame caps.
 * For now suspending is enough to silence the WAKE storm. */
/* Retire ONE thread · the per-thread half of lucas_threads_suspend_all.
 *
 * Linux draws a line this tree had collapsed: exit(2) ends the CALLING THREAD,
 * exit_group(2) ends the process.  lucas_sys_exit forwarded straight to
 * exit_group with the note "equivalent for single-threaded L1" — true when it
 * was written, false since real threads arrived.  The cost was not subtle: any
 * pthread returning from its start routine took the whole process with it, so a
 * worker finishing normally killed a main thread that was sitting in
 * pthread_join.  gVisor's EventfdTest.BlockingWrite surfaced it — the reader
 * thread ran, returned, and the test binary exited 0 mid-case with no verdict.
 *
 * Does exactly what the suspend-all loop does for one entry, in the same order
 * and for the same reasons: walk the robust list while the thread still runs,
 * write 0 to clear_tid_ptr and wake the joiner blocked on it, suspend, announce
 * to procd, free the slot.  Returns 1 if a thread was retired. */

int lucas_thread_exit_one(lucas_state_t *st, seL4_CPtr tcb) {
    if (!st || tcb == 0) return 0;
    for (int i = 0; i < LUCAS_MAX_THREADS; ++i) {
        if (st->thread_list[i].tcb != tcb) continue;

        uint32_t pd_tid = st->thread_list[i].procd_tid;
        uint64_t rhead  = st->thread_list[i].robust_list_head;
        if (rhead != 0 && pd_tid != 0) lucas_walk_robust_list(st, rhead, pd_tid);

        uint64_t ctp = st->thread_list[i].clear_tid_ptr;
        if (ctp != 0) {
            extern int lucas_copy_to_client(lucas_state_t *, uintptr_t,
                                            const void *, size_t);
            extern int lucas_futex_wake_bitset(lucas_state_t *, uint64_t, int,
                                               uint32_t);
            uint32_t zero = 0;
            (void)lucas_copy_to_client(st, (uintptr_t)ctp, &zero, sizeof(zero));
            (void)lucas_futex_wake_bitset(st, ctp, 1, ~0u);
        }

        CAPTRACE(tcb, "exit_one/TCB_Suspend");
        (void)seL4_TCB_Suspend(tcb);

        if (st->procd_slot != 0 && pd_tid != 0) {
            extern int orch_procd_thread_exit(uint32_t caller_slot, uint32_t tid);
            CAPTRACE((seL4_CPtr)st->procd_slot, "exit_one/procd_thread_exit(slot)");
            (void)orch_procd_thread_exit(st->procd_slot, pd_tid);
        }
        st->thread_list[i].tcb              = 0;
        st->thread_list[i].procd_tid        = 0;
        st->thread_list[i].robust_list_head = 0;
        st->thread_list[i].clear_tid_ptr    = 0;
        if (st->n_threads > 0) st->n_threads--;
        printf("[lucas] thread exit · tcb=%lu retired · %d left (process stays alive)\n",
               (unsigned long)tcb, st->n_threads);
        CAPTRACE(st->client_tcb,      "exit_one/RETURN client_tcb");
        CAPTRACE(st->cur_fault_tcb,   "exit_one/RETURN cur_fault_tcb");
        CAPTRACE(st->waiting_reply_cap, "exit_one/RETURN waiting_reply_cap");
        return 1;
    }
    return 0;
}

void lucas_threads_suspend_all(lucas_state_t *st) {
    for (int i = 0; i < LUCAS_MAX_THREADS; ++i) {
        seL4_CPtr t = st->thread_list[i].tcb;
        if (t == 0) continue;

        /* PR 13 · walk this thread's robust list BEFORE suspending so any
         * owned futex gets OWNER_DIED + a wakeup before its TCB stops
         * running.  Order matters · suspending first would leave the
         * lock_word write racing with a peer's read; walking under the
         * still-running thread is safe because lucas is single-vCPU. */
        uint32_t pd_tid = st->thread_list[i].procd_tid;
        uint64_t rhead  = st->thread_list[i].robust_list_head;
        if (rhead != 0 && pd_tid != 0) {
            lucas_walk_robust_list(st, rhead, pd_tid);
        }

        /* PR 13 · also handle clear_tid_ptr · Linux semantics: kernel
         * writes 0 at clear_tid_ptr on thread exit and wakes one futex
         * waiter on the same address.  Joiners block on this address in
         * pthread_join() · without the wake they'd hang past parent
         * exit_group. */
        uint64_t ctp = st->thread_list[i].clear_tid_ptr;
        if (ctp != 0) {
            extern int lucas_copy_to_client(lucas_state_t *st,
                                              uintptr_t client_vaddr,
                                              const void *src_buf, size_t size);
            extern int lucas_futex_wake_bitset(lucas_state_t *st, uint64_t uaddr,
                                                 int max_wake, uint32_t bitset);
            uint32_t zero = 0;
            (void)lucas_copy_to_client(st, (uintptr_t)ctp, &zero, sizeof(zero));
            (void)lucas_futex_wake_bitset(st, ctp, 1, ~0u);
        }

        int err = seL4_TCB_Suspend(t);
        if (err) {
            printf("[lucas] threads_suspend_all: TCB_Suspend(cap=%lu) failed err=%d\n",
                   (unsigned long)t, err);
        }

        /* PR 13 · announce the per-thread exit to procd so proc_t.n_threads
         * decrements + the thread_t entry frees up.  Best-effort · a
         * failure here doesn't block the parent's exit_group. */
        if (st->procd_slot != 0 && pd_tid != 0) {
            extern int orch_procd_thread_exit(uint32_t caller_slot, uint32_t tid);
            int pd_rc = orch_procd_thread_exit(st->procd_slot, pd_tid);
            if (pd_rc < 0) {
                printf("[lucas] procd OP_THREAD_EXIT announce failed rc=%d "
                       "(tid=%u slot=%u)\n", pd_rc, pd_tid, st->procd_slot);
            }
        }

        /* Clear the slot so a re-entry into the same sotBox doesn't try
         * to suspend a stale cap. */
        st->thread_list[i].tcb              = 0;
        st->thread_list[i].procd_tid        = 0;
        st->thread_list[i].robust_list_head = 0;
        st->thread_list[i].clear_tid_ptr    = 0;
    }
    if (st->n_threads > 0) {
        printf("[lucas] threads_suspend_all · suspended %d child TCBs (slot=%d pid=%d)\n",
               st->n_threads, st->slot_index, st->synthetic_pid);
    }
    st->n_threads = 0;
    /* OBSD- OMALLOC · junk on free · zero the entire thread_list array
     * AFTER the per-slot Suspend + bookkeeping above.  The per-element
     * zero above is enough today (thread_list[] is small), but an
     * explicit array memset guarantees a future addition to the
     * "thread cleanup" path can't accidentally leave residue and keeps
     * the OBSD- contract uniform across all release sites. */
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
 * Returns the new synthetic_tid on success, or -errno on failure. */
int64_t lucas_thread_clone(lucas_state_t *st,
                           uint64_t newsp, uint64_t tls,
                           uint64_t flags, uint64_t ctid,
                           const lucas_thread_start_t *start) {
    /* PR 13 · the helper now receives ctid (child_tid_ptr from
     * lucas_sys_clone) so the procd OP_CLONE announce carries the
     * authoritative kernel-side address.  thread_list[slot].clear_tid_ptr
     * stashes the same value locally so the per-thread exit path can
     * issue the futex(addr, 1) wake without re-traversing the announce
     * round-trip. */

    if (st->n_threads >= LUCAS_MAX_THREADS) {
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

    /* Index the IPC buffer by the SLOT, never by the thread COUNT.
     *
     * These agree only while threads are created and never retired.  Once one
     * exits, n_threads drops and the next clone lands on the same address as a
     * LIVE thread's buffer — two threads sharing one page of message registers
     * and extra caps, corrupting each other mid-IPC.  The slot index was already
     * changed to a free-slot search for exactly this reason; the buffer address
     * was left behind on the old assumption. */
    int slot_idx = -1;
    for (int i = 0; i < LUCAS_MAX_THREADS; ++i) {
        if (st->thread_list[i].tcb == 0) { slot_idx = i; break; }
    }
    if (slot_idx < 0) {
        printf("[clone] thread_list full · -EAGAIN\n");
        vka_free_object(st->vka, &ipc_frame_obj);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)11;
    }
    uintptr_t ipc_vaddr =
        THREAD_IPC_BASE + (uintptr_t)slot_idx * THREAD_IPC_STRIDE;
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

    /* Read the CALLING thread's registers to clone the post-syscall PC.
     *
     * M0 fix · this MUST be the thread that issued the clone syscall, NOT
     * st->client_tcb (the main thread).  When a WORKER thread calls clone
     * (nested pthread_create — GLib's thread pool routinely spawns threads from
     * a worker), reading client_tcb gave the MAIN thread's registers, which are
     * typically parked deep inside a futex `syscall` in libc.  The child then
     * inherited the main thread's parked rip+2 (a syscall-wrapper epilogue) +
     * the worker's stack → it `ret`'d through a NULL continuation on the fresh
     * stack and jumped to 0x0 (the GTK heavy-widget worker-thread crash).  The
     * fault loop stashes the real caller in st->cur_fault_tcb right before
     * dispatch (matched by SP); use it so the child resumes at the caller's
     * actual __clone tail (`pop rdi; call *r9`), exactly like a main-thread
     * clone.  Fall back to client_tcb for the single-thread / unset case. */
    seL4_CPtr caller_tcb = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
    seL4_UserContext p_regs;
    err = seL4_TCB_ReadRegisters(caller_tcb, false, 0,
                                  sizeof(p_regs)/sizeof(seL4_Word), &p_regs);
    if (err) {
        printf("[clone] ReadRegisters(parent) failed err=%d\n", err);
        vka_free_object(st->vka, &ipc_frame_obj);
        vka_free_object(st->vka, &tcb_obj);
        return -(int64_t)5;
    }

    if (start) {
        /* NT · the thread does NOT resume the caller's code path.  It starts
         * at an address the program chose, with its own stack and its own
         * TEB — which is what NtCreateThreadEx means and what Linux clone
         * never needs.  Everything above (TCB, private IPC buffer, Configure,
         * priority) is identical, which is why this is a parameter and not a
         * second function: two of these would drift, and the half that drifts
         * is the one nobody exercises.
         *
         * rcx/rdx follow the ms_abi: NT's RtlUserThreadStart receives the
         * start address in rcx and the parameter in rdx.  daVE jumps straight
         * to the start address, so rcx IS the parameter — matching what a
         * LPTHREAD_START_ROUTINE expects.
         *
         * rsp is aligned to 16 and then pushed down by 8, so that rsp+8 is a
         * multiple of 16 at the callee's first instruction — as if a `call`
         * had pushed a return address.  Get this wrong and nothing fails in
         * the prologue: it fails at the first SSE instruction, far away. */
        memset(&p_regs, 0, sizeof(p_regs));
        p_regs.rip = (seL4_Word)start->entry;
        p_regs.rcx = (seL4_Word)start->arg;
        p_regs.rdx = (seL4_Word)start->arg2;
        p_regs.rsp = (seL4_Word)((start->stack_top & ~(uint64_t)0xF) - 8);
        p_regs.gs_base = (seL4_Word)start->gs_base;
        p_regs.rflags = 0x202;
    } else {
        /* The new thread runs the caller's post-syscall code path with
         * rax = 0 (clone returns 0 in the child) and rsp = newsp. */
        p_regs.rax = 0;
        p_regs.rip = p_regs.rip + 2;   /* skip `syscall` */
        p_regs.rcx = p_regs.rip;
        p_regs.r11 = p_regs.rflags;
        if (newsp) p_regs.rsp = (seL4_Word)newsp;
    }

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
    if (tls && tls < LX_TASK_SIZE_MAX) {   /* no canonica: el kernel caeria (syscalls.h) */
        int terr = seL4_TCB_SetTLSBase(new_tcb, tls);
        if (terr) {
            printf("[clone] SetTLSBase(tls=0x%lx) failed err=%d · continuing\n",
                   (unsigned long)tls, terr);
        }
    }

    /* ADR-006 · flag the child as a Linux-ABI thread too (each clone/pthread
     * child can issue a colliding syscall, e.g. poll(timeout=-1), independently)
     * so the kernel routes ALL its syscalls to UnknownSyscall. */
    {
        /* FAIL CLOSED · this used to print and fall through to the Resume just
         * below, which starts a thread the kernel will NOT route through
         * handleUnknownSyscall -- i.e. one whose syscalls reach the seL4 syscall
         * dispatch and can invoke caps. The cleanup mirrors the Resume failure
         * path immediately below, which is the same situation: a TCB that was
         * built and must not run. */
        int ferr = lucas_set_linuxabi(new_tcb, "clone child tcb");
        /* Banderas del ARRANQUE (daVE) · van JUNTO con linuxABI y antes de
         * Resume · ver el comentario de `tcb_flags` en state.h: compat32 cambia
         * el modo del procesador y llegar tarde es una carrera que gana el
         * hilo.  Tambien fail-closed: un hilo NT32 sin su modo es peor que
         * ninguno. */
        if (!ferr && start && start->tcb_flags) {
            seL4_Word f = seL4_TCBFlag_linuxABI | (seL4_Word)start->tcb_flags;
            ferr = seL4_TCB_SetFlags(new_tcb, 0, f).error;
            if (ferr) printf("[clone] SetFlags(0x%lx) failed err=%d on child tcb\n",
                             (unsigned long)f, ferr);
        }
        if (ferr) {
            printf("[clone] REFUSING to resume the child uncontained\n");
            vka_free_object(st->vka, &ipc_frame_obj);
            vka_free_object(st->vka, &tcb_obj);
            return -(int64_t)5;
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

    /* Bookkeeping: record cap + allocate synthetic_tid.
     *
     * PR 13 · thread_list[] is now a struct array; capture the slot
     * index so subsequent fields (procd_tid, robust_list_head,
     * clear_tid_ptr) can be filled in below after the procd announce
     * returns. */
    int tid = ++st->next_tid;
    if (tid == 0) tid = ++st->next_tid;   /* avoid 0 */
    /* Pick a FREE slot, not n_threads.  Using the count as an index assumed
     * threads only ever go away all at once (suspend_all); now that a single
     * thread can retire on exit(2), the count no longer tracks which entries
     * are occupied and the next clone would land on a live thread's slot. */
    st->n_threads++;
    st->thread_list[slot_idx].tcb              = new_tcb;
    st->thread_list[slot_idx].procd_tid        = 0;
    st->thread_list[slot_idx].robust_list_head = 0;
    /* CLONE_CHILD_CLEARTID (0x00200000) · the address the kernel must zero and
     * wake on thread exit.  It was being discarded — the field was set to 0
     * right next to a comment saying this value gets stashed here — so nothing
     * ever woke a joiner: pthread_join() parked on that futex and stayed there
     * even after the thread it was waiting for had exited. */
    st->thread_list[slot_idx].clear_tid_ptr    =
        (flags & 0x00200000ULL) ? ctid : 0;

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
     * PR 13 · capture the procd-assigned synthetic_tid into thread_list[slot]
     * so subsequent OP_SET_ROBUST / OP_THREAD_EXIT announces from this
     * same thread address the same thread_t entry.  PR 13 also threads
     * child_tid_ptr through this helper · the caller (lucas_sys_clone)
     * now passes ctid so the kernel-side robust + clear_tid bookkeeping
     * has a per-thread record. */
    if (st->procd_slot != 0) {
        extern int orch_procd_clone_thread(uint32_t caller_slot, uint64_t flags,
                                            uint64_t tls_, uint64_t child_tid_ptr,
                                            uint32_t *out_tid);
        uint32_t pd_tid = 0;
        int pd_rc = orch_procd_clone_thread(st->procd_slot, flags,
                                             tls, /* child_tid_ptr */ ctid,
                                             &pd_tid);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_CLONE announce failed rc=%d · thread continues\n",
                   pd_rc);
        } else {
            st->thread_list[slot_idx].procd_tid     = pd_tid;
            st->thread_list[slot_idx].clear_tid_ptr = ctid;
            printf("[lucas] procd thread announced pd_tid=%u (owner_slot=%u local_tid=%d)\n",
                   pd_tid, st->procd_slot, tid);
        }
    }

    return (int64_t)tid;
}

/* Expire timed futex waits.  Called from the fault loop's idle branch beside
 * lucas_timer_resume_parked, and deliberately shaped the same way: walk the
 * slots, wake what is due, leave everything else alone.
 *
 * The deadline is compared with a SIGNED difference so a deadline that has not
 * arrived stays negative rather than wrapping to a huge unsigned value and
 * expiring the wait immediately -- the same trap the nanosleep wake has.
 *
 * Restarting the scan after each expiry is not paranoia: futex_wake_slot_rc
 * memsets the entry it wakes, and waking can in principle be observed by the
 * woken thread before this loop finishes, so the queue is not assumed to be
 * stable across an expiry. */
void lucas_futex_timeout_scan(void)
{
    extern lucas_state_t *sotbox_get_slot(int idx);
    int64_t sec = 0, nsec = 0;
    lucas_now_monotonic(&sec, &nsec);
    uint64_t now_ms = (uint64_t)sec * 1000ull + (uint64_t)(nsec / 1000000ll);

    for (int slot = 0; slot < SOTBOX_MAX_SLOTS; ++slot) {
        lucas_state_t *st = sotbox_get_slot(slot);
        if (!st || st->exited || st->n_futex_waiters <= 0) continue;
        int again = 1;
        while (again) {
            again = 0;
            for (int i = 0; i < LUCAS_FUTEX_WAITERS_MAX; ++i) {
                if (!st->futex_waiters[i].in_use) continue;
                uint64_t dl = st->futex_waiters[i].deadline_ms;
                if (dl == 0) continue;                       /* waits forever */
                if ((int64_t)(now_ms - dl) < 0) continue;    /* not yet */
                printf("[futex] WAIT pid=%d addr=0x%lx · TIMED OUT after deadline %lu ms\n",
                       st->synthetic_pid,
                       (unsigned long)st->futex_waiters[i].addr,
                       (unsigned long)dl);
                futex_wake_slot_rc(st, i, -(int64_t)LX_ETIMEDOUT);
                again = 1;
                break;
            }
        }
    }
}
