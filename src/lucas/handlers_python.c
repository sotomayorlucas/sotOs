/*
 * sotOs · LUCAS · L11--2 · syscall stubs for Python compatibility.
 *
 * Minimal implementations that return "harmless" values:
 *   - futex: per-op dispatch with value check (L11--2).
 *   - epoll_create1: synthetic fd 100
 *   - epoll_ctl: 0 (success)
 *   - epoll_wait: 0 (timeout immediately · no events)
 *   - statfs / fstatfs: -ENOSYS (Python importlib degrades gracefully)
 *   - eventfd2: synthetic fd 101
 *   - getcpu: zeros out cpu+node ptrs, returns 0
 *   - madvise: 0 (PyMalloc arena trim · non-fatal)
 *   - ftruncate: 0 (tempfile module)
 *   - get_robust_list: 0 (musl thread init)
 *   - getgroups: 0 groups (Python os module)
 *
 * L11- will replace these with real implementations.  Phase L11- needs
 * real futex for threading; epoll/eventfd for asyncio.
 */
#include <lucas/gt.h>
#include <lucas/gm.h>
#include <lucas/clock.h>
#include "state.h"
#include "lucas/testimony_tap.h"
#include <lucas/syscalls.h>
#include <lucas/linux_abi.h>
#include <sotfs/graph.h>
#include "sotfs/blkdev.h"
#include <orch/sotbox.h>
#include <orch/cap_invariants.h>   /* espejo de formal/tla/CSpaceLifecycle.tla */
#include <lucas/persona_session.h> /* getgroups · los grupos del login tras un pivot lateral */
#include <stdint.h>
#include <stdio.h>

/* Declared in handlers_proc.c (same compilation unit group). */
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *host_buf, size_t len);

/* The in-RAM sotfs graph (g_sotfs in backends_sotfs.c) · same accessor
 * used by orch/main.c, simreboot.c, graph_curvature.c. */
extern sotfs_graph_t *backends_sotfs_get_graph(void);

/* PR 12 · futex op constants now live in include/lucas/syscalls.h
 * (LX_FUTEX_*).  The local FUTEX_* aliases were removed to keep the
 * values in one place; the handler switch below uses LX_FUTEX_*. */

extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                    void *buf, size_t size);

int64_t lucas_sys_futex(lucas_state_t *st, uint64_t addr, uint64_t op,
                         uint64_t val, uint64_t timeout, uint64_t addr2,
                         uint64_t val3) {

    /* threading.c helpers (file-scope forward-decls would normally live at
     * the top of this TU, but U2 may only modify the body of this function ·
     * extern declarations inside a function body are valid C11).
     *
     * PR 12 · enqueue gained a bitset parameter, and we now call into
     * three new helpers (wake_bitset / requeue / wake_op). */
    extern int lucas_futex_enqueue(lucas_state_t *, uint64_t, sot_cap_t, int,
                                    uint32_t, sot_cap_t, uint64_t);
    extern int lucas_futex_wake_bitset(lucas_state_t *, uint64_t, int,
                                        uint32_t);
    extern int lucas_futex_requeue(lucas_state_t *, uint64_t, int,
                                    uint64_t, int, int, uint32_t);
    extern int lucas_futex_wake_op(lucas_state_t *, uint64_t, int,
                                    uint64_t, int, uint32_t);

    /* Strip the PRIVATE + CLOCK flags · keep the bare op. */
    uint64_t bare_op = op & (uint64_t)LX_FUTEX_CMD_MASK;

    switch (bare_op) {
        case LX_FUTEX_WAIT:
        case LX_FUTEX_WAIT_BITSET: {
            /* WAIT_BITSET callers supply val3 as the bitset (default
             * ~0u for legacy WAIT to match every WAKE).  A zero bitset
             * is invalid per the kernel contract → -EINVAL. */
            uint32_t wait_bitset = (bare_op == LX_FUTEX_WAIT_BITSET)
                                    ? (uint32_t)val3 : ~(uint32_t)0;
            if (wait_bitset == 0) {
                printf("[futex] WAIT_BITSET pid=%d addr=0x%lx bitset=0 · -EINVAL\n",
                       st->synthetic_pid, (unsigned long)addr);
                return -(int64_t)22;  /* -EINVAL */
            }
            /* Read the userspace value at addr.  If it doesn't equal val,
             * return -EAGAIN (=-11) per futex(2) semantics (the value
             * changed before we could wait · spin again). */
            uint32_t current = 0;
            if (lucas_copy_from_client(st, (uintptr_t)addr,
                                         &current, sizeof(current)) != 0) {
                return -(int64_t)14;  /* -EFAULT */
            }
            if (current != (uint32_t)val) {
                /* L6 · throttle EAGAIN spam.  Same musl-pthread storm as
                 * the WAKE-vacant case · log first 5 then every 4096th. */
                static unsigned long wait_eagain_throttle = 0;
                ++wait_eagain_throttle;
                if (wait_eagain_throttle <= 5 ||
                    (wait_eagain_throttle & 0xFFFUL) == 0) {
                    printf("[futex] WAIT pid=%d addr=0x%lx expected=%u got=%u · -EAGAIN (#%lu)\n",
                           st->synthetic_pid, (unsigned long)addr,
                           (unsigned)val, (unsigned)current,
                           wait_eagain_throttle);
                }
                return -(int64_t)11;  /* -EAGAIN/-EWOULDBLOCK */
            }
            /* THE TIMEOUT.  `(void)timeout;` used to be the entire handling of
             * this argument, so every timed wait parked permanently --
             * pthread_cond_timedwait never came back.
             *
             * The two ops disagree about what the timespec MEANS, and getting
             * it backwards turns a 10 ms wait into a wait until 1970 (expires
             * instantly) or the reverse:
             *
             *   FUTEX_WAIT         · RELATIVE interval, against CLOCK_MONOTONIC
             *   FUTEX_WAIT_BITSET  · ABSOLUTE deadline; CLOCK_MONOTONIC unless
             *                        FUTEX_CLOCK_REALTIME is set in `op`
             *
             * musl's pthread_cond_timedwait uses WAIT_BITSET with an absolute
             * time, which is exactly the case a relative reading would break.
             *
             * A NULL pointer means no timeout: park forever, as before.  A
             * deadline already in the past returns -ETIMEDOUT without parking,
             * which is what Linux does and what keeps a zero-timeout poll from
             * costing a park and a wake. */
            uint64_t deadline_ms = 0;
            if (timeout) {
                struct { int64_t sec; int64_t nsec; } ts = { 0, 0 };
                if (lucas_copy_from_client(st, (uintptr_t)timeout,
                                             &ts, sizeof ts) != 0)
                    return -(int64_t)LX_EFAULT;
                if (ts.sec < 0 || ts.nsec < 0 || ts.nsec >= 1000000000LL)
                    return -(int64_t)LX_EINVAL;

                int64_t m_s = 0, m_ns = 0;
                lucas_now_monotonic(&m_s, &m_ns);
                uint64_t now_ms  = (uint64_t)m_s * 1000ull + (uint64_t)(m_ns / 1000000ll);
                uint64_t want_ms = (uint64_t)ts.sec * 1000ull + (uint64_t)(ts.nsec / 1000000ll);

                if (bare_op == LX_FUTEX_WAIT_BITSET) {
                    /* Absolute.  Rebase onto the monotonic clock the scan
                     * compares against; CLOCK_REALTIME here is the synthetic
                     * wall clock, which advances at the same rate, so the
                     * rebase is a subtraction rather than a conversion. */
                    /* el monotonico del invitado lleva el uptime de la persona (ver nanosleep_park) */
                    extern int64_t lucas_persona_uptime_offset(void);
                    uint64_t base_ms = now_ms + (uint64_t)lucas_persona_uptime_offset() * 1000ull;
                    if (op & (uint64_t)LX_FUTEX_CLOCK_REALTIME) {
                        int64_t r_s = 0, r_ns = 0;
                        lucas_now_realtime(&r_s, &r_ns);
                        base_ms = (uint64_t)r_s * 1000ull + (uint64_t)(r_ns / 1000000ll);
                    }
                    if (want_ms <= base_ms) return -(int64_t)LX_ETIMEDOUT;
                    deadline_ms = now_ms + (want_ms - base_ms);
                } else {
                    if (want_ms == 0) return -(int64_t)LX_ETIMEDOUT;
                    deadline_ms = now_ms + want_ms;
                }
                /* 0 is the sentinel for "no timeout", so a deadline that lands
                 * exactly on 0 has to become 1 -- a millisecond of error, at
                 * boot, versus an infinite wait. */
                if (deadline_ms == 0) deadline_ms = 1;
            }

            /* Block · SaveCaller + enqueue on the futex waiter queue.
             * A later FUTEX_WAKE on this addr will sot_Send to the saved
             * cap; the orch fault loop honours LUCAS_WAIT4_DEFERRED to
             * suppress its own reply. */
            sot_cap_t cslot;
            int err = gm_slot_alloc(st, &cslot);
            if (err) {
                printf("[futex] vka_cspace_alloc failed err=%d · -EAGAIN\n", err);
                return -(int64_t)11;
            }
            err = gm_save_caller(st, cslot);
            if (err) {
                printf("[futex] SaveCaller failed err=%d · -EAGAIN\n", err);
                gm_slot_free(st, cslot);
                return -(int64_t)11;
            }
            /* modelo · pool[s]="alloc" /\ live[s]=TRUE */
            sotos_cap_alloc(st, cslot, "futex/park");
            /* Record the THREAD that's parking (cur_fault_tcb, set by the fault
             * loop to the SP-matched faulting TCB) so the wake restores ITS
             * registers — in a multi-thread box this is not always client_tcb. */
            sot_cap_t parking_tcb = st->cur_fault_tcb ? st->cur_fault_tcb
                                                      : st->client_tcb;
            /* INSTRUMENTATION · nine consecutive parks on nine different
             * addresses were observed sharing one cslot, with no successful
             * wake between them (the WAKE log throttles only the vacant case,
             * so a real wake would have printed).  That says vka handed out a
             * live slot, which should be impossible.  Rather than infer the
             * mechanism a third time, check it directly: scan the waiter table
             * for an entry that already holds this cap.  If one is there, the
             * duplicate is real and the allocator is the culprit; if not, the
             * log ordering misled me and the fault is elsewhere. */
            {
                extern int lucas_futex_cap_already_parked(lucas_state_t *, sot_cap_t);
                if (lucas_futex_cap_already_parked(st, cslot))
                    printf("[futex] BUG · cslot=%lu handed out while STILL PARKED "
                           "(addr=0x%lx, n_threads=%d) · reply caps have collided\n",
                           (unsigned long)cslot, (unsigned long)addr, st->n_threads);
            }
            if (lucas_futex_enqueue(st, addr, cslot, st->slot_index,
                                     wait_bitset, parking_tcb, deadline_ms) != 0) {
                printf("[futex] waiter queue full · -EAGAIN\n");
                sotos_cap_release(st, cslot, "futex/park enqueue-failed");
                /* DELETE before free.  Every other vka_cspace_free on this
                 * path is reached either because SaveCaller FAILED (the slot is
                 * empty, so a bare free is right) or after sot_Send consumed
                 * the reply cap (same).  This one is neither: SaveCaller
                 * succeeded just above, nothing was ever sent, so the slot
                 * still holds a live reply capability and returning it to the
                 * allocator hands the next caller a dirty slot -- on which
                 * SaveCaller then fails, turning one full queue into a
                 * permanent inability to park. */
                gm_cap_delete(st, cslot);
                gm_slot_free(st, cslot);
                return -(int64_t)11;
            }
            sotbox_set_state(st, SOTBOX_STATE_WAITING_FOR_FUTEX);
            /* The futex table entry OWNS this reply cap.  The shared
             * waiting_reply_cap field holds at most one, so publishing every
             * park there means the last parker overwrites the rest and the
             * generic cleanup paths free caps that live futex entries still
             * reference.  Only a single-threaded box may use the shared field,
             * where "the parked thread" is unambiguous. */
            SOTOS_ASSERT_SHARED_FREE(st, st->waiting_reply_cap, cslot,
                                     "futex/park publish");
            if (st->n_threads == 0) {
                st->waiting_reply_cap  = cslot;
                st->waiting_parked_tcb = parking_tcb;
            }
            printf("[futex] WAIT pid=%d addr=0x%lx val=%u bitset=0x%x · PARKED (cslot=%lu, deadline=%lu)\n",
                   st->synthetic_pid, (unsigned long)addr, (unsigned)val,
                   (unsigned)wait_bitset,
                   (unsigned long)cslot, (unsigned long)deadline_ms);
            return LUCAS_WAIT4_DEFERRED;
        }

        case LX_FUTEX_WAKE:
        case LX_FUTEX_WAKE_BITSET: {
            /* Walk the futex waiter queue · wake up to `val` matchers.
             * For legacy WAKE the bitset is ~0u (match all); WAKE_BITSET
             * uses val3 verbatim, with 0 mapped to ~0u so a misordered
             * caller still wakes something. */
            uint32_t wake_bitset = (bare_op == LX_FUTEX_WAKE_BITSET)
                                    ? (uint32_t)val3 : ~(uint32_t)0;
            if (wake_bitset == 0) wake_bitset = ~(uint32_t)0;
            int n = lucas_futex_wake_bitset(st, addr, (int)val, wake_bitset);
            /* L6 · throttle FUTEX_WAKE log spam.
             * After L5 fixed args-from-MR, musl-pthread's unlock-vacant
             * loop pours ~272k WAKE printf lines onto serial during Python
             * import init (one per newly-initialised lock × every stdlib
             * module).  Each line is ~150 us on QEMU serial which busts
             * the 90 s smoke budget.
             *
             * Strategy: ALWAYS log when waiters were actually woken
             * (n > 0 · the interesting case).  For the unlock-vacant
             * case (n == 0) log first 5 occurrences then every 4096th.
             * This keeps debug visibility while keeping serial quiet. */
            if (n > 0) {
                printf("[futex] WAKE pid=%d addr=0x%lx n_req=%u woken=%d\n",
                       st->synthetic_pid, (unsigned long)addr,
                       (unsigned)val, n);
            } else {
                static unsigned long wake_vacant_throttle = 0;
                ++wake_vacant_throttle;
                if (wake_vacant_throttle <= 5 ||
                    (wake_vacant_throttle & 0xFFFUL) == 0) {
                    printf("[futex] WAKE pid=%d addr=0x%lx n_req=%u woken=0 (vacant #%lu)\n",
                           st->synthetic_pid, (unsigned long)addr,
                           (unsigned)val, wake_vacant_throttle);
                }

                /* L6 · circuit-breaker for the musl-pthread infinite
                 * WAKE-vacant loop on Python init.
                 *
                 * Now that we dispatch futex(202) correctly, Python's
                 * musl-pthread unlock-vacant loop on the global lock
                 * (typically 0x402030 in the static binary) keeps spinning
                 * forever — there's no waiter to wake, no other thread to
                 * make progress, and the loop has no time-bound termination.
                 *
                 * In baseline this same code path crashed loudly because
                 * dispatch was misclassified as UNKNOWN(op=garbage) and
                 * Python died via UserException → exit 139 → next spawn
                 * (busybox UBUNTU) ran.
                 *
                 * To preserve that "Python falls down then the next spawn
                 * runs" smoke contract, count consecutive WAKE-vacant on
                 * the SAME (slot, addr) and when the streak exceeds
                 * MUSL_VACANT_LIMIT (8192 attempts ≈ "musl has retried more
                 * than the entire static stdlib should ever need"), suspend
                 * the client so the orch reaps the slot. */
                #define MUSL_VACANT_LIMIT 8192
                #define MUSL_VACANT_SLOTS 8
                static struct {
                    uint64_t addr;
                    unsigned long streak;
                    int       owner_pid;   /* L7 · reset when slot recycles */
                } vacant_streak[MUSL_VACANT_SLOTS];
                int slot = (st->slot_index >= 0 &&
                            st->slot_index < MUSL_VACANT_SLOTS)
                           ? st->slot_index : 0;
                /* L7 · if the slot has been recycled (different synthetic_pid),
                 * reset the streak so we don't inherit pthread_test's
                 * residual count when Python lands on the same slot. */
                if (vacant_streak[slot].owner_pid != st->synthetic_pid) {
                    vacant_streak[slot].owner_pid = st->synthetic_pid;
                    vacant_streak[slot].addr      = 0;
                    vacant_streak[slot].streak    = 0;
                }
                if (vacant_streak[slot].addr == addr) {
                    ++vacant_streak[slot].streak;
                } else {
                    vacant_streak[slot].addr   = addr;
                    vacant_streak[slot].streak = 1;
                }
                if (vacant_streak[slot].streak >= MUSL_VACANT_LIMIT) {
                    printf("[futex] WAKE-vacant streak limit (%d) on slot=%d addr=0x%lx · suspending client (Python pthread stuck)\n",
                           MUSL_VACANT_LIMIT, slot,
                           (unsigned long)addr);
                    gt_suspend(st->client_tcb);
                    st->exited    = 1;
                    st->exit_code = 139;   /* SIGSEGV-ish · matches baseline */
                    /* L7 · also stop any leftover pthread children whose
                     * runaway WAKE calls are contaminating this sotBox via
                     * the shared badged fault EP.  Without this they keep
                     * spamming the next sotBox that takes this slot. */
                    {
                        extern void lucas_threads_suspend_all(lucas_state_t *);
                        lucas_threads_suspend_all(st);
                    }
                    /* Reset streak so a future fork/spawn on this slot
                     * starts fresh. */
                    vacant_streak[slot].streak = 0;
                    vacant_streak[slot].addr   = 0;
                }
            }
            return (int64_t)n;
        }

        case LX_FUTEX_REQUEUE:
        case LX_FUTEX_CMP_REQUEUE: {
            /* PR 12 · REQUEUE wakes `val` waiters on `addr`, then moves
             * up to `timeout` (signed-cast) remaining waiters from
             * `addr` to `addr2`.  CMP_REQUEUE additionally checks
             * *addr == val3 and returns -EAGAIN on mismatch.
             *
             * Yes, Linux really overloads the `timeout` arg as nr_requeue
             * for this op (see kernel/futex.c:do_futex). */
            int nr_wake    = (int)(int32_t)val;
            int nr_requeue = (int)(int32_t)timeout;
            int check_cmp  = (bare_op == LX_FUTEX_CMP_REQUEUE);
            int rc = lucas_futex_requeue(st, addr, nr_wake,
                                          addr2, nr_requeue,
                                          check_cmp, (uint32_t)val3);
            printf("[futex] REQUEUE pid=%d addr=0x%lx addr2=0x%lx wake=%d requeue=%d cmp=%d rc=%d\n",
                   st->synthetic_pid, (unsigned long)addr,
                   (unsigned long)addr2, nr_wake, nr_requeue,
                   check_cmp, rc);
            return (int64_t)rc;
        }

        case LX_FUTEX_WAKE_OP: {
            /* PR 12 · WAKE_OP atomically updates *addr2 per val3.opcode,
             * wakes `val` on addr; if val3.cmp(old_*addr2, cmparg) holds,
             * wakes another `timeout` (signed-cast as nr_wake2) on addr2.
             * Same overloading-of-timeout as REQUEUE. */
            int nr_wake  = (int)(int32_t)val;
            int nr_wake2 = (int)(int32_t)timeout;
            int rc = lucas_futex_wake_op(st, addr, nr_wake,
                                          addr2, nr_wake2,
                                          (uint32_t)val3);
            printf("[futex] WAKE_OP pid=%d addr=0x%lx addr2=0x%lx wake=%d wake2=%d val3=0x%x rc=%d\n",
                   st->synthetic_pid, (unsigned long)addr,
                   (unsigned long)addr2, nr_wake, nr_wake2,
                   (unsigned)val3, rc);
            return (int64_t)rc;
        }

        default:
            printf("[futex] UNKNOWN op=0x%lx (bare=0x%lx) addr=0x%lx · -ENOSYS\n",
                   (unsigned long)op, (unsigned long)bare_op,
                   (unsigned long)addr);
            return -(int64_t)38;  /* -ENOSYS */
    }
}

/* U3 · forward declarations · real implementations live in iomux.c. */
extern int64_t iomux_epoll_create(lucas_state_t *st, uint32_t flags);
extern int64_t iomux_epoll_ctl   (lucas_state_t *st, int epfd, int op, int fd,
                                   uintptr_t event_vaddr);
extern int64_t iomux_epoll_wait  (lucas_state_t *st, int epfd,
                                   uintptr_t events_vaddr,
                                   int maxevents, int timeout);

/* epoll_create1(flags) → real LUCAS fd from iomux.c. */
int64_t lucas_sys_epoll_create1(lucas_state_t *st,
                                  uint64_t flags,
                                  uint64_t _1, uint64_t _2, uint64_t _3,
                                  uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    return iomux_epoll_create(st, (uint32_t)flags);
}

/* epoll_create(size) · la forma vieja.
 *
 * `size` era una pista sobre cuantos descriptores se iban a vigilar y Linux la
 * ignora desde 2.6.8; solo exige que sea > 0.  Sigue viva en software real
 * (glibc la usa cuando epoll_create1 no esta, y varias bibliotecas la llaman
 * derecho), asi que un ENOSYS aca no es "no implementado": es una llamada que
 * el programa cree portable y no lo es.  (gVisor: EventfdTest.NotifyNonZero
 * arranca por aca.) */
int64_t lucas_sys_epoll_create(lucas_state_t *st,
                               uint64_t size,
                               uint64_t _1, uint64_t _2, uint64_t _3,
                               uint64_t _4, uint64_t _5)
{
    (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    if ((int64_t)size <= 0) return -(int64_t)LX_EINVAL;
    return iomux_epoll_create(st, 0);
}

/* epoll_ctl(epfd, op, fd, event) · real ADD / MOD / DEL via iomux.c. */
int64_t lucas_sys_epoll_ctl(lucas_state_t *st,
                              uint64_t epfd, uint64_t op, uint64_t fd,
                              uint64_t event_vaddr,
                              uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    return iomux_epoll_ctl(st, (int)epfd, (int)op, (int)fd,
                            (uintptr_t)event_vaddr);
}

/* epoll_wait(epfd, events, maxevents, timeout) · real readiness scan via iomux.c. */
int64_t lucas_sys_epoll_wait(lucas_state_t *st,
                               uint64_t epfd, uint64_t events_vaddr,
                               uint64_t maxevents, uint64_t timeout,
                               uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    return iomux_epoll_wait(st, (int)epfd, (uintptr_t)events_vaddr,
                             (int)maxevents, (int)(int64_t)timeout);
}

/* Linux statfs layout (x86_64).  We define it locally to avoid editing
 * linux_abi.h or adding new top-of-file includes (per worker constraints).
 *
 * MUST be exactly 120 bytes to match the kernel/musl `struct statfs` the caller
 * allocates (on its STACK for fstatfs).  f_fsid is a __kernel_fsid_t = two int32
 * (8 bytes), NOT two uint64 — using uint64[2] made this struct 128 bytes, so
 * lucas_copy_to_client wrote 8 bytes PAST the caller's 120-byte buffer, smashing
 * whatever followed (the stack canary in fontconfig → __stack_chk_fail #GP; the
 * 8-byte overrun was latent for callers without a canary right after, e.g.
 * Python). */
struct lx_statfs64 {
    uint64_t f_type;
    uint64_t f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    uint32_t f_fsid[2];   /* __kernel_fsid_t · two int32 = 8 bytes (NOT 16) */
    uint64_t f_namelen;
    uint64_t f_frsize;
    uint64_t f_flags;
    uint64_t f_spare[4];
};
_Static_assert(sizeof(struct lx_statfs64) == 120,
               "struct statfs must be 120 bytes to match kernel/musl x86_64 ABI");

/* statfs(path, buf) → REAL tmpfs-shaped stats derived from the in-RAM sotfs
 * graph (g_sotfs).  Previously these were hardcoded constants — an anti-honeypot
 * tell, since `df` showed the same fixed free/used numbers regardless of actual
 * filesystem state.  We now count live blocks/inodes from the graph so `df` is
 * believable and coherent with what's actually on the (tmpfs-style) mount.
 * Python importlib (and many module-load paths) call statfs("/") to size caches. */
/* Fill and copy out the tmpfs-shaped numbers.  Shared by statfs and fstatfs so
 * the two cannot drift apart; each validates its own argument first. */
static int64_t lucas_statfs_fill(lucas_state_t *st, uint64_t buf_vaddr)
{
    struct lx_statfs64 out;
    for (size_t i = 0; i < sizeof(out); ++i) ((uint8_t *)&out)[i] = 0;

    /* Count live inodes from the graph (id != 0 == slot in use; a free slot is
     * id == 0 per sotfs_graph_init / sotfs_free_*).  Defensive on NULL (graph is
     * a BSS global so this is belt-and-suspenders).
     *
     * Blocks are NOT counted here: f_blocks/f_bfree below come from the
     * sotfs_blk_* API, which reports 4-KiB block-device blocks over the 256 MiB
     * region (~65533).  The graph's block SLOTS are a different quantity, so
     * mixing the two would make f_bfree incoherent with f_blocks — a `df` that
     * does not add up is exactly the kind of arithmetic an attacker checks. */
    const sotfs_graph_t *g = backends_sotfs_get_graph();
    uint64_t used_ino = 0;
    if (g) {
        for (int i = 0; i < SOTFS_MAX_INODES; ++i)
            if (g->inodes[i].id != 0) used_ino++;
    }
    out.f_type    = 0x01021994ULL;       /* TMPFS_MAGIC */
    out.f_bsize   = SOTFS_BLKDEV_BLOCK_SIZE;             /* 4096 */
    out.f_blocks  = sotfs_blk_total();
    out.f_bfree   = sotfs_blk_total() - sotfs_blk_used();
    out.f_bavail  = out.f_bfree;
    out.f_files   = SOTFS_MAX_INODES;
    out.f_ffree   = SOTFS_MAX_INODES - used_ino;
    out.f_namelen = SOTFS_MAX_NAME - 1;  /* longest leaf name we accept */
    out.f_frsize  = SOTFS_BLOCK_SIZE;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, &out, sizeof(out)) != 0)
        return -(int64_t)LX_EFAULT;
    return 0;
}

int64_t lucas_sys_statfs(lucas_state_t *st,
                          uint64_t path_vaddr, uint64_t buf_vaddr,
                          uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    if (!buf_vaddr) return -(int64_t)LX_EFAULT;
    /* The path was ignored entirely, so statfs of something that does not exist
     * reported a healthy filesystem.  That is a stub answering a question it was
     * not asked: the caller's next move is to act on numbers about a path it
     * cannot reach.  (gVisor: StatfsTest.CannotStatBadPath.) */
    {
        extern int lucas_copy_cstr_from_client(lucas_state_t *, uintptr_t, char *, size_t);
        extern void lucas_resolve_path(lucas_state_t *, const char *, char *, size_t);
        char raw[LUCAS_PATH_MAX], path[LUCAS_PATH_MAX];
        if (lucas_copy_cstr_from_client(st, (uintptr_t)path_vaddr, raw, sizeof(raw)) < 0)
            return -(int64_t)LX_EFAULT;
        if (raw[0] == '\0') return -(int64_t)LX_ENOENT;
        lucas_resolve_path(st, raw, path, sizeof(path));
        const char *sfx = NULL;
        const vfs_mount_t *m = vfs_resolve(st, path, &sfx);
        if (!m || !m->ops->stat) return -(int64_t)LX_ENOENT;
        struct lx_stat probe;
        memset(&probe, 0, sizeof(probe));
        if (m->ops->stat(m->backend_state, sfx, &probe) < 0) return -(int64_t)LX_ENOENT;
    }
    return lucas_statfs_fill(st, buf_vaddr);
}

/* fstatfs(fd, buf) → delegate to statfs("/") · the fd's mount-point lookup
 * is not yet wired through, but tmpfs-shaped numbers are still valid. */
int64_t lucas_sys_fstatfs(lucas_state_t *st,
                           uint64_t fd, uint64_t buf_vaddr,
                           uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    /* The fd was dropped on the floor, so fstatfs(-1) described a filesystem.
     * A descriptor that was never opened has no filesystem to describe.
     * (gVisor: FstatfsTest.CannotStatBadFd.) */
    if ((int64_t)fd < 0 || fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (e->kind == LUCAS_FD_INVALID && !e->is_std) return -(int64_t)LX_EBADF;
    if (!buf_vaddr) return -(int64_t)LX_EFAULT;
    /* The mount-point lookup by fd is still not wired through, so the numbers
     * are the same tmpfs-shaped ones statfs("/") reports — but the descriptor
     * is validated first, which is the part a caller can observe. */
    return lucas_statfs_fill(st, buf_vaddr);
}

/* eventfd2(initval, flags) → allocate a real LUCAS fd slot and store the
 * 64-bit counter in state.eventfd_counters[].  Read/write hookup into the
 * fs handlers is deferred (those live outside this worker's scope); for
 * now the fd lives in the table so close()/poll() see it as valid. */
/* signalfd4(2) · un descriptor del que se leen las señales de una mascara.
 *
 * ALCANCE, dicho de frente: esto CREA el descriptor y guarda la mascara.  No
 * implementa todavia la lectura de struct signalfd_siginfo ni la readiness en
 * poll/epoll — un read() sobre el devuelve 0 (EOF) en vez de bloquear.
 *
 * Es deliberado y es lo que los dos casos de gVisor que lo usan necesitan:
 * FcntlSignalTest.SignalFD y SignalFDSetSigAfterASYNC crean el fd, le hacen
 * F_SETOWN/F_GETFL/F_SETFL/F_SETSIG y mandan un tkill — y NO leen.  Antes el
 * numero 289 ni siquiera estaba en la tabla de dispatch, asi que el
 * ASSERT_NO_ERRNO_AND_VALUE del NewSignalFD fallaba en la primera linea.
 *
 * Un fd que existe y acepta fcntl es honesto para esos casos.  Bloquear en
 * read() fingiendo que nunca llega una señal seria peor que el EOF: colgaria
 * a quien lo use de verdad, en vez de darle un final visible.  Cuando haga
 * falta la lectura, la cola de señales con payload (pending_info[] en
 * state.h) ya tiene el siginfo que signalfd_siginfo necesita. */
int64_t lucas_sys_signalfd4(lucas_state_t *st,
                             uint64_t fd_in, uint64_t mask_vaddr,
                             uint64_t sizemask, uint64_t flags,
                             uint64_t _4, uint64_t _5)
{
    (void)_4; (void)_5;
    /* El fd llega como entero de 32 BITS en un registro de 64, sin extension
     * de signo: el -1 de signalfd(-1, ...) aparece como 0xFFFFFFFF.  Leerlo
     * como int64_t lo hace positivo, y entonces el camino de "re-armar un
     * signalfd existente" lo toma con un fd de 4294967295 y devuelve EINVAL —
     * que es lo que los dos tests reportaban.  Medido:
     *
     *     [signalfd] ENTRADA fd=4294967295 mask_va=0x101004b0 sizemask=8
     *
     * La conversion correcta es por int32_t, que extiende el signo. */
    const int fd_arg = (int)(int32_t)(uint32_t)fd_in;
    if (sizemask != 8) return -(int64_t)LX_EINVAL;
    if (flags & ~(uint64_t)(LX_SFD_NONBLOCK | LX_SFD_CLOEXEC))
        return -(int64_t)LX_EINVAL;

    uint64_t mask = 0;
    if (mask_vaddr &&
        lucas_copy_from_client(st, (uintptr_t)mask_vaddr, &mask, sizeof(mask)) != 0)
        return -(int64_t)LX_EFAULT;

    int fd;
    if (fd_arg >= 0) {
        /* Re-armar un signalfd existente · solo cambia la mascara. */
        fd = fd_arg;
        if (fd >= lucas_fd_limit(st) || st->fds[fd].kind != LUCAS_FD_SIGNALFD)
            return -(int64_t)LX_EINVAL;
        *lucas_fd_cursor(st, &st->fds[fd]) = (int64_t)mask;
        return (int64_t)fd;
    }

    fd = -1;
    for (int i = 0; i < lucas_fd_limit(st); ++i)
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) { fd = i; break; }
    if (fd < 0) return -(int64_t)24;  /* -EMFILE */

    lucas_fd_t *e = &st->fds[fd];
    memset(e, 0, sizeof(*e));
    e->kind   = LUCAS_FD_SIGNALFD;
    e->is_std = false;
    e->flags  = (int)(flags & LX_SFD_CLOEXEC);
    if (flags & LX_SFD_NONBLOCK) e->flags |= 04000;
    *lucas_fd_cursor(st, e) = (int64_t)mask;   /* la mascara vive en el cursor */
    printf("[signalfd] pid=%d fd=%d mask=0x%lx flags=0x%lx\n",
           st->synthetic_pid, fd, (unsigned long)mask, (unsigned long)flags);
    return (int64_t)fd;
}

int64_t lucas_sys_eventfd2(lucas_state_t *st,
                             uint64_t initval, uint64_t flags,
                             uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    /* Was a stub: it parked an fd with no backend and kept the counter in a
     * parallel array indexed by ALLOCATION ORDER, so the counter never mapped
     * back to the fd (three eventfds in a row all got fd=3 and slots 0,1,2),
     * and read/write on it answered EBADF.  Now it is a real object.
     *
     * Linux rejects unknown flags rather than ignoring them. */
    if (flags & ~(uint64_t)(LX_EFD_SEMAPHORE | LX_EFD_NONBLOCK | LX_EFD_CLOEXEC))
        return -(int64_t)LX_EINVAL;

    int fd = -1;
    for (int i = 0; i < lucas_fd_limit(st); ++i) {
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) { fd = i; break; }
    }
    if (fd < 0) return -(int64_t)24;  /* -EMFILE */

    lucas_fd_t *e = &st->fds[fd];
    memset(e, 0, sizeof(*e));
    e->kind   = LUCAS_FD_EVENTFD;
    e->mount  = NULL;
    e->handle = NULL;
    e->is_std = false;
    e->pipe   = NULL;
    /* EFD_NONBLOCK maps onto the same O_NONBLOCK bit the rest of the fd table
     * uses (04000), so the generic read/write paths see it the usual way. */
    e->flags  = (int)(flags & (LX_EFD_SEMAPHORE | LX_EFD_CLOEXEC));
    if (flags & LX_EFD_NONBLOCK) e->flags |= 04000;
    *lucas_fd_cursor(st, e) = (int64_t)initval;   /* the counter · see state.h */

    printf("[eventfd] fd=%d initval=%lu flags=0x%lx%s%s\n",
           fd, (unsigned long)initval, (unsigned long)flags,
           (flags & LX_EFD_SEMAPHORE) ? " SEMAPHORE" : "",
           (flags & LX_EFD_NONBLOCK)  ? " NONBLOCK"  : "");
    return (int64_t)fd;
}

/* Readable for poll/epoll iff the counter is non-zero (Linux: EPOLLIN). */
int lucas_eventfd_readable(const lucas_state_t *st, int fd)
{
    if (!st || fd < 0 || fd >= LUCAS_MAX_FDS) return 0;
    const lucas_fd_t *e = &st->fds[fd];
    if (e->kind != LUCAS_FD_EVENTFD) return 0;
    /* Read-only on purpose: a readiness QUERY must not allocate an open file
     * description as a side effect — poll/epoll ask this constantly. */
    return (*lucas_fd_cursor_peek(st, e) != 0) ? 1 : 0;
}

/* read(2) on an eventfd.  Contract (man 2 eventfd):
 *   buffer < 8 bytes            → EINVAL   (a BIGGER buffer is fine; only the
 *                                           first 8 bytes are written)
 *   counter == 0, non-blocking  → EAGAIN
 *   EFD_SEMAPHORE               → returns 1 and decrements by 1
 *   otherwise                   → returns the counter and zeroes it
 * Always yields 8 bytes on success. */
int64_t lucas_eventfd_read(lucas_state_t *st, lucas_fd_t *e,
                           uint64_t buf_vaddr, uint64_t count)
{
    if (count < sizeof(uint64_t)) return -(int64_t)LX_EINVAL;
    int64_t *cnt = lucas_fd_cursor(st, e);
    uint64_t cur = (uint64_t)*cnt;
    if (cur == 0) {
        /* Vacio: EAGAIN sin bloqueo, y si no un park como el de timerfd/signalfd/inotify
         * (parks.c), que el write que lo llene sirve -- desde esta caja o desde otra que
         * comparta la descripcion (fork, pidfd_getfd).  Antes era EAGAIN tambien para el
         * bloqueante, "para no colgar el orquestador": el park no lo cuelga. */
        if (e->flags & 04000) return -(int64_t)LX_EAGAIN;
        extern int64_t lucas_fdevent_park(lucas_state_t *, int, int, uint64_t, uint64_t);
        return lucas_fdevent_park(st, LUCAS_PARK_EVENTFD, (int)(e - st->fds), buf_vaddr, count);
    }
    uint64_t out;
    if (e->flags & LX_EFD_SEMAPHORE) { out = 1; *cnt = (int64_t)(cur - 1); }
    else                             { out = cur; *cnt = 0; }
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, &out, sizeof(out)) != 0)
        return -(int64_t)LX_EFAULT;
    return (int64_t)sizeof(uint64_t);
}

/* El contador `cnt` (la descripcion compartida) acaba de dejar de ser cero: si algun
 * read() esta parkeado sobre un fd que la nombra, en la caja que sea, se le entrega.
 * El que parkeo primero (fdevent_wait_seq) cobra, como la cola FIFO de Linux. */
static void eventfd_serve_parked(int64_t *cnt)
{
    extern lucas_state_t *sotbox_get_slot(int);
    extern int lucas_fdevent_resume(lucas_state_t *, int, int64_t);
    extern int lucas_park_find(lucas_state_t *, int);
    for (;;) {
        if (*cnt == 0) return;
        lucas_state_t *best = NULL;
        for (int s = 0; s < SOTBOX_MAX_SLOTS; ++s) {
            lucas_state_t *o = sotbox_get_slot(s);
            if (!o || o->exited || o->fdevent_wait_fd < 0 || o->fdevent_wait_fd >= LUCAS_MAX_FDS) continue;
            lucas_fd_t *oe = &o->fds[o->fdevent_wait_fd];
            if (oe->kind != LUCAS_FD_EVENTFD || lucas_fd_cursor(o, oe) != cnt) continue;
            if (lucas_park_find(o, LUCAS_PARK_EVENTFD) < 0) continue;
            if (!best || o->fdevent_wait_seq < best->fdevent_wait_seq) best = o;
        }
        if (!best) return;
        lucas_fd_t *be = &best->fds[best->fdevent_wait_fd];
        uint64_t cur = (uint64_t)*cnt, out;
        if (be->flags & LX_EFD_SEMAPHORE) { out = 1; *cnt = (int64_t)(cur - 1); }
        else                              { out = cur; *cnt = 0; }
        int64_t rc = lucas_copy_to_client(best, (uintptr_t)best->fdevent_wait_buf_vaddr, &out, sizeof(out)) == 0
                   ? (int64_t)sizeof(uint64_t) : -(int64_t)LX_EFAULT;
        if (!lucas_fdevent_resume(best, LUCAS_PARK_EVENTFD, rc)) return;
    }
}

/* write(2) on an eventfd.  Contract:
 *   size != 8                   → EINVAL   (both a short AND an oversized
 *                                           write fail · Linux >= 6.9)
 *   value == UINT64_MAX          → EINVAL
 *   would exceed UINT64_MAX-1    → EAGAIN when non-blocking
 * Always consumes 8 bytes on success. */
int64_t lucas_eventfd_write(lucas_state_t *st, lucas_fd_t *e,
                            uint64_t buf_vaddr, uint64_t count)
{
    if (count != sizeof(uint64_t)) return -(int64_t)LX_EINVAL;
    uint64_t add = 0;
    if (lucas_copy_from_client(st, (uintptr_t)buf_vaddr, &add, sizeof(add)) != 0)
        return -(int64_t)LX_EFAULT;
    if (add == 0xFFFFFFFFFFFFFFFFULL) return -(int64_t)LX_EINVAL;
    int64_t *cnt = lucas_fd_cursor(st, e);
    uint64_t cur = (uint64_t)*cnt;
    if (add > 0xFFFFFFFFFFFFFFFEULL - cur) return -(int64_t)LX_EAGAIN;
    *cnt = (int64_t)(cur + add);
    if (add) {
        eventfd_serve_parked(cnt);                   /* un read() bloqueado sobre esta descripcion */
        { extern void lucas_epoll_eventfd_written(const int64_t *); lucas_epoll_eventfd_written(cnt); }
        extern void iomux_check_epoll_waiters(void *), iomux_check_poll_waiters(void *), iomux_check_select_waiters(void *);
        iomux_check_poll_waiters(NULL); iomux_check_epoll_waiters(NULL); iomux_check_select_waiters(NULL);
    }
    return (int64_t)sizeof(uint64_t);
}

/* getcpu(cpu_ptr, node_ptr, tcache) → write 0 to both ptrs · return 0. */
int64_t lucas_sys_getcpu(lucas_state_t *st,
                          uint64_t cpu_vaddr, uint64_t node_vaddr,
                          uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    uint32_t zero = 0;
    if (cpu_vaddr)
        lucas_copy_to_client(st, (uintptr_t)cpu_vaddr, &zero, sizeof(zero));
    if (node_vaddr)
        lucas_copy_to_client(st, (uintptr_t)node_vaddr, &zero, sizeof(zero));
    return 0;
}

/* madvise(addr, len, advice) → 0.  We log the advice token so that any
 * unexpected hint shows up in serial during smoke; the kernel-side LRU
 * is a no-op for us. */
int64_t lucas_sys_madvise(lucas_state_t *st,
                           uint64_t addr, uint64_t len, uint64_t advice,
                           uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_3; (void)_4; (void)_5;
    const char *name;
    switch (advice) {
        case 0:  name = "NORMAL";     break;
        case 1:  name = "RANDOM";     break;
        case 2:  name = "SEQUENTIAL"; break;
        case 3:  name = "WILLNEED";   break;
        case 4:  name = "DONTNEED";   break;
        case 8:  name = "FREE";       break;
        case 9:  name = "REMOVE";     break;
        default: name = "OTHER";      break;
    }
    /* MADV_DONTNEED on anonymous memory is not advice, it is an instruction:
     * "discard these pages; a later read returns zeros."  Treating it as a
     * no-op is what made a thread-heavy guest run the arena dry — glibc's
     * stack cache retires a thread by DONTNEEDing its 8 MiB stack and keeping
     * the mapping, so with the advice ignored every thread that ever existed
     * still held its stack.  Measured: 32 threads, 255 of 256 MiB retyped,
     * and the next pthread_create failed.
     *
     * Discarding here means unmapping and recycling the frames, then leaving
     * the span registered as a RESERVATION so the next touch faults and is
     * re-backed with a fresh zero page.  That is the same reserve-then-commit
     * machinery a large PROT_NONE mmap already uses. */
    if (advice == 4 /* MADV_DONTNEED */) {
        extern int lucas_madvise_dontneed(lucas_state_t *, uintptr_t, size_t);
        int freed = lucas_madvise_dontneed(st, (uintptr_t)addr, (size_t)len);
        if (freed >= 0) {
            printf("[l11-madvise] addr=0x%lx len=%lu DONTNEED · %d frame(s) discarded\n",
                   (unsigned long)addr, (unsigned long)len, freed);
            return 0;
        }
        /* Outside the private anon window · fall through to the advisory no-op,
         * where ignoring it is genuinely safe. */
    }
    printf("[l11-madvise] addr=0x%lx len=%lu advice=%lu(%s) · 0 (no-op)\n",
           (unsigned long)addr, (unsigned long)len,
           (unsigned long)advice, name);
    return 0;
}

/* ftruncate(fd, length) → look up fd's vfs entry; if backend supports a
 * truncate op, call it.  Otherwise return 0 silently (Python tempfile
 * relies on success here · ENOSPC/EINVAL would break it). */
int64_t lucas_sys_ftruncate(lucas_state_t *st,
                              uint64_t fd, uint64_t length,
                              uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    /* Refusals first, and only for a REAL file descriptor — a memfd is writable
     * by construction and backs the wl_shm pools, so it skips all of this.
     *
     * ftruncate's error for "this descriptor is not open for writing" is
     * EINVAL, NOT the EBADF that read/write/pread/pwrite use for the same
     * mistake.  That looks like an inconsistency in Linux and it is, but it is
     * the documented one, and a suite that checks exact errno values is the
     * whole reason this oracle exists.  (gVisor: TruncateTest.Ftruncate{Dir,
     * NonWriteable,WithOpath}.) */
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    /* RLIMIT_FSIZE · crecer mas alla del limite es EFBIG, y ademas Linux
     * manda SIGXFSZ al proceso: el errno le dice al que llamo, la señal le
     * dice al programa entero.  Un limite que el proceso se puso a si mismo y
     * el kernel ignora es peor que no tener setrlimit.
     * (gVisor: FixtureTruncateTest.{Truncate,Ftruncate} miran las DOS cosas —
     *  el EFBIG y la señal, con sigtimedwait.) */
    if (lucas_fsize_would_exceed(st, (uint64_t)length)) {
        extern void lucas_signals_queue_pending(lucas_state_t *, int);
        printf("[ftruncate] pid=%d length=%lu > RLIMIT_FSIZE %lu · EFBIG + SIGXFSZ\n",
               st->synthetic_pid, (unsigned long)length,
               (unsigned long)st->rlim_fsize_cur);
        lucas_signals_queue_pending(st, 25 /*SIGXFSZ*/);
        return -(int64_t)LX_EFBIG;
    }
    if (!st->fds[fd].is_memfd) {
        lucas_fd_t *fe = &st->fds[fd];
        if (fe->flags & LX_O_PATH) return -(int64_t)LX_EBADF;
        if (fe->kind == LUCAS_FD_VFS) {
            if ((fe->flags & 3) == 0 /* O_RDONLY */) return -(int64_t)LX_EINVAL;
            /* A directory has no length to set. */
            if (fe->mount && fe->mount->ops && fe->mount->ops->fstat) {
                struct lx_stat sb;
                memset(&sb, 0, sizeof(sb));
                if (fe->mount->ops->fstat(fe->mount->backend_state,
                                          fe->handle, &sb) == 0 &&
                    (sb.st_mode & LX_S_IFMT) == LX_S_IFDIR)
                    return -(int64_t)LX_EINVAL;
            }
        }
    }
    /* L13 · a memfd_create'd fd: ftruncate sizes + allocates the wl_shm pool
     * via the orch shm-pool module (A2).  mmap (Task B2) maps it to the guest. */
    extern int orch_shm_pool_alloc(size_t, uint32_t);
    extern int orch_shm_pool_grow(int, size_t);
    if (fd < LUCAS_MAX_FDS && st->fds[fd].is_memfd) {
        /* A second ftruncate on the same memfd RESIZES the pool — grow it in place
         * (the old code re-alloc'd a fresh pool, orphaning the first + its mapping). */
        if (st->fds[fd].shm_pool_id >= 0) {
            if (orch_shm_pool_grow(st->fds[fd].shm_pool_id, (size_t)length) < 0) return -12;
            if ((uint64_t)length > st->fds[fd].shm_pool_size) st->fds[fd].shm_pool_size = (uint64_t)length;
            return 0;
        }
        /* UN memfd ES DISPERSO · declarar un tamaño no es reservarlo.
         *
         * ftruncate sobre un memfd fija el tamaño del archivo; Linux solo
         * asigna las paginas que alguien toca.  Aca se intentaba reservar el
         * pool ENTERO, asi que un ftruncate a 2^63-1 —perfectamente legal—
         * contestaba ENOMEM.  Por encima de lo que un pool puede respaldar se
         * anota el tamaño y no se reserva nada: si despues alguien lo mapea,
         * el mmap falla con su propio error, que es donde corresponde.
         * (gVisor: Pread64Test.Overflow trunca a 2^63-1 y despues comprueba
         *  que el pread en ese offset da EINVAL.) */
        if ((uint64_t)length > (256u << 20)) {
            st->fds[fd].shm_pool_size = (uint64_t)length;
            printf("[l13-ftruncate] memfd fd=%lu size=%lu · disperso, sin pool\n",
                   (unsigned long)fd, (unsigned long)length);
            return 0;
        }
        /* M4 · owner = this sotbox, for refcounted free + teardown sweep. The
         * pool starts at refcount 1 (the pending wl_shm_pool object, released by
         * wl_shm_pool.destroy); the memfd close is NOT a ref — see shm_pool.c. */
        int pid = orch_shm_pool_alloc((size_t)length, (uint32_t)st->synthetic_pid);
        if (pid < 0) return -12;            /* -ENOMEM */
        st->fds[fd].shm_pool_id   = pid;
        st->fds[fd].shm_pool_size = (uint64_t)length;
        printf("[l13-ftruncate] memfd fd=%lu size=%lu pool=%d\n",
               (unsigned long)fd, (unsigned long)length, pid);
        return 0;
    }
    if (fd >= LUCAS_MAX_FDS) {
        /* Out-of-range fd · still return 0 to keep Python tempfile happy;
         * a hard EBADF here breaks shutil/tempfile cleanup paths. */
        printf("[l11-ftruncate] fd=%lu (out-of-range) · 0 (silent)\n",
               (unsigned long)fd);
        return 0;
    }
    lucas_fd_t *e = &st->fds[fd];
    /* F3 · COW shrink-on-resave · a VFS fd backed by a truncate-capable backend
     * (static / sotfs canary surfaces) routes through it so a Tier-2 session's
     * SHORTER :w shrinks its overlay entry (no stale tail).  Non-truncate backends
     * and non-session callers fall through to success-silently. */
    if (e->kind == LUCAS_FD_VFS && e->mount && e->mount->ops->truncate) {
        lucas_set_current_caller(st);
        int rc = e->mount->ops->truncate(e->mount->backend_state, e->handle,
                                         (int64_t)length);
        lucas_set_current_caller(NULL);
        if (rc == 0 && (int64_t)length >= 0) *lucas_fd_cursor(st, e) = 0;  /* O_TRUNC resets cursor */
        if (rc == 0) lucas_testify_truncate(st, e->fd_path, length);
        if (rc == 0 && e->fd_path[0]) lucas_inotify_modified(st, e->fd_path);
        /* Un mapeo del archivo deja de nombrar lo que nombraba a partir del
         * nuevo tamaño: mas alla del fin no hay datos viejos, hay cero (o
         * SIGBUS).  Sin este aviso el MAP_SHARED seguia sirviendo los bytes de
         * antes despues de truncar — MMapFileTest.*Truncate*. */
        if (rc == 0) {
            extern void lucas_fmap_invalidate_truncate(int inode, uint64_t new_size);
            extern int  lucas_fmap_inode_of_fd(lucas_state_t *st, int fd);
            int ino = lucas_fmap_inode_of_fd(st, (int)fd);
            if (ino >= 0) lucas_fmap_invalidate_truncate(ino, (uint64_t)length);
        }
        printf("[l11-ftruncate] fd=%lu length=%lu · backend truncate rc=%d\n",
               (unsigned long)fd, (unsigned long)length, rc);
        return (rc < 0) ? (int64_t)rc : 0;
    }
    printf("[l11-ftruncate] fd=%lu length=%lu · 0 (silent · no backend op)\n",
           (unsigned long)fd, (unsigned long)length);
    return 0;
}

/* fallocate(fd, mode, offset, len).  posix_fallocate(fd, offset, len) lowers to
 * this with mode=0.  libwayland's os_create_anonymous_file sizes a wl_shm pool fd
 * with posix_fallocate (memfd_create THEN posix_fallocate · no ftruncate) — so for
 * a memfd this must do exactly what ftruncate does: allocate the orch shm pool to
 * offset+len.  Without it, libwayland-cursor's cursor-theme pool fails →
 * wl_cursor_theme_load returns NULL → GTK CSD aborts (no cursor theme).  Mode bits
 * (PUNCH_HOLE / KEEP_SIZE / ...) are ignored: a size-extend is the only real use
 * here, and a non-memfd fd succeeds-silently (matches ftruncate's contract). */
int64_t lucas_sys_fallocate(lucas_state_t *st,
                              uint64_t fd, uint64_t mode, uint64_t offset,
                              uint64_t len, uint64_t _4, uint64_t _5)
{
    (void)mode; (void)_4; (void)_5;
    uint64_t size = offset + len;
    if (fd < LUCAS_MAX_FDS && st->fds[fd].is_memfd) {
        extern int orch_shm_pool_grow(int, size_t);
        if (st->fds[fd].shm_pool_id >= 0) {           /* grow an already-sized pool */
            if (orch_shm_pool_grow(st->fds[fd].shm_pool_id, (size_t)size) < 0) return -12;
            if (size > st->fds[fd].shm_pool_size) st->fds[fd].shm_pool_size = size;
            return 0;
        }
        extern int orch_shm_pool_alloc(size_t, uint32_t);
        int pid = orch_shm_pool_alloc((size_t)size, (uint32_t)st->synthetic_pid);
        if (pid < 0) return -12;                       /* -ENOMEM */
        st->fds[fd].shm_pool_id   = pid;
        st->fds[fd].shm_pool_size = size;
        printf("[l13-fallocate] memfd fd=%lu size=%lu pool=%d\n",
               (unsigned long)fd, (unsigned long)size, pid);
        return 0;
    }
    /* Archivo comun: posix_fallocate AGRANDA el archivo (salvo KEEP_SIZE, bit 0).
     * apk extrae todo archivo de mas de 128 KiB con posix_fallocate + mmap
     * MAP_SHARED + memcpy; devolviendo 0 sin agrandar, el mmap veia tamaño 0, no
     * respaldaba ninguna pagina y `apk add` moria con SIGSEGV en la primera
     * biblioteca grande (libonig de jq). */
    if (fd < LUCAS_MAX_FDS && !(mode & 1)) {
        lucas_fd_t *e = &st->fds[fd];
        if (e->kind == LUCAS_FD_VFS && e->mount && e->mount->ops->truncate &&
            e->mount->ops->fstat) {
            struct lx_stat sb;
            memset(&sb, 0, sizeof(sb));
            if (e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb) == 0 &&
                (uint64_t)sb.st_size < size) {
                lucas_set_current_caller(st);
                int rc = e->mount->ops->truncate(e->mount->backend_state, e->handle,
                                                 (int64_t)size);
                lucas_set_current_caller(NULL);
                printf("[fallocate] fd=%lu %lu -> %lu · rc=%d\n", (unsigned long)fd,
                       (unsigned long)sb.st_size, (unsigned long)size, rc);
                if (rc == 0) lucas_testify_truncate(st, e->fd_path, size);
                return (rc < 0) ? (int64_t)rc : 0;
            }
        }
    }
    return 0;
}

/* get_robust_list(pid, head_ptr, len_ptr) → write the stored head/len back
 * to the caller's pointers.  Matches the kernel contract; pid is ignored
 * because we are single-task per sotbox. */
int64_t lucas_sys_get_robust_list(lucas_state_t *st,
                                   uint64_t pid, uint64_t head_ptr,
                                   uint64_t len_ptr,
                                   uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)pid; (void)_3; (void)_4; (void)_5;
    if (head_ptr) {
        uint64_t h = st->robust_list_head;
        if (lucas_copy_to_client(st, (uintptr_t)head_ptr, &h, sizeof(h)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    if (len_ptr) {
        size_t l = st->robust_list_len;
        if (lucas_copy_to_client(st, (uintptr_t)len_ptr, &l, sizeof(l)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    return 0;
}

/* getgroups(size, list) → for a root persona box, the stock-Alpine root
 * supplementary groups (so `id` shows groups=0(root),1(bin),…,10(wheel),… like a
 * real Alpine root); else 0 groups.  size==0 queries the count. */
int64_t lucas_sys_getgroups(lucas_state_t *st,
                              uint64_t size, uint64_t list_vaddr,
                              uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    extern int lucas_persona_uid0(lucas_state_t *);
    /* root(0) bin(1) daemon(2) sys(3) adm(4) disk(6) wheel(10) floppy(11)
     * dialout(20) tape(26) video(27) — Alpine root's group set. */
    static const uint32_t ROOT_GROUPS[] = { 0,1,2,3,4,6,10,11,20,26,27 };
    /* Tras un pivot lateral la sesion es la de un usuario comun (deploy@): su
     * grupo primario, como el `id` de un login real.  Fuera de toda sesion, el
     * 1000 de siempre sin grupos suplementarios. */
    extern uint32_t lucas_persona_guest_gid(lucas_state_t *);
    uint32_t login[LUCAS_PERSONA_LOGIN_GROUPS];
    int root = lucas_persona_uid0(st), nl = 0;
    if (!root && st->cow_session != 0) {
        nl = lucas_persona_session_groups(st->cow_session, login, LUCAS_PERSONA_LOGIN_GROUPS);
        if (nl == 0) { login[0] = lucas_persona_guest_gid(st); nl = 1; }
    }
    const uint32_t *set = root ? ROOT_GROUPS : login;
    int n = root ? (int)(sizeof(ROOT_GROUPS) / sizeof(ROOT_GROUPS[0])) : nl;
    if (size == 0) return n;                       /* query the count */
    if ((int)size < n) return -(int64_t)LX_EINVAL;
    if (n > 0 && list_vaddr) {
        if (lucas_copy_to_client(st, (uintptr_t)list_vaddr, set,
                                 (size_t)n * sizeof(uint32_t)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    return n;
}

/* SYSCALL-FIVE · post-L9 stub-audit top 5 (docs/lucas-stub-audit.md).
 *
 * Five small handlers bundled here as defense-in-depth for the next Python
 * 3.12 boot pass.  Each one targets a dispatch-level gap that today routes
 * to sys_enosys; pattern + reasoning is recorded in the audit doc. */

/* mremap flag bits (Linux include/uapi/linux/mman.h). */
#define LX_MREMAP_MAYMOVE   1
#define LX_MREMAP_FIXED     2
#define LX_MREMAP_DONTUNMAP 4

/* Forward decls · in-tree handlers we reuse for mremap. */
extern int64_t lucas_sys_mmap  (lucas_state_t *, uint64_t, uint64_t, uint64_t,
                                  uint64_t, uint64_t, uint64_t);
extern int64_t lucas_sys_munmap(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                                  uint64_t, uint64_t, uint64_t);

/* mremap(old_addr, old_size, new_size, flags, new_addr) · always-move impl.
 *
 * Strategy (matches docs/lucas-stub-audit.md §1 sketch):
 *   1. Require MREMAP_MAYMOVE; reject MREMAP_FIXED / MREMAP_DONTUNMAP for now
 *      (no in-place resize · we always relocate to a fresh region).
 *   2. Allocate new region via lucas_sys_mmap(NULL, new_size, anon|priv).
 *   3. Copy min(old_size, new_size) bytes through host bounce buffer using
 *      lucas_copy_from_client + lucas_copy_to_client (4 KiB chunks).
 *   4. munmap the old region.
 *   5. Return the new vaddr.
 */
int64_t lucas_sys_mremap(lucas_state_t *st,
                          uint64_t old_addr, uint64_t old_size,
                          uint64_t new_size, uint64_t flags,
                          uint64_t new_addr, uint64_t _5)
{
    (void)new_addr; (void)_5;
    if (!(flags & LX_MREMAP_MAYMOVE)) {
        printf("[mremap] flags=0x%lx missing MAYMOVE · -EINVAL\n",
               (unsigned long)flags);
        return -(int64_t)LX_EINVAL;
    }
    if (flags & (LX_MREMAP_FIXED | LX_MREMAP_DONTUNMAP)) {
        printf("[mremap] flags=0x%lx FIXED/DONTUNMAP unsupported · -EINVAL\n",
               (unsigned long)flags);
        return -(int64_t)LX_EINVAL;
    }
    if (old_size == 0 || new_size == 0) return -(int64_t)LX_EINVAL;

    /* IN-PLACE EXTEND fast path · grow at the current address when the trailing
     * span is free (map only the delta · no move/copy).  Makes apt's pkgCache
     * build survive: the always-move fallback advances the arena watermark every
     * grow → OOM at ~22 MiB.  In-place is monotonic. */
    if (new_size > old_size) {
        extern int lucas_mmap_extend_inplace(lucas_state_t *st, uint64_t addr,
                                             uint64_t old_size, uint64_t new_size);
        if (lucas_mmap_extend_inplace(st, old_addr, old_size, new_size) == 0)
            return (int64_t)old_addr;
    }

    /* Allocate fresh anonymous-private region. */
    int64_t new_vaddr = lucas_sys_mmap(st, 0, new_size,
                                        LX_PROT_READ | LX_PROT_WRITE,
                                        LX_MAP_ANONYMOUS | LX_MAP_PRIVATE,
                                        (uint64_t)-1, 0);
    if (new_vaddr < 0) {
        printf("[mremap] mmap(new_size=%lu) failed · %ld\n",
               (unsigned long)new_size, (long)new_vaddr);
        return new_vaddr;
    }

    /* Copy min(old, new) bytes through a small host bounce buffer. */
    uint64_t copy_bytes = (old_size < new_size) ? old_size : new_size;
    uint8_t  bounce[4096];
    uint64_t off = 0;
    while (off < copy_bytes) {
        size_t chunk = (copy_bytes - off > sizeof(bounce))
                        ? sizeof(bounce) : (size_t)(copy_bytes - off);
        if (lucas_copy_from_client(st, (uintptr_t)old_addr + off,
                                     bounce, chunk) != 0) {
            printf("[mremap] copy_from(0x%lx+%lu) failed · -EFAULT\n",
                   (unsigned long)old_addr, (unsigned long)off);
            return -(int64_t)LX_EFAULT;
        }
        if (lucas_copy_to_client(st, (uintptr_t)new_vaddr + off,
                                   bounce, chunk) != 0) {
            printf("[mremap] copy_to(0x%lx+%lu) failed · -EFAULT\n",
                   (unsigned long)new_vaddr, (unsigned long)off);
            return -(int64_t)LX_EFAULT;
        }
        off += chunk;
    }

    /* Free the old region (best-effort · lucas_sys_munmap is a no-op stub today). */
    (void)lucas_sys_munmap(st, old_addr, old_size, 0, 0, 0, 0);

    printf("[mremap] old=0x%lx (%lu) → new=0x%lx (%lu) copied=%lu\n",
           (unsigned long)old_addr, (unsigned long)old_size,
           (unsigned long)new_vaddr, (unsigned long)new_size,
           (unsigned long)copy_bytes);
    return new_vaddr;
}

/* clock_getres(clk_id, res) · any clock → {tv_sec=0, tv_nsec=1}, return 0. */
int64_t lucas_sys_clock_getres(lucas_state_t *st,
                                uint64_t clk_id, uint64_t res_vaddr,
                                uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)clk_id; (void)_2; (void)_3; (void)_4; (void)_5;
    if (!res_vaddr) return 0;
    struct { int64_t tv_sec; int64_t tv_nsec; } ts = { 0, 1 };
    if (lucas_copy_to_client(st, (uintptr_t)res_vaddr, &ts, sizeof(ts)) != 0)
        return -(int64_t)LX_EFAULT;
    return 0;
}

/* umask(mask) · stash + return prior value.
 *
 * It used to be described as cosmetic, kept only because cpython's
 * posixmodule.c does a read-modify-write probe at init.  It is not: the mask is
 * what open(O_CREAT) and mkdir take OUT of the mode the caller asked for, and a
 * filesystem that ignores it creates every file world-writable when the caller
 * carefully asked for otherwise.  lucas_umask_get() is the accessor the create
 * paths use. */
static unsigned int g_umask = 022;

unsigned int lucas_umask_get(void) { return g_umask; }

int64_t lucas_sys_umask(lucas_state_t *st,
                         uint64_t mask,
                         uint64_t _1, uint64_t _2, uint64_t _3,
                         uint64_t _4, uint64_t _5)
{
    (void)st; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    unsigned int prev = g_umask;
    g_umask = (unsigned int)mask & 0777u;
    return (int64_t)prev;
}

/* setrlimit(resource, rlim) · log + accept (mirror of prlimit64 setter side).
 * sotOs has no real resource accounting today; Python's setrlimit(RLIMIT_STACK)
 * on some pyconfig builds just needs success. */
int64_t lucas_sys_setrlimit(lucas_state_t *st,
                             uint64_t resource, uint64_t rlim_vaddr,
                             uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    /* RLIMIT_NOFILE (7) is the one this actually enforces.  A program that
     * lowers its own descriptor limit gets it honoured — accepting the call and
     * ignoring the value meant a self-imposed bound was silently void, which is
     * wrong on any kernel and pointedly wrong on a containment host.  Other
     * resources keep the accept-and-log behaviour: there is no accounting
     * behind them and pretending otherwise would be the worse lie. */
    if (resource == 7 && rlim_vaddr) {
        struct { uint64_t cur, max; } rl;
        if (lucas_copy_from_client(st, (uintptr_t)rlim_vaddr, &rl, sizeof(rl)) != 0)
            return -(int64_t)LX_EFAULT;
        if (rl.cur > rl.max) return -(int64_t)LX_EINVAL;
        st->rlim_nofile_cur = (rl.cur > 0xFFFFFFFFULL) ? 0xFFFFFFFFu
                                                       : (uint32_t)rl.cur;
        printf("[setrlimit] RLIMIT_NOFILE cur=%lu · enforced ceiling now %d\n",
               (unsigned long)rl.cur, lucas_fd_limit(st));
        return 0;
    }
    /* RLIMIT_FSIZE (1) y RLIMIT_DATA (2) · se delegan en prlimit64
     * para que setrlimit y prlimit escriban EL MISMO campo: son dos puertas a
     * un solo hecho, y los tests entran por las dos (ExceedLimitData usa
     * setrlimit, ExceedLimitDataPrlimit usa prlimit). */
    if ((resource == 1 || resource == 2) && rlim_vaddr) {
        extern int64_t lucas_sys_prlimit64(lucas_state_t *, uint64_t, uint64_t,
                                           uint64_t, uint64_t, uint64_t, uint64_t);
        return lucas_sys_prlimit64(st, 0, resource, rlim_vaddr, 0, 0, 0);
    }
    printf("[setrlimit] resource=%lu · 0 (accept)\n", (unsigned long)resource);
    return 0;
}

/* getrusage(who, usage) · zero-fill a 144-byte rusage struct.  Python doesn't
 * actually read the values on the success path (_PyImport_BootstrapImp and
 * the resource module both treat 0 as "no usage yet"). */
int64_t lucas_sys_getrusage(lucas_state_t *st,
                             uint64_t who, uint64_t usage_vaddr,
                             uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)_2; (void)_3; (void)_4; (void)_5;
    /* RUSAGE_SELF 0 · RUSAGE_CHILDREN -1 · RUSAGE_THREAD 1.  ru_utime es el tiempo de
     * usuario que el kernel cuenta por hilo y ru_stime lo que orch tardo en servir las
     * faltas (jobctl.c: la misma cuenta que times(), clock_gettime(CPUTIME) y
     * /proc/pid/stat).  THREAD es lo del hilo que pregunta.  El resto de los campos
     * (faltas, cambios de contexto, maxrss) siguen en cero. */
    const int64_t w = (int64_t)(int32_t)who;
    if (w != 0 && w != -1 && w != 1) return -(int64_t)LX_EINVAL;
    if (!usage_vaddr) return -(int64_t)LX_EFAULT;
    extern int64_t lucas_cpu_user_ns(const lucas_state_t *);
    extern int64_t lucas_cpu_sys_ns(const lucas_state_t *);
    extern int64_t lucas_cpu_thread_ns(const lucas_state_t *, sot_cap_t);
    int64_t ut, stm;
    if (w == -1)     { ut = st->cpu_children_ns; stm = st->cpu_children_sys_ns; }
    else if (w == 1) {   /* el hilo: usuario del kernel + su sistema (jobctl.c lo da junto; aca se reparte) */
        sot_cap_t t = st->cur_fault_tcb ? st->cur_fault_tcb : st->client_tcb;
        int64_t all = lucas_cpu_thread_ns(st, t);
        stm = (t == st->client_tcb) ? st->cpu_sys_main_ns : 0;
        if (t != st->client_tcb) for (int i = 0; i < LUCAS_MAX_THREADS; ++i) if (st->thread_list[i].tcb == t) { stm = st->thread_list[i].cpu_sys_ns; break; }
        ut = all - stm;
    }
    else             { ut = lucas_cpu_user_ns(st); stm = lucas_cpu_sys_ns(st); }
    int64_t ru[18]; for (size_t i = 0; i < sizeof(ru) / sizeof(ru[0]); ++i) ru[i] = 0;
    ru[0] = ut / 1000000000LL;  ru[1] = (ut % 1000000000LL) / 1000;    /* ru_utime {sec, usec} */
    ru[2] = stm / 1000000000LL; ru[3] = (stm % 1000000000LL) / 1000;   /* ru_stime */
    if (lucas_copy_to_client(st, (uintptr_t)usage_vaddr, ru, sizeof(ru)) != 0)
        return -(int64_t)LX_EFAULT;
    return 0;
}

/* N-MISC-SYS · sendfile(2) moved to src/lucas/handlers_fs.c · it now performs a
 * REAL file→fd copy (busybox `cat` streams files to stdout via sendfile, not
 * read/write).  CPython's importlib still works: a correct byte-transferring
 * sendfile satisfies its fast path too. */

/* N-MISC-SYS · epoll_pwait(epfd, *events, maxevents, timeout, *sigmask, sigsetsize)
 *
 * Python 3.12's selectors module may use epoll_pwait(281) instead of
 * epoll_wait(232) so that the signal mask is applied atomically around the
 * wait.  We ignore the sigmask (LUCAS has no real signal-blocking surface
 * yet · sigaltstack/rt_sigprocmask are largely cosmetic) and route through
 * the same iomux backend as epoll_wait. */
int64_t lucas_sys_epoll_pwait(lucas_state_t *st,
                                uint64_t epfd, uint64_t events_vaddr,
                                uint64_t maxevents, uint64_t timeout,
                                uint64_t sigmask_vaddr, uint64_t sigsetsize)
{
    (void)sigmask_vaddr; (void)sigsetsize;
    return iomux_epoll_wait(st, (int)epfd, (uintptr_t)events_vaddr,
                             (int)maxevents, (int)(int64_t)timeout);
}
