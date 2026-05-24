/*
 * sotOs · LUCAS · L11-α-2 · syscall stubs for Python compatibility.
 *
 * Minimal implementations that return "harmless" values:
 *   - futex: per-op dispatch with value check (L11-α-2).
 *   - epoll_create1: fake fd 100
 *   - epoll_ctl: 0 (success)
 *   - epoll_wait: 0 (timeout immediately · no events)
 *   - statfs / fstatfs: -ENOSYS (Python importlib degrades gracefully)
 *   - eventfd2: fake fd 101
 *   - getcpu: zeros out cpu+node ptrs, returns 0
 *   - madvise: 0 (PyMalloc arena trim · non-fatal)
 *   - ftruncate: 0 (tempfile module)
 *   - get_robust_list: 0 (musl thread init)
 *   - getgroups: 0 groups (Python os module)
 *
 * L11-β will replace these with real implementations.  Phase L11-δ needs
 * real futex for threading; epoll/eventfd for asyncio.
 */
#include "state.h"
#include <lucas/syscalls.h>
#include <lucas/linux_abi.h>
#include <stdint.h>
#include <stdio.h>

/* Declared in handlers_proc.c (same compilation unit group). */
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *host_buf, size_t len);

/* Linux futex op codes (masking FUTEX_PRIVATE_FLAG=128). */
#define FUTEX_WAIT         0
#define FUTEX_WAKE         1
#define FUTEX_REQUEUE      3
#define FUTEX_CMP_REQUEUE  4
#define FUTEX_WAKE_OP      5
#define FUTEX_WAIT_BITSET  9
#define FUTEX_WAKE_BITSET  10
#define FUTEX_PRIVATE_FLAG 128
#define FUTEX_CLOCK_REALTIME 256

extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                    void *buf, size_t size);

int64_t lucas_sys_futex(lucas_state_t *st, uint64_t addr, uint64_t op,
                         uint64_t val, uint64_t timeout, uint64_t addr2,
                         uint64_t val3) {
    (void)timeout; (void)addr2; (void)val3;

    /* threading.c helpers (file-scope forward-decls would normally live at
     * the top of this TU, but U2 may only modify the body of this function ·
     * extern declarations inside a function body are valid C11). */
    extern int lucas_futex_enqueue(lucas_state_t *, uint64_t, seL4_CPtr, int);
    extern int lucas_futex_wake   (lucas_state_t *, uint64_t, int);

    /* Strip the PRIVATE + CLOCK flags · keep the bare op. */
    uint64_t bare_op = op & ~(uint64_t)(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);

    switch (bare_op) {
        case FUTEX_WAIT:
        case FUTEX_WAIT_BITSET: {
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
                           st->fake_pid, (unsigned long)addr,
                           (unsigned)val, (unsigned)current,
                           wait_eagain_throttle);
                }
                return -(int64_t)11;  /* -EAGAIN/-EWOULDBLOCK */
            }
            /* Block · SaveCaller + enqueue on the futex waiter queue.
             * A later FUTEX_WAKE on this addr will seL4_Send to the saved
             * cap; the orch fault loop honours LUCAS_WAIT4_DEFERRED to
             * suppress its own reply. */
            seL4_CPtr cslot;
            int err = vka_cspace_alloc(st->vka, &cslot);
            if (err) {
                printf("[futex] vka_cspace_alloc failed err=%d · -EAGAIN\n", err);
                return -(int64_t)11;
            }
            cspacepath_t cpath;
            vka_cspace_make_path(st->vka, cslot, &cpath);
            err = seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth);
            if (err) {
                printf("[futex] SaveCaller failed err=%d · -EAGAIN\n", err);
                vka_cspace_free(st->vka, cslot);
                return -(int64_t)11;
            }
            if (lucas_futex_enqueue(st, addr, cslot, st->slot_index) != 0) {
                printf("[futex] waiter queue full · -EAGAIN\n");
                vka_cspace_free(st->vka, cslot);
                return -(int64_t)11;
            }
            st->state             = SOTBOX_STATE_WAITING_FOR_FUTEX;
            st->waiting_reply_cap = cslot;
            printf("[futex] WAIT pid=%d addr=0x%lx val=%u · PARKED (cslot=%lu)\n",
                   st->fake_pid, (unsigned long)addr, (unsigned)val,
                   (unsigned long)cslot);
            return LUCAS_WAIT4_DEFERRED;
        }

        case FUTEX_WAKE:
        case FUTEX_WAKE_BITSET: {
            /* Walk the futex waiter queue · wake up to `val` matchers. */
            int n = lucas_futex_wake(st, addr, (int)val);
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
                       st->fake_pid, (unsigned long)addr,
                       (unsigned)val, n);
            } else {
                static unsigned long wake_vacant_throttle = 0;
                ++wake_vacant_throttle;
                if (wake_vacant_throttle <= 5 ||
                    (wake_vacant_throttle & 0xFFFUL) == 0) {
                    printf("[futex] WAKE pid=%d addr=0x%lx n_req=%u woken=0 (vacant #%lu)\n",
                           st->fake_pid, (unsigned long)addr,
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
                /* L7 · if the slot has been recycled (different fake_pid),
                 * reset the streak so we don't inherit pthread_test's
                 * residual count when Python lands on the same slot. */
                if (vacant_streak[slot].owner_pid != st->fake_pid) {
                    vacant_streak[slot].owner_pid = st->fake_pid;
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
                    seL4_TCB_Suspend(st->client_tcb);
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

        case FUTEX_REQUEUE:
        case FUTEX_CMP_REQUEUE: {
            printf("[futex] REQUEUE pid=%d addr=0x%lx · returning 0 (no actual move)\n",
                   st->fake_pid, (unsigned long)addr);
            return 0;
        }

        case FUTEX_WAKE_OP: {
            printf("[futex] WAKE_OP pid=%d addr=0x%lx · returning 0\n",
                   st->fake_pid, (unsigned long)addr);
            return 0;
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

/* Linux statfs64 layout (x86_64).  We define it locally to avoid editing
 * linux_abi.h or adding new top-of-file includes (per worker constraints). */
struct lx_statfs64 {
    uint64_t f_type;
    uint64_t f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    uint64_t f_fsid[2];
    uint64_t f_namelen;
    uint64_t f_frsize;
    uint64_t f_flags;
    uint64_t f_spare[4];
};

/* statfs(path, buf) → plausible TMPFS stats.  Python importlib (and many
 * Python module-load paths) call statfs("/") to compute cache sizing; we
 * return harmless tmpfs-shaped numbers so the caller proceeds. */
int64_t lucas_sys_statfs(lucas_state_t *st,
                          uint64_t path_vaddr, uint64_t buf_vaddr,
                          uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)path_vaddr; (void)_2; (void)_3; (void)_4; (void)_5;
    if (!buf_vaddr) return -(int64_t)LX_EFAULT;
    struct lx_statfs64 out;
    /* Zero everything (including f_fsid / f_spare) to keep semantics stable. */
    for (size_t i = 0; i < sizeof(out); ++i) ((uint8_t *)&out)[i] = 0;
    out.f_type    = 0x01021994ULL;   /* TMPFS_MAGIC */
    out.f_bsize   = 4096;
    out.f_blocks  = 1048576;
    out.f_bfree   = 1000000;
    out.f_bavail  = 1000000;
    out.f_files   = 65536;
    out.f_ffree   = 60000;
    out.f_namelen = 255;
    out.f_frsize  = 4096;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, &out, sizeof(out)) != 0)
        return -(int64_t)LX_EFAULT;
    return 0;
}

/* fstatfs(fd, buf) → delegate to statfs("/") · the fd's mount-point lookup
 * is not yet wired through, but tmpfs-shaped numbers are still valid. */
int64_t lucas_sys_fstatfs(lucas_state_t *st,
                           uint64_t fd, uint64_t buf_vaddr,
                           uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)fd;
    return lucas_sys_statfs(st, 0, buf_vaddr, _2, _3, _4, _5);
}

/* eventfd2(initval, flags) → allocate a real LUCAS fd slot and store the
 * 64-bit counter in state.eventfd_counters[].  Read/write hookup into the
 * fs handlers is deferred (those live outside this worker's scope); for
 * now the fd lives in the table so close()/poll() see it as valid. */
int64_t lucas_sys_eventfd2(lucas_state_t *st,
                             uint64_t initval, uint64_t flags,
                             uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)flags; (void)_2; (void)_3; (void)_4; (void)_5;
    /* Find the lowest free fd slot >= 3 (0/1/2 are stdio). */
    int fd = -1;
    for (int i = 3; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) {
            fd = i;
            break;
        }
    }
    if (fd < 0) return -(int64_t)24;  /* -EMFILE */

    /* Cap n_eventfds to the counter array size (LUCAS_MAX_FDS / 2 = 8).
     * If we ran out of counter slots, fall back to a "best-effort" fd
     * with no persistent counter (matches the old behaviour). */
    int slot = st->n_eventfds;
    if (slot >= (int)(sizeof(st->eventfd_counters) /
                       sizeof(st->eventfd_counters[0]))) {
        printf("[l11-eventfd2] no counter slot · returning fd=%d w/o counter\n", fd);
    } else {
        st->eventfd_counters[slot] = initval;
        st->n_eventfds = slot + 1;
    }

    /* Park the fd in the table as a VFS-kind with NULL mount: the close()
     * path treats NULL-mount VFS fds as a no-op release.  This keeps the
     * fd visible to close() without requiring a new LUCAS_FD_* enum. */
    st->fds[fd].kind   = LUCAS_FD_VFS;
    st->fds[fd].mount  = NULL;
    st->fds[fd].handle = NULL;
    st->fds[fd].cursor = 0;
    st->fds[fd].flags  = (int)flags;
    st->fds[fd].is_std = false;
    st->fds[fd].pipe   = NULL;
    printf("[l11-eventfd2] initval=%lu flags=0x%lx · fd=%d counter_slot=%d\n",
           (unsigned long)initval, (unsigned long)flags, fd, slot);
    return (int64_t)fd;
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
    (void)st; (void)_3; (void)_4; (void)_5;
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
    (void)length; (void)_2; (void)_3; (void)_4; (void)_5;
    if (fd >= LUCAS_MAX_FDS) {
        /* Out-of-range fd · still return 0 to keep Python tempfile happy;
         * a hard EBADF here breaks shutil/tempfile cleanup paths. */
        printf("[l11-ftruncate] fd=%lu (out-of-range) · 0 (silent)\n",
               (unsigned long)fd);
        return 0;
    }
    lucas_fd_t *e = &st->fds[fd];
    /* vfs_ops_t has no truncate hook today; when one is added, route to
     * it here.  Until then, success-silently is the contract. */
    (void)e;
    printf("[l11-ftruncate] fd=%lu length=%lu · 0 (silent · no backend op)\n",
           (unsigned long)fd, (unsigned long)length);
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

/* getgroups(size, list) → 0 groups (process is in no supplementary groups). */
int64_t lucas_sys_getgroups(lucas_state_t *st,
                              uint64_t size, uint64_t list_vaddr,
                              uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)size; (void)list_vaddr;
    (void)_2; (void)_3; (void)_4; (void)_5;
    return 0;
}
