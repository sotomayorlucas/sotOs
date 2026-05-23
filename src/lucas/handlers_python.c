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
                printf("[futex] WAIT pid=%d addr=0x%lx expected=%u got=%u · -EAGAIN\n",
                       st->fake_pid, (unsigned long)addr,
                       (unsigned)val, (unsigned)current);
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
            printf("[futex] WAKE pid=%d addr=0x%lx n_req=%u woken=%d\n",
                   st->fake_pid, (unsigned long)addr, (unsigned)val, n);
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

/* statfs(path, buf) → -ENOSYS · Python importlib degrades gracefully. */
int64_t lucas_sys_statfs(lucas_state_t *st,
                          uint64_t path_vaddr, uint64_t buf_vaddr,
                          uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)path_vaddr; (void)buf_vaddr;
    (void)_2; (void)_3; (void)_4; (void)_5;
    return -(int64_t)LX_ENOSYS;
}

/* fstatfs(fd, buf) → -ENOSYS · same rationale as statfs. */
int64_t lucas_sys_fstatfs(lucas_state_t *st,
                           uint64_t fd, uint64_t buf_vaddr,
                           uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)fd; (void)buf_vaddr;
    (void)_2; (void)_3; (void)_4; (void)_5;
    return -(int64_t)LX_ENOSYS;
}

/* eventfd2(initval, flags) → fake fd 101. */
int64_t lucas_sys_eventfd2(lucas_state_t *st,
                             uint64_t initval, uint64_t flags,
                             uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)initval; (void)flags;
    (void)_2; (void)_3; (void)_4; (void)_5;
    printf("[l11-eventfd2] initval=%lu flags=0x%lx · fake fd=101 (stub)\n",
           (unsigned long)initval, (unsigned long)flags);
    return 101;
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

/* madvise(addr, len, advice) → 0 · PyMalloc arena trim is non-fatal. */
int64_t lucas_sys_madvise(lucas_state_t *st,
                           uint64_t addr, uint64_t len, uint64_t advice,
                           uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)addr; (void)len; (void)advice;
    (void)_3; (void)_4; (void)_5;
    return 0;
}

/* ftruncate(fd, length) → 0 · tempfile module. */
int64_t lucas_sys_ftruncate(lucas_state_t *st,
                              uint64_t fd, uint64_t length,
                              uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)fd; (void)length;
    (void)_2; (void)_3; (void)_4; (void)_5;
    return 0;
}

/* get_robust_list(pid, head_ptr, len_ptr) → 0 · musl thread init. */
int64_t lucas_sys_get_robust_list(lucas_state_t *st,
                                   uint64_t pid, uint64_t head_ptr,
                                   uint64_t len_ptr,
                                   uint64_t _3, uint64_t _4, uint64_t _5)
{
    (void)st; (void)pid; (void)head_ptr; (void)len_ptr;
    (void)_3; (void)_4; (void)_5;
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
