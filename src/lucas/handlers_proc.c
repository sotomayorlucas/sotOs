/*
 * sotOs · LUCAS · proc handlers · exit, exit_group, and (in later tasks)
 * getpid, sched_yield, uname, arch_prctl.
 *
 * L1 scope. Other procs go into L2+.
 */

#include "handlers.h"
#include "state.h"
#include "antidos.h"        /* P2b · SOTBOX_FORK_QUOTA + lucas_antidos_freeze */
#include <lucas/linux_abi.h>
#include <lucas/syscalls.h>
#include <lucas/fs_trace.h>
#include <lucas/procd_view.h>
#include <procd/functor.h>
#include <sotos/random.h>
#include <sotos/pidrand.h>   /* C2 #10 · deterministic display_pid (ASLR-independent) */
#include <stdbool.h>

#include <sel4/sel4.h>
#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <vka/capops.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);

/* L3b-T2: declared in include/orch/sotbox.h but also forward-declared here
 * so handlers_proc.c (part of the lucas static lib) can call them. */
extern void sotbox_record_exit(int pid, int exit_code);
extern int  sotbox_try_wakeup_waiter(int exited_pid, int exit_code);
extern lucas_state_t *sotbox_get_slot(int idx);

/* Forward declarations for functions defined in handlers_fs.c (used by dup stub). */
int64_t lucas_sys_dup2(lucas_state_t *st, uint64_t oldfd, uint64_t newfd,
                        uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5);

/* Forward declaration (defined in handlers_fs.c). */
void lucas_close_all_fds(lucas_state_t *st);

/* Forward declaration (defined in threading.c).  Suspends all child TCBs
 * created via clone(CLONE_VM|CLONE_THREAD) so they don't outlive the
 * parent sotBox.  Critical for slot recycling: without this, leftover
 * child TCBs keep issuing syscalls via the shared badged fault EP, and
 * those land in whatever new sotBox is later allocated to the same slot
 * (L7 investigated this as the futex WAKE-storm contaminating Python's
 * slot after pthread_test exits). */
extern void lucas_threads_suspend_all(lucas_state_t *st);

int64_t lucas_sys_exit_group(lucas_state_t *st, uint64_t code,
                              uint64_t _a1, uint64_t _a2, uint64_t _a3,
                              uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* C2 #3 (v2) · flush any buffered partial guest stdout line (a program that
     * exits without a trailing newline) before the system trace below. */
    extern void lucas_guest_line_flush(lucas_state_t *st);
    lucas_guest_line_flush(st);
    printf("[lucas] lucas_sys_exit_group(%lu) · client terminating\n",
           (unsigned long)code);

    /* Close all file descriptors: releases pipe refcounts and unblocks
     * any process waiting for EOF on the read end of a pipe we hold. */
    lucas_close_all_fds(st);

    /* M2-bug-5 · suspend any pthread child TCBs BEFORE the parent's TCB
     * is suspended.  Without this, the children outlive the parent and
     * keep issuing syscalls under the parent's badge, contaminating the
     * next sotBox that takes this slot (pthread_test → Python WAKE
     * storm on 0x402030 documented in L7).  This is a no-op when
     * n_threads == 0 (the common single-threaded L1 path). */
    lucas_threads_suspend_all(st);

    /* OBSD-ε OMALLOC · junk on free · the sotBox is about to be released
     * (st->exited = 1 below).  Zero all sotbox-local tracking tables AFTER
     * the close-fds + suspend-threads cleanup above so the next user of
     * this slot cannot observe stale tracking metadata from the exiting
     * client.  Defense-in-depth: orch's bootstrap path already memsets
     * the whole struct on spawn, but a future change that reuses a slot
     * without re-bootstrapping would otherwise expose residual state.
     * Each block targets a distinct sotbox-local tracking table; we do
     * NOT touch the slot's seL4 caps or the exit bookkeeping below. */
    memset(st->signal_handlers,  0, sizeof(st->signal_handlers));
    memset(st->signal_flags,     0, sizeof(st->signal_flags));
    memset(st->signal_restorers, 0, sizeof(st->signal_restorers));
    memset(st->signal_sa_mask,   0, sizeof(st->signal_sa_mask));
    memset(st->pending_signals,  0, sizeof(st->pending_signals));
    st->n_pending           = 0;
    st->signal_mask         = 0;
    st->sigaltstack_sp      = 0;
    st->sigaltstack_size    = 0;
    st->in_signal_handler   = 0;
    memset(st->futex_waiters, 0, sizeof(st->futex_waiters));
    st->n_futex_waiters     = 0;
    memset(st->epoll_table,    0, sizeof(st->epoll_table));
    st->n_epoll_instances   = 0;
    st->epoll_wait_slot     = -1;
    memset(st->eventfd_counters, 0, sizeof(st->eventfd_counters));
    st->n_eventfds          = 0;
    st->clear_child_tid     = 0;
    st->robust_list_head    = 0;
    st->robust_list_len     = 0;
    st->rseq_addr           = 0;
    st->rseq_registered     = 0;

    st->exited    = 1;
    st->exit_code = (int)code;
    seL4_TCB_Suspend(st->client_tcb);

    /* L3b-T2: wake any parent blocked in wait4 via SaveCaller.
     * We call try_wakeup_waiter NOW (before returning to orch_fault_loop)
     * so the parent is unblocked while this handler is still on the call
     * stack.  sotbox_record_exit is called by orch_fault_loop after we
     * return (result==1 path); we do NOT call it here to avoid a double
     * entry in the zombie table for the normal exit path. */
    sotbox_try_wakeup_waiter(st->fake_pid, st->exit_code);

    /* PR 6/7 · shadow-announce the exit to procd so procd's view of the
     * proc_t flips to ZOMBIE and a PROC_EXITED + SIGCHLD event lands on
     * the ring for subscribers.  Lucas's authoritative SaveCaller path
     * stays in charge of unblocking blocked wait4 callers · procd's
     * polling wait does NOT replace it (blocking wait moves to procd
     * once reply-cap saving lands · a future PR).  PR 7 dropped the
     * PROCD_TAKEOVER_SPAWN gate · the announce is now unconditional.
     *
     * caller_slot is the procd-side slot cached on lucas_state_t at
     * spawn/fork announce time.  0 means "not announced" (announce
     * failed) · we skip the call to avoid handing procd the reserved
     * "no parent" slot 0. */
    if (st->procd_slot != 0) {
        extern int orch_procd_exit(uint32_t caller_slot, int32_t exit_status);
        int pd_rc = orch_procd_exit(st->procd_slot, (int32_t)code);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_EXIT announce failed rc=%d (slot=%u)\n",
                   pd_rc, st->procd_slot);
        }
    }

    /* Return value irrelevant · client is gone. */
    return 0;
}

int64_t lucas_sys_exit(lucas_state_t *st, uint64_t code,
                       uint64_t a1, uint64_t a2, uint64_t a3,
                       uint64_t a4, uint64_t a5) {
    /* exit() and exit_group() are equivalent for single-threaded L1. */
    return lucas_sys_exit_group(st, code, a1, a2, a3, a4, a5);
}

int64_t lucas_sys_arch_prctl(lucas_state_t *st, uint64_t code, uint64_t addr,
                              uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    switch (code) {
        case LX_ARCH_SET_FS: {
            /* seL4 x86_64 provides seL4_TCB_SetTLSBase to set the FS base. */
            int err = seL4_TCB_SetTLSBase(st->client_tcb, addr);
            if (err) {
                printf("[lucas] arch_prctl SET_FS: TCB_SetTLSBase failed (%d)\n", err);
                return -(int64_t)LX_EINVAL;
            }
            printf("[lucas] arch_prctl SET_FS · base=0x%lx\n", (unsigned long)addr);
            return 0;
        }
        case LX_ARCH_GET_FS:
        case LX_ARCH_SET_GS:
        case LX_ARCH_GET_GS:
        default:
            return -(int64_t)LX_EINVAL;
    }
}

int64_t lucas_sys_uname(lucas_state_t *st, uint64_t buf_vaddr,
                        uint64_t _a1, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    struct lx_utsname utsname;
    memset(&utsname, 0, sizeof(utsname));
    strcpy(utsname.sysname,  "Linux");
    /* Fidelity · the nodename MUST match the honey /etc/hostname an attacker can
     * `cat`, else `uname -n` vs `cat /etc/hostname` is a tell. Tier-2 honey boxes
     * report the planted production hostname; others keep the generic name. */
    strcpy(utsname.nodename, (st->tier >= 2) ? "prod-db-01" : "linux-host");
    /* L0.1 · persona coherence (Ubuntu 22.04.3 LTS / kernel 5.15.0-72-generic).
     * uname MUST agree byte-for-byte with /proc/version, /proc/sys/kernel/osrelease
     * (backends_proc.c) and /etc/os-release (backends_static.c) — an attacker
     * cross-checks `uname -r` against /proc/sys/kernel/osrelease, and `uname -v`
     * against the build string in /proc/version. */
    strcpy(utsname.release,  "5.15.0-72-generic");
    strcpy(utsname.version,  "#79-Ubuntu SMP Mon May 1 12:00:00 UTC 2023");
    strcpy(utsname.machine,  "x86_64");
    /* domainname stays empty (memset above) */

    /* Copy the struct into the client's vspace at buf_vaddr. Same
     * mechanism handlers_fs.c uses for reading: temporarily map the
     * frame backing buf_vaddr into our vspace and memcpy. T13 used
     * sel4utils_dup_and_map (via vspace_get_cap) since
     * sel4utils_copy_data_to_vspace doesn't exist in our seL4_libs.
     *
     * Implement an inline copy following the same pattern as
     * handlers_fs.c. Since utsname is small (< 4KB), it fits in a
     * single frame in practice. */

    const size_t to_copy = sizeof(utsname);
    const uint8_t *src = (const uint8_t *)&utsname;
    size_t copied = 0;

    while (copied < to_copy) {
        uintptr_t client_addr = buf_vaddr + copied;
        uintptr_t page_base = client_addr & ~0xFFFUL;
        size_t offset_in_page = client_addr - page_base;
        size_t chunk = 0x1000 - offset_in_page;
        if (chunk > (to_copy - copied)) chunk = to_copy - copied;

        seL4_CPtr frame_cap = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame_cap) {
            printf("[lucas] uname: no frame at client vaddr 0x%lx\n",
                   (unsigned long)page_base);
            return -(int64_t)LX_EFAULT;
        }

        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame_cap, seL4_PageBits);
        if (!local) {
            printf("[lucas] uname: dup_and_map failed\n");
            return -(int64_t)LX_EFAULT;
        }

        memcpy((uint8_t *)local + offset_in_page, src + copied, chunk);
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);

        copied += chunk;
    }

    printf("[lucas] uname · returned Linux 5.15.0-72-generic / x86_64\n");
    return 0;
}

/* OBSD-ζ PID-DISPLAY-RANDOM · getpid/gettid return a per-sotbox random
 * uint32_t (anti-fingerprinting); internal LUCAS state still indexes by
 * the sequential fake_pid. */
int64_t lucas_sys_getpid(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->display_pid == 0) st->display_pid = sotos_pid_display((uint32_t)st->fake_pid); /* C2 #10 */
    return (int64_t)st->display_pid;
}

/* L11-α-4 · gettid stub.  LUCAS has no real threading yet (α-4 will share
 * vspace between TCBs), so a single-threaded process has tid == pid.
 * OBSD-ζ · return the randomized display_pid for anti-fingerprinting. */
int64_t lucas_sys_gettid(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->display_pid == 0) st->display_pid = sotos_pid_display((uint32_t)st->fake_pid); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_sched_yield(lucas_state_t *st, uint64_t _a0, uint64_t _a1,
                               uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    seL4_Yield();
    return 0;
}

/* Defined below · TIOCGPGRP must mirror its value (see the case). */
int64_t lucas_sys_getpgrp(lucas_state_t *st, uint64_t, uint64_t, uint64_t,
                          uint64_t, uint64_t, uint64_t);

int64_t lucas_sys_ioctl(lucas_state_t *st, uint64_t fd, uint64_t request,
                         uint64_t arg, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;

    /* Doom Phase 1a · fbdev ioctls on a /dev/fb0 fd → early dispatch. */
    if (fd < LUCAS_MAX_FDS && st->fds[fd].kind == LUCAS_FD_FB) {
        extern int64_t lucas_fb_ioctl(lucas_state_t*, uint64_t, uint64_t);
        return lucas_fb_ioctl(st, request, arg);
    }

    /* For tty-related ioctls, check whether the fd is actually a terminal.
     * Pipe ends are NOT terminals; return ENOTTY so apps (ls, grep, …) detect
     * they are writing/reading from a pipe and avoid colour/column formatting. */
    bool fd_is_tty = false;
    if (fd < LUCAS_MAX_FDS) {
        lucas_fd_kind_t k = st->fds[fd].kind;
        /* STDIO fds (kind==STDIO or is_std && kind==INVALID) are ttys.
         * Pipe fds are not ttys. */
        fd_is_tty = (k == LUCAS_FD_STDIO) ||
                    (k == LUCAS_FD_INVALID && st->fds[fd].is_std);
    }

    switch (request) {
        case LX_TCGETS: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            struct lx_termios t;
            memset(&t, 0, sizeof(t));
            t.c_iflag = 0x4500;
            t.c_oflag = 0x5;
            t.c_cflag = 0xbf;
            t.c_lflag = 0x8a3b;
            if (lucas_copy_to_client(st, arg, &t, sizeof(t)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TCSETS:
        case LX_TCSETSW:
        case LX_TCSETSF: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            /* No-op · just claim success. Real implementations would
             * configure the terminal · L4+ sotShell handles for real. */
            return 0;
        }
        case LX_TIOCGWINSZ: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            struct lx_winsize ws = { .ws_row = 24, .ws_col = 80,
                                      .ws_xpixel = 0, .ws_ypixel = 0 };
            if (lucas_copy_to_client(st, arg, &ws, sizeof(ws)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TIOCGPGRP: {
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            /* MUST return the SAME value as getpgrp() — busybox ash's
             * setjobctl spins `while (tcgetpgrp(tty) != getpgrp()) killpg(SIGTTIN)`
             * to become the foreground pgrp.  Returning fake_pid here while
             * getpgrp() returns display_pid (anti-fingerprint) made the two
             * never match → an infinite job-control loop that hung the
             * interactive shell before it ever printed a prompt.  Reuse the
             * exact getpgrp path so they always agree. */
            int64_t pg = lucas_sys_getpgrp(st, 0, 0, 0, 0, 0, 0);
            int32_t pgrp = (int32_t)(pg < 0 ? st->fake_pid : pg);
            if (lucas_copy_to_client(st, arg, &pgrp, sizeof(pgrp)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_TIOCSPGRP:
            if (!fd_is_tty) return -(int64_t)25;  /* -ENOTTY */
            /* Just accept the new pgrp · no-op. */
            return 0;
        case LX_FIONREAD: {
            uint32_t avail = 0;
            if (lucas_copy_to_client(st, arg, &avail, sizeof(avail)) != 0)
                return -(int64_t)LX_EFAULT;
            return 0;
        }
        case LX_FIONBIO: {
            /* N-MISC-SYS · FIONBIO(*int) toggles non-blocking mode on the
             * fd.  Mirror the per-fd flag that fcntl(F_SETFL, O_NONBLOCK)
             * already manipulates so that Python's socket / selectors
             * paths see consistent state regardless of which ABI surface
             * they use.  Linux value: O_NONBLOCK == 04000 (octal). */
            #define LX_O_NONBLOCK_LOCAL 04000
            if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
            lucas_fd_t *e = &st->fds[fd];
            if (e->kind == LUCAS_FD_INVALID && !e->is_std)
                return -(int64_t)LX_EBADF;
            if (arg == 0) return -(int64_t)LX_EFAULT;
            uint32_t on = 0;
            if (lucas_copy_from_client(st, (uintptr_t)arg,
                                         &on, sizeof(on)) != 0)
                return -(int64_t)LX_EFAULT;
            if (on)
                e->flags |= LX_O_NONBLOCK_LOCAL;
            else
                e->flags &= ~LX_O_NONBLOCK_LOCAL;
            return 0;
        }
        default:
            return -(int64_t)25;  /* -ENOTTY */
    }
}

int64_t lucas_sys_rt_sigaction(lucas_state_t *st, uint64_t sig, uint64_t act,
                                uint64_t oact, uint64_t sigsetsize,
                                uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    /* Defined in signals.c · function-local extern keeps the include out
     * of file scope per worker-brief constraints. */
    extern int64_t lucas_signals_rt_sigaction(lucas_state_t *st, int sig,
                                               uint64_t act_uptr,
                                               uint64_t oact_uptr,
                                               size_t sigsetsize);
    return lucas_signals_rt_sigaction(st, (int)sig, act, oact,
                                       (size_t)sigsetsize);
}

int64_t lucas_sys_rt_sigprocmask(lucas_state_t *st, uint64_t how, uint64_t set,
                                  uint64_t oset, uint64_t sigsetsize,
                                  uint64_t _a4, uint64_t _a5) {
    (void)_a4; (void)_a5;
    extern int64_t lucas_signals_rt_sigprocmask(lucas_state_t *st, int how,
                                                 uint64_t set_uptr,
                                                 uint64_t oset_uptr,
                                                 size_t sigsetsize);
    return lucas_signals_rt_sigprocmask(st, (int)how, set, oset,
                                         (size_t)sigsetsize);
}

int64_t lucas_sys_sigaltstack(lucas_state_t *st, uint64_t ss, uint64_t oss,
                               uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    extern int64_t lucas_signals_sigaltstack(lucas_state_t *st,
                                              uint64_t ss_uptr,
                                              uint64_t oss_uptr);
    return lucas_signals_sigaltstack(st, ss, oss);
}

int64_t lucas_sys_set_tid_address(lucas_state_t *st, uint64_t tidptr,
                                   uint64_t _a1, uint64_t _a2, uint64_t _a3,
                                   uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* POST-L9-BUDGET diagnostic: count invocations so we can disambiguate
     * a true spin-loop (many calls, growing counter, no FS progress) from
     * a slow-init/silent hang (single call, then no further activity).
     * The static counter is per-process · which is exactly the scope we
     * want for the per-thread set_tid_address ABI.  No-op when
     * CONFIG_LUCAS_FS_TRACE is undefined. */
    static unsigned int set_tid_calls = 0;
    set_tid_calls++;
    /* L8-set_tid · Linux semantics: store tidptr in TCB.clear_child_tid
     * and return the calling thread's TID.  The handler has no other
     * side effects · Python's musl __init_tp uses the return value to
     * populate `td->tid` and continues the init path on a positive int.
     * Returning fake_pid (always >= 1) keeps that invariant intact. */
    if (st->fake_pid == 0) st->fake_pid = 1;
    st->clear_child_tid = tidptr;
    int64_t ret = (int64_t)st->fake_pid;
    LUCAS_FS_TRACE("set_tid n=%u tidptr=0x%lx -> %ld",
                   set_tid_calls, (unsigned long)tidptr, (long)ret);
    return ret;
}

struct lx_rlimit { uint64_t rlim_cur, rlim_max; };
struct lx_sysinfo {
    int64_t  uptime;
    uint64_t loads[3];
    uint64_t totalram, freeram, sharedram, bufferram;
    uint64_t totalswap, freeswap;
    uint16_t procs;
    char     pad0[6];
    uint64_t totalhigh, freehigh;
    uint32_t mem_unit;
    char     pad1[4];
};

int64_t lucas_sys_prlimit64(lucas_state_t *st, uint64_t pid, uint64_t resource,
                             uint64_t new_lim, uint64_t old_lim,
                             uint64_t _a4, uint64_t _a5) {
    (void)pid; (void)new_lim; (void)_a4; (void)_a5;
    if (!old_lim) return 0;
    struct lx_rlimit r = { ~0UL, ~0UL };
    switch (resource) {
        case 0: r.rlim_cur = 0; break;                                  /* RLIMIT_CPU */
        case 3: r.rlim_cur = 8 * 1024 * 1024; break;                    /* RLIMIT_STACK */
        case 4: r.rlim_cur = 0; break;                                   /* RLIMIT_CORE */
        case 7: r.rlim_cur = 1024; r.rlim_max = 4096; break;            /* RLIMIT_NOFILE */
        default: break;
    }
    return lucas_copy_to_client(st, old_lim, &r, sizeof(r))
            ? -(int64_t)LX_EFAULT : 0;
}

int64_t lucas_sys_getrlimit(lucas_state_t *st, uint64_t resource, uint64_t rlim,
                             uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    return lucas_sys_prlimit64(st, 0, resource, 0, rlim, _a4, _a5);
}

int64_t lucas_sys_sysinfo(lucas_state_t *st, uint64_t info_vaddr,
                           uint64_t _a1, uint64_t _a2, uint64_t _a3,
                           uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    struct lx_sysinfo si = { 0 };
    si.uptime    = 3600;
    si.totalram  = 2ULL * 1024 * 1024 * 1024;
    si.freeram   = 1ULL * 1024 * 1024 * 1024;
    si.procs     = 16;
    si.mem_unit  = 1;
    return lucas_copy_to_client(st, info_vaddr, &si, sizeof(si))
            ? -(int64_t)LX_EFAULT : 0;
}

/* === L3a-T9 / L3b-T2: fork / clone / wait4 ============================== */

extern int64_t sotbox_fork(lucas_state_t *parent);
extern int     sotbox_reap(int pid_want, int *out_exit);
extern bool    sotbox_has_children(int caller_slot);

int64_t lucas_sys_fork(lucas_state_t *st,
                       uint64_t _0, uint64_t _1, uint64_t _2,
                       uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_0; (void)_1; (void)_2; (void)_3; (void)_4; (void)_5;
    /* L0.3 · fidelity tell #4 · -EAGAIN for the over-quota band, freeze only past
     * the hard threshold (the anti-DoS backstop). */
    { int handled = 0; int64_t r = lucas_antidos_fork_gate(st, &handled);
      if (handled) return r; }
    printf("[lucas] fork()\n");
    return sotbox_fork(st);
}

/* x86-64 raw clone ABI: clone(flags, stack, parent_tid, child_tid, tls)
 * = (rdi, rsi, rdx, r10, r8).  The dispatcher passes args positionally as
 * (a0..a5) = (rdi, rsi, rdx, r10, r8, r9), so the 4th handler arg is r10
 * (child_tid = ctid) and the 5th is r8 (tls).  These were previously NAMED
 * the other way round (tls, ctid), so CLONE_SETTLS handed the child_tid
 * POINTER to seL4_TCB_SetTLSBase instead of the real TLS base → the child's
 * %fs:0 self-pointer was bogus → the first TLS-relative access (e.g.
 * pthread_setcanceltype reading %fs:0 then [self+0x41]) faulted on a
 * near-NULL address.  Latent until Chocolate Doom: doomgeneric/doomsdl never
 * open audio so never spawn a pthread; Chocolate's sound thread is the first. */
int64_t lucas_sys_clone(lucas_state_t *st, uint64_t flags, uint64_t newsp,
                        uint64_t ptid, uint64_t ctid, uint64_t tls,
                        uint64_t _5) {
    /* L11-α-3 · log threading flags for visibility.  Python uses
     * CLONE_VM | CLONE_FILES | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD
     * | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID |
     * CLONE_CHILD_CLEARTID = 0x3d0f00.  Detect and log.
     *
     * PR 14 · LX_CLONE_* values come from lucas/syscalls.h (canonical
     * source shared with procd) instead of local #defines so the bit
     * positions stay in lockstep across the ABI. */

    int is_thread_create = (flags & LX_CLONE_VM) && (flags & LX_CLONE_THREAD);
    printf("[clone] pid=%d flags=0x%lx %s%s%s%s%s%s%s%s%s· %s\n",
           st->fake_pid, (unsigned long)flags,
           (flags & LX_CLONE_VM)             ? "VM "      : "",
           (flags & LX_CLONE_FS)             ? "FS "      : "",
           (flags & LX_CLONE_FILES)          ? "FILES "   : "",
           (flags & LX_CLONE_SIGHAND)        ? "SIGHAND " : "",
           (flags & LX_CLONE_THREAD)         ? "THREAD "  : "",
           (flags & LX_CLONE_SETTLS)         ? "SETTLS "  : "",
           (flags & LX_CLONE_PARENT)         ? "PARENT "  : "",
           (flags & LX_CLONE_VFORK)          ? "VFORK "   : "",
           (flags & LX_CLONE_PIDFD)          ? "PIDFD "   : "",
           is_thread_create
               ? "POSIX-thread-create · real-TCB shared-vspace path (U2)"
               : "(treating as fork)");

    (void)_5;

    if (is_thread_create) {
        /* U2 · real threading: allocate a fresh TCB sharing parent's
         * vspace + cnode.  Helper is in threading.c · extern in-body to
         * comply with U2's no-file-scope-additions constraint.
         *
         * PR 13 · pass ctid (child_tid_ptr) through so the helper can
         * stash it in thread_list[slot].clear_tid_ptr for the per-thread
         * exit path's futex(addr, 1) wake (joiners block on this
         * address inside pthread_join). */
        (void)ptid;  /* thread-path: parent_tid_ptr handled by glibc-side
                       PARENT_SETTID flag which we honour for fork-like
                       below; the thread path doesn't write back. */
        extern int64_t lucas_thread_clone(lucas_state_t *, uint64_t newsp,
                                          uint64_t tls, uint64_t flags,
                                          uint64_t ctid);
        return lucas_thread_clone(st, newsp, tls, flags, ctid);
    }

    /* L3a: ignore clone-specific flags · treat as plain fork.
     *
     * PR 14 · honour CLONE_PARENT_SETTID and CLONE_PIDFD on the
     * fork-like path · both write a uint32_t into the caller's
     * parent_tid_ptr (Linux ABI · the ptr serves double duty).  We do
     * the fork first so we have a child pid to report, then write back
     * to the parent's vspace before returning.
     *
     * CLONE_PIDFD scope reduction · we don't allocate a real
     * "pidfd" object (procd has no per-sotbox fd table accessible
     * from procd's vspace today).  Instead we write the child's
     * fake_pid into parent_tid_ptr · operator-visible note logged so
     * a future PR landing real pidfd_open() can stop fudging this. */
    (void)newsp; (void)tls;
    /* P2b · count a fork-like clone toward the fork-bomb quota (a real pthread
     * thread-create — CLONE_VM|CLONE_THREAD — is handled above and NOT counted).
     * L0.3 · -EAGAIN over-quota, freeze past the hard threshold. */
    { int handled = 0; int64_t r = lucas_antidos_fork_gate(st, &handled);
      if (handled) return r; }
    printf("[clone] forwarding to fork (no CLONE_THREAD)\n");
    int64_t child_pid = sotbox_fork(st);

    if (child_pid > 0 && ptid != 0) {
        if (flags & LX_CLONE_PARENT_SETTID) {
            uint32_t pid32 = (uint32_t)child_pid;
            if (lucas_copy_to_client(st, (uintptr_t)ptid,
                                       &pid32, sizeof(pid32)) != 0) {
                printf("[clone] CLONE_PARENT_SETTID · copy_to_client failed "
                       "(ptid=0x%lx child=%ld)\n",
                       (unsigned long)ptid, (long)child_pid);
            } else {
                printf("[clone] CLONE_PARENT_SETTID · wrote child_pid=%u to "
                       "ptid=0x%lx\n", pid32, (unsigned long)ptid);
            }
        }
        if (flags & LX_CLONE_PIDFD) {
            /* PR 14 scope reduction · no real pidfd object today.  We
             * stash the child's fake_pid in ptid so the caller can
             * still address the child via the existing kill / waitpid
             * surfaces.  A future PR adding a real per-sotbox fd table
             * accessible across vspaces can replace this with a true
             * pidfd. */
            uint32_t pidfd_placeholder = (uint32_t)child_pid;
            if (lucas_copy_to_client(st, (uintptr_t)ptid,
                                       &pidfd_placeholder,
                                       sizeof(pidfd_placeholder)) != 0) {
                printf("[clone] CLONE_PIDFD recorded · copy_to_client failed\n");
            } else {
                printf("[clone] CLONE_PIDFD recorded · fd allocation deferred · "
                       "placeholder=%u at ptid=0x%lx\n",
                       pidfd_placeholder, (unsigned long)ptid);
            }
        }
    }
    return child_pid;
}

/*
 * L3b-T2: blocking wait4 via SaveCaller + async reply.
 *
 * Quick path: zombie already in the reap table → return immediately.
 * Slow path:  allocate a fresh cslot, SaveCaller into it, park the
 *             sotBox in WAITING_FOR_CHILD state, return the sentinel
 *             LUCAS_WAIT4_DEFERRED.  orch_fault_loop sees the sentinel
 *             and skips seL4_Reply; when the child exits,
 *             sotbox_try_wakeup_waiter sends to the saved reply cap.
 */
int64_t lucas_sys_wait4(lucas_state_t *st, uint64_t pid, uint64_t status_vaddr,
                        uint64_t options, uint64_t rusage,
                        uint64_t _4, uint64_t _5) {
    (void)rusage; (void)_4; (void)_5;

    /* F_proc · if pid > 0 names a phantom child, return 0 immediately even
     * without WNOHANG (no real zombie will ever materialize). */
    if ((int64_t)pid > 0) {
        lucas_proc_view_t target_view;
        if (lucas_proct_find_fake_pid((uint32_t)pid, &target_view) == 0 &&
            target_view.functor_proc == FPROC_PHANTOM_FORK) {
            printf("[lucas] wait4(pid=%d) phantom child · returning 0 (no real zombie)\n",
                   (int)pid);
            return 0;
        }
    }

    /* Quick path: zombie already reaped. */
    int exit_code = 0;
    int reaped = sotbox_reap((int)(int64_t)pid, &exit_code);
    if (reaped >= 0) {
        int wstatus = (exit_code & 0xff) << 8;
        if (status_vaddr) {
            if (lucas_copy_to_client(st, status_vaddr, &wstatus, sizeof(wstatus)) != 0)
                return -(int64_t)LX_EFAULT;
        }
        printf("[lucas] wait4(pid=%d): reaped pid=%d exit_code=%d (immediate)\n",
               (int)(int64_t)pid, reaped, exit_code);
        /* PR 6/7 · shadow-announce the wait to procd so procd flips the
         * zombie slot to DEAD and publishes PROC_REAPED.  The legacy
         * sotbox_reap above already produced the wait4 return value ·
         * procd's reply is informational (procd may report -ECHILD
         * because the zombie wasn't shadow-announced via OP_EXIT yet,
         * which is fine · the announce path is best-effort).  PR 7
         * dropped the PROCD_TAKEOVER_SPAWN gate · announce is now
         * unconditional. */
        if (st->procd_slot != 0) {
            extern int orch_procd_wait(uint32_t caller_slot, int32_t which,
                                        int32_t options_, int32_t *out_pid,
                                        int32_t *out_status);
            int32_t  out_pid = 0, out_status = 0;
            int pd_rc = orch_procd_wait(st->procd_slot,
                                         (int32_t)(int64_t)pid,
                                         (int32_t)options,
                                         &out_pid, &out_status);
            if (pd_rc >= 0) {
                printf("[lucas] procd OP_WAIT reaped slot=%u pd_pid=%d status=%d\n",
                       st->procd_slot, out_pid, out_status);
            } else {
                /* PR 7 code-review carry-over · log the failure side for
                 * symmetry with the success path above.  The local result
                 * (`reaped` / `exit_code`) is already authoritative · this
                 * trace makes the announce-failed case operator-visible
                 * instead of silently hidden behind the >=0 branch. */
                printf("[lucas] procd OP_WAIT announce failed rc=%d · using local result\n",
                       pd_rc);
            }
        }
        return (int64_t)reaped;
    }

    /* If there are no living children and no zombies, return -ECHILD immediately.
     * sotbox_has_children checks the slot table (skip caller's own slot) and
     * the zombie table.  Without this, sh would park forever after reaping all
     * children since there's no one left to wake it. */
    if (!sotbox_has_children(st->slot_index)) {
        printf("[lucas] wait4(pid=%d): no children · -ECHILD\n", (int)(int64_t)pid);
        return -(int64_t)10;  /* -ECHILD */
    }

    /* PR 11 · WNOHANG (options & 1) · return 0 immediately instead of
     * parking the caller.  Necessary for phantom-fork demos where the
     * "child" never produces a real exit (no TCB · ghost slot in procd
     * only).  Linux semantics: wait4 returns 0 when WNOHANG is set and
     * no zombie is reapable.  Pre-PR-11 lucas ignored options entirely;
     * the only known caller relying on WNOHANG before this PR was the
     * agent_deception Stage 6 fork, which only exists in PR 11+. */
#define LX_WNOHANG 0x00000001ull
    if (options & LX_WNOHANG) {
        printf("[lucas] wait4(pid=%d) WNOHANG · no zombie ready · returning 0\n",
               (int)(int64_t)pid);
        return 0;
    }

    /* Slow path: no zombie but children still alive · SaveCaller + park. */
    seL4_CPtr cslot;
    int err = vka_cspace_alloc(st->vka, &cslot);
    if (err) {
        printf("[lucas] wait4: vka_cspace_alloc failed (err=%d)\n", err);
        return -(int64_t)11;  /* -EAGAIN */
    }
    cspacepath_t cpath;
    vka_cspace_make_path(st->vka, cslot, &cpath);
    err = seL4_CNode_SaveCaller(cpath.root, cpath.capPtr, cpath.capDepth);
    if (err) {
        printf("[lucas] wait4: SaveCaller failed (err=%d)\n", err);
        vka_cspace_free(st->vka, cslot);
        return -(int64_t)11;
    }

    st->waiting_reply_cap    = cslot;
    st->waiting_for_pid      = (int)(int64_t)pid;
    st->waiting_status_vaddr = status_vaddr;
    st->state                = SOTBOX_STATE_WAITING_FOR_CHILD;

    printf("[lucas] wait4 PARKED · pid=%d (slot=%d) waiting_for=%d cslot=%lu\n",
           st->fake_pid, st->slot_index, (int)(int64_t)pid, (unsigned long)cslot);

    /* Signal orch_fault_loop: do NOT call seL4_Reply. */
    return LUCAS_WAIT4_DEFERRED;
}

/* === L3b-T6: process-group / session / getppid stubs ==================== */

int64_t lucas_sys_getppid(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    lucas_proc_view_t view;
    if (lucas_proct_load(st->procd_slot, &view) == 0 &&
        view.valid && view.ppid != 0) {
        printf("[lucas] getppid -> %u (via procd)\n", view.ppid);
        return (int64_t)view.ppid;
    }
    /* Fallback · report parent as init (pid 1). */
    return 1;
}

/* P3 · ptrace stub for anti-debug fidelity.  Pre-state was -ENOSYS, itself an
 * anomaly a debugger-detection probe can flag.  A clean, untraced Linux
 * process calling ptrace(PTRACE_TRACEME=0) gets 0; any other request we do
 * not implement returns -1.  No real tracing occurs. */
int64_t lucas_sys_ptrace(lucas_state_t *st,
                          uint64_t request, uint64_t pid, uint64_t addr,
                          uint64_t data, uint64_t a4, uint64_t a5) {
    (void)st; (void)pid; (void)addr; (void)data; (void)a4; (void)a5;
    return request == 0 /*PTRACE_TRACEME*/ ? 0 : -1;
}

/* PR 9 · setsid / setpgid / getpgid / getpgrp · route through procd so
 * the proc_t.sid / .pgid fields stay in sync across the audit + sentinel
 * views.  When procd_slot == 0 (announce failed at spawn, or feature
 * gate disabled) we keep the legacy stub semantics so the smoke + demo
 * stay green.  See src/procd/handlers_lifecycle.c for the procd-side
 * Linux-semantics rules (EPERM on duplicate setsid, target_pid==0 = self,
 * etc.). */
int64_t lucas_sys_getpgrp(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->procd_slot != 0) {
        extern int orch_procd_getpgid(uint32_t caller_slot,
                                       uint32_t target_pid,
                                       uint32_t *out_pgid);
        uint32_t pgid = 0;
        int pd_rc = orch_procd_getpgid(st->procd_slot, 0, &pgid);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_GETPGID(getpgrp) announce failed rc=%d\n",
                   pd_rc);
            return (int64_t)pd_rc;
        }
        return (int64_t)pgid;
    }
    /* OBSD-ζ · process-group id mirrors the randomized display_pid so
     * anti-fingerprinting is consistent across all pid-returning calls. */
    if (st->display_pid == 0) st->display_pid = sotos_pid_display((uint32_t)st->fake_pid); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_setpgid(lucas_state_t *st,
                           uint64_t pid, uint64_t pgid,
                           uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    uint32_t target_pid = (uint32_t)pid;
    uint32_t new_pgid   = (uint32_t)pgid;
    if (st->procd_slot != 0) {
        extern int orch_procd_setpgid(uint32_t caller_slot,
                                       uint32_t target_pid_,
                                       uint32_t new_pgid_);
        int pd_rc = orch_procd_setpgid(st->procd_slot, target_pid, new_pgid);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_SETPGID announce failed rc=%d (target=%u pgid=%u)\n",
                   pd_rc, target_pid, new_pgid);
        }
        return (int64_t)pd_rc;
    }
    /* No-op: L3b has a single process group. */
    return 0;
}

int64_t lucas_sys_getpgid(lucas_state_t *st,
                           uint64_t pid,
                           uint64_t _a1, uint64_t _a2, uint64_t _a3,
                           uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    uint32_t target_pid = (uint32_t)pid;
    if (st->procd_slot != 0) {
        extern int orch_procd_getpgid(uint32_t caller_slot,
                                       uint32_t target_pid_,
                                       uint32_t *out_pgid);
        uint32_t pgid = 0;
        int pd_rc = orch_procd_getpgid(st->procd_slot, target_pid, &pgid);
        if (pd_rc < 0) return (int64_t)pd_rc;
        return (int64_t)pgid;
    }
    /* OBSD-ζ · anti-fingerprinting: return randomized display_pid. */
    if (st->display_pid == 0) st->display_pid = sotos_pid_display((uint32_t)st->fake_pid); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_setsid(lucas_state_t *st,
                          uint64_t _a0, uint64_t _a1, uint64_t _a2,
                          uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (st->procd_slot != 0) {
        extern int orch_procd_setsid(uint32_t caller_slot, uint32_t *out_sid);
        uint32_t sid = 0;
        int pd_rc = orch_procd_setsid(st->procd_slot, &sid);
        if (pd_rc < 0) {
            /* -1 (Linux EPERM) is expected when the caller is already a
             * pgrp leader · forward unchanged.  Other negatives are
             * announce failures · log for operator visibility. */
            if (pd_rc != -1) {
                printf("[lucas] procd OP_SETSID announce failed rc=%d\n", pd_rc);
            }
            return (int64_t)pd_rc;
        }
        return (int64_t)sid;
    }
    /* OBSD-ζ · anti-fingerprinting: return randomized display_pid. */
    if (st->display_pid == 0) st->display_pid = sotos_pid_display((uint32_t)st->fake_pid); /* C2 #10 */
    return (int64_t)st->display_pid;
}

int64_t lucas_sys_getsid(lucas_state_t *st,
                          uint64_t pid,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    lucas_proc_view_t view;
    int ok;
    if (pid == 0) {
        ok = (lucas_procd_view_load(st->procd_slot, &view) == 0);
    } else {
        ok = (lucas_procd_view_by_fake_pid((uint32_t)pid, &view) == 0);
    }
    if (ok && view.valid && view.sid != 0) return (int64_t)view.sid;

    /* Fallback · OBSD-ζ anti-fingerprinting: return randomized display_pid. */
    if (st->display_pid == 0) st->display_pid = sotos_pid_display((uint32_t)st->fake_pid); /* C2 #10 */
    return (int64_t)st->display_pid;
}

/* chdir / fchdir stubs: pretend we're always at "/". */
extern int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                       char *out, size_t cap);

int64_t lucas_sys_chdir(lucas_state_t *st,
                         uint64_t path_vaddr,
                         uint64_t _a1, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* Fidelity · resolve + validate the target dir against the VFS and store it
     * as the per-sotbox cwd so `cd X; ls`/relative paths behave like a real FS. */
    char raw[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, (uintptr_t)path_vaddr, raw, sizeof(raw)) < 0)
        return -(int64_t)LX_EFAULT;
    return lucas_chdir_resolve(st, raw);
}

int64_t lucas_sys_fchdir(lucas_state_t *st,
                          uint64_t fd,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)st; (void)fd; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 0;
}

/* getcwd: always return "/" to the client. */
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);
int64_t lucas_sys_getcwd(lucas_state_t *st,
                          uint64_t buf_vaddr, uint64_t size,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    const char *cwd = (st->cwd[0]) ? st->cwd : "/";   /* fidelity · real per-sotbox cwd */
    size_t len = 0; while (cwd[len]) len++; len++;     /* include NUL */
    if ((uint64_t)len > size) return -(int64_t)LX_EINVAL;
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, cwd, len) != 0)
        return -(int64_t)LX_EFAULT;
    return (int64_t)buf_vaddr;  /* Linux returns the buffer pointer */
}

/* nanosleep stub: return 0 immediately (no real sleep). */
int64_t lucas_sys_nanosleep(lucas_state_t *st,
                              uint64_t req, uint64_t rem,
                              uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)req; (void)rem; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 0;
}

/* set_robust_list: pthread thread init publishes its robust-futex list head.
 *
 * PR 13 · we now ALSO:
 *   1. Stash head into thread_list[i].robust_list_head for the most likely
 *      calling thread (the most recently spawned worker that hasn't yet
 *      published a robust head), so the per-thread exit path can walk
 *      this list and mark owned mutexes FUTEX_OWNER_DIED.  Falls back to
 *      st->robust_list_head when no thread slot is a plausible match
 *      (main thread case).
 *   2. Shadow-announce to procd via OP_SET_ROBUST so procd's thread_t
 *      entry tracks the same head pointer · operator sees the
 *      `[procd] set_robust tid=N head=0x..` line at every pthread init.
 *
 * Lucas single-vCPU model means we can't reliably tell which thread issued
 * the syscall from the badge alone (all threads share the parent badge in
 * the shared fault EP); the "most-recent-with-empty-head" heuristic is
 * deliberate scope reduction · pthread init's set_robust_list happens
 * immediately after the clone returns, so the heuristic matches in
 * practice.  If main calls set_robust_list (glibc's first thread), there
 * are no thread_list slots yet and we fall back to st->robust_list_head +
 * tid=0 (procd's "main thread" sentinel). */
int64_t lucas_sys_set_robust_list(lucas_state_t *st,
                                    uint64_t head, uint64_t len,
                                    uint64_t _a2, uint64_t _a3,
                                    uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    /* Find the most-recent thread slot that has no robust head yet ·
     * that's the most likely caller.  Scan in reverse so newer threads
     * win over older ones if both happen to be empty. */
    uint32_t pd_tid = 0;
    int target_idx = -1;
    for (int i = 7; i >= 0; --i) {
        if (st->thread_list[i].tcb != 0 &&
            st->thread_list[i].robust_list_head == 0) {
            target_idx = i;
            pd_tid     = st->thread_list[i].procd_tid;
            break;
        }
    }
    if (target_idx >= 0) {
        st->thread_list[target_idx].robust_list_head = head;
    } else {
        /* Main thread or fallback · store on the legacy per-state slot. */
        st->robust_list_head = head;
        st->robust_list_len  = (size_t)len;
    }

    /* Shadow-announce to procd · best-effort.  pd_tid == 0 means "main
     * thread" · procd's handler can interpret 0 by falling back to the
     * proc's first thread_t entry (we keep the call so the smoke gate
     * fires even on the main-thread path). */
    if (st->procd_slot != 0) {
        extern int orch_procd_set_robust(uint32_t caller_slot, uint32_t tid,
                                           uint64_t robust_head);
        int pd_rc = orch_procd_set_robust(st->procd_slot, pd_tid, head);
        if (pd_rc < 0) {
            printf("[lucas] procd OP_SET_ROBUST announce failed rc=%d (tid=%u head=0x%lx)\n",
                   pd_rc, pd_tid, (unsigned long)head);
        }
    }
    printf("[lucas] set_robust_list head=0x%lx len=%lu local_tid=%d pd_tid=%u\n",
           (unsigned long)head, (unsigned long)len, target_idx, pd_tid);
    return 0;
}

/* getrandom (sysno 318): fill client buffer with CSPRNG bytes.
 * obsd-β: backed by sotos_arc4random_buf (ChaCha20).
 * flags (GRND_RANDOM / GRND_NONBLOCK) are ignored at L4 — all paths
 * return immediately with bytes from the arc4random pool.
 * count is capped at 4096 bytes per call to bound the stage buffer. */
int64_t lucas_sys_getrandom(lucas_state_t *st, uint64_t buf_vaddr,
                              uint64_t count, uint64_t flags,
                              uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)flags; (void)_a3; (void)_a4; (void)_a5;
    if (count == 0) return 0;
    if (count > 4096) count = 4096;
    /* Stack-allocated: avoids BSS bloat in the orch binary.
     * 4096 bytes on stack is safe: orch's fault-loop stack is 64 KiB. */
    uint8_t stage[4096];
    sotos_arc4random_buf(stage, (size_t)count);
    if (lucas_copy_to_client(st, (uintptr_t)buf_vaddr, stage, (size_t)count) != 0)
        return -(int64_t)LX_EFAULT;
    return (int64_t)count;
}

/* rseq: restartable sequences · U6 records the registration so glibc/musl
 * treat us as having opted-in.  We never actually fire the abort handler,
 * but musl's fallback path is gated by "rseq returned success" and that
 * is fine for now (single-threaded fast path is identical). */
int64_t lucas_sys_rseq(lucas_state_t *st,
                        uint64_t rseq_ptr, uint64_t rseq_len,
                        uint64_t flags, uint64_t sig,
                        uint64_t _a4, uint64_t _a5) {
    (void)rseq_len; (void)flags; (void)sig; (void)_a4; (void)_a5;
    st->rseq_addr       = rseq_ptr;
    st->rseq_registered = 1;
    return 0;
}

/* dup(oldfd): single-arg dup, creates a new fd referencing the same file. */
int64_t lucas_sys_dup(lucas_state_t *st, uint64_t oldfd,
                       uint64_t _a1, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (oldfd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *src = &st->fds[oldfd];
    if (src->kind == LUCAS_FD_INVALID && !src->is_std) return -(int64_t)LX_EBADF;

    /* Find the lowest unused fd >= 0. */
    int newfd = -1;
    for (int i = 0; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].kind == LUCAS_FD_INVALID && !st->fds[i].is_std) {
            newfd = i;
            break;
        }
    }
    if (newfd < 0) return -(int64_t)24;  /* -EMFILE */

    /* Reuse dup2 logic (it handles the pipe refcount bump). */
    return lucas_sys_dup2(st, oldfd, (uint64_t)newfd, 0, 0, 0, 0);
}

/* === L2 additions: uid/gid + time syscalls ============================== */

int64_t lucas_sys_getuid(lucas_state_t *st,
                          uint64_t _a0, uint64_t _a1, uint64_t _a2,
                          uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 1000;  /* lucas user · spec section 8 (identity profile) */
}
int64_t lucas_sys_geteuid(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 1000;
}
int64_t lucas_sys_getgid(lucas_state_t *st,
                          uint64_t _a0, uint64_t _a1, uint64_t _a2,
                          uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 1000;
}
int64_t lucas_sys_getegid(lucas_state_t *st,
                           uint64_t _a0, uint64_t _a1, uint64_t _a2,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 1000;
}
int64_t lucas_sys_setuid(lucas_state_t *st, uint64_t uid,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)st; (void)uid; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 0;  /* claim success no-op · matches busybox expectation */
}
int64_t lucas_sys_setgid(lucas_state_t *st, uint64_t gid,
                          uint64_t _a1, uint64_t _a2, uint64_t _a3,
                          uint64_t _a4, uint64_t _a5) {
    (void)st; (void)gid; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return 0;
}

/* Linux struct timespec / timeval for time syscalls. */
struct lx_timespec { int64_t tv_sec; int64_t tv_nsec; };
struct lx_timeval  { int64_t tv_sec; int64_t tv_usec; };

/* Fake-clock: monotonic counter ticked once per syscall · L6+ replaces
 * with sentinel-controllable virtual clock per spec Section 7.5. */
static uint64_t lucas_fake_seconds = 1716253200;  /* 2024-05-21 09:00:00 UTC */
static uint64_t lucas_fake_nanos = 0;
static void tick_fake_clock(void) {
    lucas_fake_nanos += 1000000;  /* +1 ms per call */
    if (lucas_fake_nanos >= 1000000000ULL) {
        lucas_fake_nanos -= 1000000000ULL;
        lucas_fake_seconds += 1;
    }
}

extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);

int64_t lucas_sys_gettimeofday(lucas_state_t *st, uint64_t tv_vaddr,
                                uint64_t tz_vaddr, uint64_t _a2, uint64_t _a3,
                                uint64_t _a4, uint64_t _a5) {
    (void)tz_vaddr; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    tick_fake_clock();
    struct lx_timeval tv = { (int64_t)lucas_fake_seconds,
                              (int64_t)(lucas_fake_nanos / 1000) };
    if (tv_vaddr) {
        if (lucas_copy_to_client(st, tv_vaddr, &tv, sizeof(tv)) != 0)
            return -(int64_t)LX_EFAULT;
    }
    return 0;
}

int64_t lucas_sys_clock_gettime(lucas_state_t *st, uint64_t clockid,
                                 uint64_t tp_vaddr, uint64_t _a2, uint64_t _a3,
                                 uint64_t _a4, uint64_t _a5) {
    (void)clockid; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    tick_fake_clock();
    struct lx_timespec ts = { (int64_t)lucas_fake_seconds,
                                (int64_t)lucas_fake_nanos };
    if (lucas_copy_to_client(st, tp_vaddr, &ts, sizeof(ts)) != 0)
        return -(int64_t)LX_EFAULT;
    return 0;
}

/* === L3c-T3: kill / signal delivery ===================================== */

#define LX_SIGINT   2
#define LX_SIGKILL  9
#define LX_SIGTERM 15
#define LX_SIGPIPE 13
#define LX_SIGCHLD 17

int64_t lucas_sys_kill(lucas_state_t *st, uint64_t pid, uint64_t signo,
                       uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)_2; (void)_3; (void)_4; (void)_5;

    /* F_proc · load caller's view to know if we're in PHANTOM_FORK mode. */
    lucas_proc_view_t caller, target_view;
    int have_caller = (lucas_proct_load(st->procd_slot, &caller) == 0);

    /* Try to resolve target via procd's fake_pid table. */
    int have_target = (lucas_proct_find_fake_pid((uint32_t)pid, &target_view) == 0);

    if (have_target && target_view.functor_proc == FPROC_PHANTOM_FORK) {
        /* Target is a phantom child · pretend the signal landed. */
        printf("[lucas] kill(pid=%d, signo=%d) to phantom slot · fake success rc=0\n",
               (int)pid, (int)signo);
        return 0;
    }

    if (!have_target && have_caller &&
        caller.functor_proc == FPROC_PHANTOM_FORK &&
        pid >= 1 && pid <= 65535) {
        /* Hybrid lie · believable Linux pid range, no procd record.
         * Tier-2 sotbox sees any pid in [1, 65535] as alive. */
        printf("[lucas] kill(pid=%d, signo=%d) Tier-2 lie · fake success rc=0\n",
               (int)pid, (int)signo);
        return 0;
    }

    /* Fallback: existing slot-arithmetic path (preserve PR-baseline behavior).
     * Find the target sotBox by pid (= slot_index + 1). */
    if (pid == 0 || pid > 8) return -(int64_t)3;  /* -ESRCH */
    int slot = (int)pid - 1;
    lucas_state_t *target = sotbox_get_slot(slot);
    if (!target) return -(int64_t)3;
    if (target->exited) return 0;  /* zombie · accept the signal silently */

    printf("[lucas] kill(pid=%lu, signo=%lu) · target_slot=%d\n",
           (unsigned long)pid, (unsigned long)signo, slot);

    switch (signo) {
        case LX_SIGKILL:
        case LX_SIGTERM:
        case LX_SIGINT: {
            /* Default action: terminate. Suspend the TCB and mark
             * the sotBox as exited with code 128+signo. */
            seL4_TCB_Suspend(target->client_tcb);
            target->exited    = 1;
            target->exit_code = 128 + (int)signo;
            sotbox_record_exit(target->fake_pid, target->exit_code);
            /* If a parent is waiting for this pid · wake it. */
            sotbox_try_wakeup_waiter(target->fake_pid, target->exit_code);
            return 0;
        }
        case LX_SIGPIPE:
        case LX_SIGCHLD:
            /* SIGPIPE default: terminate. SIGCHLD default: ignore.
             * For L3c we just accept both · pipes already deliver
             * EPIPE return codes synchronously (T4 of L3b) so SIGPIPE
             * doesn't need to terminate. */
            return 0;
        default:
            /* Unknown signal · accept but ignore. */
            return 0;
    }
}

int64_t lucas_sys_tkill(lucas_state_t *st, uint64_t tid, uint64_t signo,
                        uint64_t _2, uint64_t _3, uint64_t _4, uint64_t _5) {
    /* In L3c we have no thread vs process distinction · alias to kill. */
    return lucas_sys_kill(st, tid, signo, 0, 0, 0, 0);
}

int64_t lucas_sys_tgkill(lucas_state_t *st, uint64_t tgid, uint64_t tid, uint64_t signo,
                         uint64_t _3, uint64_t _4, uint64_t _5) {
    (void)tgid;
    return lucas_sys_kill(st, tid, signo, 0, 0, 0, 0);
}

/* ===================================================================
 * L10: minimal stubs for busybox vi startup
 * ===================================================================
 *
 * vi probes these during initialisation.  The -c :q flag causes vi to
 * quit before any blocking input wait, so stubs that return "timeout /
 * nothing ready" are sufficient for this dispatch's goal.
 *
 * Full PTY / line-discipline support is deferred to L10 Phase 2.
 */

/* mprotect: musl calls this to mark stack guard + program segments.
 *
 * U5 · real seL4 page-protection ops.
 *
 * Translates Linux PROT_{NONE,READ,WRITE,EXEC} bits into seL4_CapRights
 * and remaps every frame in [addr, addr+len) at its current vaddr with
 * the new rights via seL4_X86_Page_Map (re-map = update permissions on
 * x86_64).  Pages that aren't mapped report -EACCES per Linux semantics. */
int64_t lucas_sys_mprotect(lucas_state_t *st,
                            uint64_t addr, uint64_t len, uint64_t prot,
                            uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;

    printf("[mprotect] pid=%d addr=0x%lx len=%lu prot=0x%lx\n",
           st->fake_pid,
           (unsigned long)addr,
           (unsigned long)len,
           (unsigned long)prot);

    /* Validate page-alignment of addr + len (U5 spec).  Linux's man-page
     * defines EINVAL for misaligned addr; len is rounded up there, but
     * the U5 contract is stricter — reject both. */
    if (addr & 0xFFFUL)            return -(int64_t)LX_EINVAL;
    if (len & 0xFFFUL)             return -(int64_t)LX_EINVAL;
    if (len == 0)                  return 0;  /* glibc-compatible no-op */

    /* Build seL4 rights from Linux PROT_* bits.
     * Linux: PROT_NONE=0 PROT_READ=1 PROT_WRITE=2 PROT_EXEC=4.
     * seL4 on x86_64 has no separate execute bit; PROT_EXEC implies
     * read.  PROT_WRITE without PROT_READ is unusual but mappable.
     *
     * SP1 PR 4 · note on W^X: unlike the mmap rights blocks in
     * handlers_mem.c, mprotect has never carried the OBSD-ε W^X
     * rejection — a PROT_WRITE|PROT_EXEC request here maps to
     * can_read=1,can_write=1 (ReadWrite caprights, executable via the
     * default no-NX VMAttributes below) for trusted AND untrusted alike.
     * That already satisfies the trusted in-OS compiler's need for
     * writable-executable memory, so no trusted bypass is added here;
     * adding an untrusted W^X rejection would CHANGE existing untrusted
     * behavior, which SP1 PR 4 explicitly must not do. */
    seL4_CapRights_t rights;
    if (prot == 0) {
        /* PROT_NONE · drop all access. */
        rights = seL4_NoRights;
    } else {
        int can_read  = (prot & (LX_PROT_READ | LX_PROT_EXEC)) ? 1 : 0;
        int can_write = (prot & LX_PROT_WRITE) ? 1 : 0;
        rights = seL4_CapRights_new(0, 0, can_read, can_write);
    }

    /* Iterate page-by-page across the requested range.  addr and len are
     * now both 4 KiB-aligned · end = addr + len.  Guard the addition
     * against wrap (huge len from a buggy/hostile client). */
    if (len > (UINTPTR_MAX - addr)) return -(int64_t)LX_EINVAL;
    uintptr_t end = addr + len;
    for (uintptr_t va = addr; va < end; va += 0x1000UL) {
        seL4_CPtr frame_cap = vspace_get_cap(&st->client_vspace_abs,
                                              (void *)va);
        if (!frame_cap) {
            /* Linux returns EACCES (errno 13) for unmapped pages in the
             * range.  We log once and return immediately · pages already
             * remapped are left at their new rights (matches Linux best-
             * effort semantics on partial failure). */
            printf("[mprotect] pid=%d unmapped page at 0x%lx · -EACCES\n",
                   st->fake_pid, (unsigned long)va);
            return -(int64_t)13;  /* -EACCES */
        }

        int err = seL4_X86_Page_Map(frame_cap,
                                    st->client_vspace,
                                    (seL4_Word)va,
                                    rights,
                                    seL4_X86_Default_VMAttributes);
        if (err) {
            printf("[mprotect] pid=%d Page_Map failed at 0x%lx (err=%d)\n",
                   st->fake_pid, (unsigned long)va, err);
            return -(int64_t)LX_EINVAL;
        }
    }

    return 0;
}

/* rt_sigreturn: signal trampoline return.  Pops the signal frame from the
 * user stack, restores RIP/RSP/regs, and signals the fault loop to send a
 * raw reply (LUCAS_EXEC_REPLY_RAW · the same sentinel execve uses to skip
 * the rax/rip mutation in lucas_handle_one_fault). */
int64_t lucas_sys_rt_sigreturn(lucas_state_t *st,
                                uint64_t _a0, uint64_t _a1, uint64_t _a2,
                                uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a0; (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    extern int64_t lucas_signals_rt_sigreturn(lucas_state_t *st,
                                               seL4_UserContext *regs);
    seL4_UserContext regs;
    int err = seL4_TCB_ReadRegisters(st->client_tcb, false, 0,
                                      sizeof(regs)/sizeof(seL4_Word), &regs);
    if (err) {
        printf("[signals] rt_sigreturn pid=%d · ReadRegisters err=%d\n",
               st->fake_pid, err);
        return 0;
    }
    (void)lucas_signals_rt_sigreturn(st, &regs);
    /* Mirror RIP into RCX in case seL4 returns via sysret. */
    regs.rcx = regs.rip;
    regs.r11 = regs.rflags;
#ifdef LUCAS_TRACE_L2_WR
    printf("[l:wr-handlers_proc:883] tcb=%lu rax=0x%lx rip=0x%lx (rt_sigreturn)\n",
           (unsigned long)st->client_tcb,
           (unsigned long)regs.rax,
           (unsigned long)regs.rip);
#endif
    err = seL4_TCB_WriteRegisters(st->client_tcb, false, 0, 18, &regs);
    if (err) {
        printf("[signals] rt_sigreturn pid=%d · WriteRegisters err=%d\n",
               st->fake_pid, err);
    }
    return LUCAS_EXEC_REPLY_RAW;
}

/* U3 · forward declarations · real implementations live in iomux.c. */
extern int64_t iomux_select_scan(lucas_state_t *st, int nfds,
                                  uintptr_t rfds_vaddr, uintptr_t wfds_vaddr,
                                  uintptr_t efds_vaddr);
extern int64_t iomux_poll_scan  (lucas_state_t *st, uintptr_t fds_vaddr,
                                  unsigned int nfds);
extern int     iomux_poll_is_stdin_block(lucas_state_t *st, uintptr_t fds_vaddr,
                                          unsigned int nfds);
extern int64_t lucas_console_poll_park(lucas_state_t *st, uint64_t fds_vaddr,
                                       uint32_t nfds);

/* select: walk the fd_set bitmaps via iomux.c · timeout is honoured as
 * "return immediately with whatever's ready right now" (no real timer). */
int64_t lucas_sys_select(lucas_state_t *st,
                          uint64_t nfds, uint64_t rfds, uint64_t wfds,
                          uint64_t efds, uint64_t timeout, uint64_t _a5) {
    (void)timeout; (void)_a5;
    return iomux_select_scan(st, (int)nfds, (uintptr_t)rfds,
                              (uintptr_t)wfds, (uintptr_t)efds);
}

/* poll: walk the struct-pollfd array via iomux.c.
 *
 * Task 5 · busybox's interactive ash blocks in poll(stdin, -1).  An immediate
 * scan returns 0 (nothing ready) → busybox busy-loops, pinning the CPU.  When
 * the scan finds nothing ready, the timeout is infinite (<0), and the only
 * readable interest is stdin, PARK the caller on the console (reuses the
 * read-park machinery) so it sleeps until the operator types — the idle pump
 * (lucas_console_resume_parked) re-scans on UART data and wakes with the
 * ready-count.  Finite/zero timeouts and non-stdin polls keep the existing
 * immediate-scan behaviour. */
int64_t lucas_sys_poll(lucas_state_t *st,
                       uint64_t fds, uint64_t nfds, uint64_t timeout,
                       uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    int64_t scanned = iomux_poll_scan(st, (uintptr_t)fds, (unsigned int)nfds);
    if (scanned != 0) return scanned;   /* something ready, or a copy error */
    if ((int)timeout < 0 &&
        iomux_poll_is_stdin_block(st, (uintptr_t)fds, (unsigned int)nfds)) {
        int64_t pk = lucas_console_poll_park(st, fds, (uint32_t)nfds);
        if (pk == LUCAS_WAIT4_DEFERRED) return pk;
        /* park unavailable (cap-alloc/SaveCaller failed) → fall through to the
         * immediate-scan result (0) rather than hang. */
    }
    return scanned;   /* 0 · immediate-timeout / non-stdin / non-blocking */
}

/* pselect6: signal-safe select · we ignore the sigmask (U1 owns signals). */
int64_t lucas_sys_pselect6(lucas_state_t *st,
                            uint64_t nfds, uint64_t rfds, uint64_t wfds,
                            uint64_t efds, uint64_t timeout, uint64_t sigmask) {
    (void)timeout; (void)sigmask;
    return iomux_select_scan(st, (int)nfds, (uintptr_t)rfds,
                              (uintptr_t)wfds, (uintptr_t)efds);
}

/* ppoll: signal-safe poll · sigmask ignored (U1 owns signals). */
int64_t lucas_sys_ppoll(lucas_state_t *st,
                        uint64_t fds, uint64_t nfds, uint64_t timeout,
                        uint64_t sigmask, uint64_t sigsetsize, uint64_t _a5) {
    (void)timeout; (void)sigmask; (void)sigsetsize; (void)_a5;
    return iomux_poll_scan(st, (uintptr_t)fds, (unsigned int)nfds);
}
