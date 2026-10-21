/*
 * sotOs · LUCAS · pledge classification · the pure half of the gate.
 *
 * Split out of pledge.c so it can be compiled and tested on the host.  The
 * syscall handler (lucas_sys_pledge) needs a lucas_state_t, which drags in
 * state.h and therefore <sotapi/sotapi.h>; the classification does not need any
 * of that, and the classification is where the defects were.
 *
 * WHY THAT MATTERED.  pledge_category() is the map from a syscall number to
 * the bit that gates it, and it had no test.  It categorised 55 of the 210
 * syscalls src/lucas/dispatch.c handles.  The other 155 — ptrace, mount,
 * chroot, pivot_root, init_module, bpf, keyctl, the whole setresuid family,
 * unlink, mkdir, rename, chmod, chown — returned 0, and the gate treats 0 as
 * "not my business" and lets the call through under ANY mask.  Four of the
 * thirteen documented bits (FATTR, TTY, UNIX, SOTFS) were never returned at
 * all, so a template asking for them was asking for nothing.
 *
 * src/test/pledge_host/ now asserts the map is total over what dispatch.c
 * actually dispatches, by reading both files, so it cannot drift again.
 */
#include <lucas/pledge.h>
#include <lucas/syscalls.h>
#include <lucas/linux_abi.h>   /* LX_TCGETS / LX_TIOCGWINSZ · tty ioctl request codes */
#include <stdint.h>
#include <stddef.h>
#include <string.h>


/* ────────────────────────────────────────────────────────────────────
 * Category lookup table.
 *
 * Maps a Linux syscall number to the single PLEDGE_* bit that gates it.
 * Returning 0 means "this table does not know the syscall", and the gate in
 * src/lucas/dispatch.c lets an unknown syscall through under any mask — so 0
 * must stay unreachable for anything dispatch.c actually handles.  The old
 * comment here called that "always allowed during phased rollout · spec §6
 * Init-phase privilege window, option (b)", which was an accurate description
 * of a rollout that never left phase one: 155 of 210 syscalls sat in it.
 * ──────────────────────────────────────────────────────────────────── */
uint64_t pledge_category(uint64_t sysno) {
    switch (sysno) {
        /* STDIO · operations on descriptors the sotBox already holds, plus
         * process-local state that grants no new reach: signal disposition,
         * scheduling hints, sleeping, self-identification.  ioctl is here only
         * as the default; pledge_check_args routes terminal request codes to
         * PLEDGE_TTY. */
        case LX_SYS_read:
        case LX_SYS_write:
        case LX_SYS_readv:
        case LX_SYS_writev:
        case LX_SYS_pread64:
        case LX_SYS_pwrite64:
        case LX_SYS_close:
        case LX_SYS_close_range:
        case LX_SYS_lseek:
        case LX_SYS_dup:
        case LX_SYS_dup2:
        case LX_SYS_dup3:
        case LX_SYS_pipe:
        case LX_SYS_pipe2:
        case LX_SYS_ioctl:
        case LX_SYS_fcntl:
        case LX_SYS_flock:
        case LX_SYS_fsync:
        case LX_SYS_fdatasync:
        case LX_SYS_sendfile:
        case LX_SYS_poll:
        case LX_SYS_ppoll:
        case LX_SYS_select:
        case LX_SYS_pselect6:
        case LX_SYS_epoll_create1:
        case LX_SYS_epoll_ctl:
        case LX_SYS_epoll_wait:
        case LX_SYS_epoll_pwait:
        case LX_SYS_eventfd2:
        case LX_SYS_memfd_create:
        case LX_SYS_futex:
        case LX_SYS_nanosleep:
        case LX_SYS_clock_nanosleep:
        case LX_SYS_sched_yield:
        case LX_SYS_exit:
        case LX_SYS_exit_group:
        case LX_SYS_rt_sigaction:
        case LX_SYS_rt_sigprocmask:
        case LX_SYS_rt_sigreturn:
        case LX_SYS_sigaltstack:
        case LX_SYS_set_tid_address:
        case LX_SYS_set_robust_list:
        case LX_SYS_get_robust_list:
        case LX_SYS_rseq:
        case LX_SYS_membarrier:
        case LX_SYS_arch_prctl:
        case LX_SYS_prctl:
        case LX_SYS_getrandom:
        case LX_SYS_umask:
        case LX_SYS_madvise:
        case LX_SYS_fadvise64:
        case LX_SYS_getpid:
        case LX_SYS_getppid:
        case LX_SYS_gettid:
        case LX_SYS_getuid:
        case LX_SYS_geteuid:
        case LX_SYS_getgid:
        case LX_SYS_getegid:
        case LX_SYS_getgroups:
        case LX_SYS_getresuid:
        case LX_SYS_getresgid:
        case LX_SYS_getpgid:
        case LX_SYS_getpgrp:
        case LX_SYS_getsid:
        case LX_SYS_getcpu:
        case LX_SYS_gettimeofday:
        case LX_SYS_clock_gettime:
        case LX_SYS_clock_getres:
        case LX_SYS_sysinfo:
        case LX_SYS_uname:
        case LX_SYS_getrlimit:
        case LX_SYS_setrlimit:
        case LX_SYS_prlimit64:
        case LX_SYS_getrusage:
        case LX_SYS_getitimer:
        case LX_SYS_setitimer:
        case LX_SYS_sched_getaffinity:
        case LX_SYS_sched_setaffinity:
        case LX_SYS_sched_getparam:
        case LX_SYS_sched_setparam:
        case LX_SYS_sched_getscheduler:
        case LX_SYS_sched_setscheduler:
        case LX_SYS_sched_get_priority_max:
        case LX_SYS_sched_get_priority_min:
        /* Lo que entro con los ports de señales, timers, inotify y pidfd sin pasar por esta tabla (51 syscalls que
         * el gate dejaba pasar bajo cualquier mascara).  STDIO por la misma regla que sus parientes de arriba: las
         * variantes de pread/readv/fsync/epoll/eventfd, esperar y consultar señales propias, los relojes y timers
         * del proceso, consultar la propia identidad y prioridad. */
        case LX_SYS_preadv:
        case LX_SYS_pwritev:
        case LX_SYS_preadv2:
        case LX_SYS_pwritev2:
        case LX_SYS_msync:
        case LX_SYS_sync:
        case LX_SYS_syncfs:
        case LX_SYS_sync_file_range:
        case LX_SYS_readahead:
        case LX_SYS_copy_file_range:
        case LX_SYS_epoll_create:
        case LX_SYS_epoll_pwait2:
        case LX_SYS_eventfd:
        case LX_SYS_signalfd4:
        case LX_SYS_inotify_init:
        case LX_SYS_inotify_init1:
        case LX_SYS_inotify_rm_watch:
        case LX_SYS_rt_sigtimedwait:
        case LX_SYS_rt_sigpending:
        case LX_SYS_rt_sigsuspend:
        case LX_SYS_pause:
        case LX_SYS_alarm:
        case LX_SYS_time:
        case LX_SYS_times:
        case LX_SYS_timer_create:
        case LX_SYS_timer_settime:
        case LX_SYS_timer_gettime:
        case LX_SYS_timer_getoverrun:
        case LX_SYS_timer_delete:
        case LX_SYS_timerfd_create:
        case LX_SYS_timerfd_settime:
        case LX_SYS_timerfd_gettime:
        case LX_SYS_capget:
        case LX_SYS_getpriority:
        case LX_SYS_setpriority:
        case LX_SYS_personality:
            return PLEDGE_STDIO;

        /* RPATH · read a path.  open/openat appear here as the default;
         * pledge_check_args routes them to WPATH when O_ACCMODE says the open
         * is for writing. */
        case LX_SYS_open:
        case LX_SYS_openat:
        case LX_SYS_stat:
        case LX_SYS_fstat:
        case LX_SYS_lstat:
        case LX_SYS_newfstatat:
        case LX_SYS_statx:
        case LX_SYS_statfs:
        case LX_SYS_fstatfs:
        case LX_SYS_readlink:
        case LX_SYS_readlinkat:
        case LX_SYS_access:
        case LX_SYS_faccessat:
        case LX_SYS_faccessat2:
        case LX_SYS_getcwd:
        case LX_SYS_chdir:
        case LX_SYS_fchdir:
        case LX_SYS_getdents64:
        case LX_SYS_getxattr:
        case LX_SYS_lgetxattr:
        case LX_SYS_fgetxattr:
        case LX_SYS_listxattr:
        case LX_SYS_llistxattr:
        case LX_SYS_flistxattr:
        /* getdents es getdents64 con otro formato; inotify_add_watch resuelve una ruta. */
        case LX_SYS_getdents:
        case LX_SYS_inotify_add_watch:
            return PLEDGE_RPATH;

        /* WPATH · modify a path.  WPATH used to be reachable ONLY through
         * pledge_check_args, for open/openat with O_WRONLY|O_RDWR.  Every
         * other way to change the namespace was uncategorised and passed
         * under any mask, including the unlink/mkdir/rmdir this bit was
         * documented as covering. */
        case LX_SYS_creat:
        case LX_SYS_unlink:
        case LX_SYS_unlinkat:
        case LX_SYS_mkdir:
        case LX_SYS_mkdirat:
        case LX_SYS_rmdir:
        case LX_SYS_rename:
        case LX_SYS_renameat:
        case LX_SYS_renameat2:
        case LX_SYS_link:
        case LX_SYS_linkat:
        case LX_SYS_symlink:
        case LX_SYS_symlinkat:
        case LX_SYS_mknod:
        case LX_SYS_mknodat:
        case LX_SYS_truncate:
        case LX_SYS_ftruncate:
        case LX_SYS_fallocate:
        case LX_SYS_setxattr:
        case LX_SYS_lsetxattr:
        case LX_SYS_fsetxattr:
        case LX_SYS_removexattr:
        case LX_SYS_lremovexattr:
        case LX_SYS_fremovexattr:
            return PLEDGE_WPATH;

        /* FATTR · file attribute changes.  This bit was documented as
         * "chmod, chown, fchmod, fchown" and was never returned by this
         * function, so all of them passed under every mask.  utimes belongs
         * here for the same reason it does on OpenBSD: it rewrites metadata
         * the owner controls. */
        case LX_SYS_chmod:
        case LX_SYS_fchmod:
        case LX_SYS_fchmodat:
        case LX_SYS_fchmodat2:
        case LX_SYS_chown:
        case LX_SYS_fchown:
        case LX_SYS_lchown:
        case LX_SYS_fchownat:
        case LX_SYS_utime:
        case LX_SYS_utimes:
        case LX_SYS_utimensat:
        case LX_SYS_futimesat:
            return PLEDGE_FATTR;

        /* INET · sotNet socket surface (spec section 3 bit 3).  socket and
         * socketpair appear here as the default; pledge_check_args routes
         * AF_UNIX to PLEDGE_UNIX, which was otherwise unreachable. */
        case LX_SYS_socket:
        case LX_SYS_socketpair:
        case LX_SYS_connect:
        case LX_SYS_accept:
        case LX_SYS_accept4:
        case LX_SYS_bind:
        case LX_SYS_listen:
        case LX_SYS_sendto:
        case LX_SYS_recvfrom:
        case LX_SYS_sendmsg:
        case LX_SYS_recvmsg:
        case LX_SYS_sendmmsg:
        case LX_SYS_shutdown:
        case LX_SYS_getsockname:
        case LX_SYS_getpeername:
        case LX_SYS_setsockopt:
        case LX_SYS_getsockopt:
            return PLEDGE_INET;

        /* PROC · fork/wait/signal family (NO execve, see EXEC below).
         * OBSD-delta-3 follow-up: PROC and EXEC are distinct bits per spec
         * section 3 (daemons can fork but not exec).  Previously LX_SYS_execve
         * lived in this case because PLEDGE_EXEC was an alias of PLEDGE_PROC. */
        case LX_SYS_fork:
        case LX_SYS_vfork:
        case LX_SYS_clone:
        case LX_SYS_clone3:
        case LX_SYS_wait4:
        case LX_SYS_kill:
        case LX_SYS_tkill:
        case LX_SYS_tgkill:
        case LX_SYS_setpgid:
        case LX_SYS_setsid:
        /* esperar, señalar y referir a OTRO proceso, como wait4 y kill */
        case LX_SYS_waitid:
        case LX_SYS_pidfd_open:
        case LX_SYS_pidfd_send_signal:
        case LX_SYS_rt_sigqueueinfo:
        case LX_SYS_rt_tgsigqueueinfo:
            return PLEDGE_PROC;

        /* EXEC · program replacement only (spec section 3 bit 6).  Split from
         * PROC so a daemon template can grant fork without granting exec. */
        case LX_SYS_execve:
            return PLEDGE_EXEC;

        /* VMINFO · address-space manipulation.  Note this gates brk as well as
         * mmap, so a mask without VMINFO cannot run a program that grows its
         * heap, let alone a dynamically linked one.  madvise and fadvise64 are
         * advisory only and sit under STDIO. */
        case LX_SYS_mmap:
        case LX_SYS_munmap:
        case LX_SYS_mprotect:
        case LX_SYS_mremap:
        case LX_SYS_brk:
        case LX_SYS_mlock:
        case LX_SYS_munlock:
        case LX_SYS_mlock2:
        case LX_SYS_mlockall:
        case LX_SYS_munlockall:
            return PLEDGE_VMINFO;

        /* SETID · credential changes.  setuid/setgid alone left the tripwire
         * walkable: setresuid and its relatives are separate syscall numbers
         * and were uncategorised, so code that changes credentials the way
         * exploit payloads usually do never tripped it. */
        case LX_SYS_setuid:
        case LX_SYS_setgid:
        case LX_SYS_setresuid:
        case LX_SYS_setresgid:
        case LX_SYS_setreuid:
        case LX_SYS_setregid:
        case LX_SYS_setfsuid:
        case LX_SYS_setfsgid:
        case LX_SYS_setgroups:
        /* capset cambia credenciales igual que setresuid */
        case LX_SYS_capset:
            return PLEDGE_SETID;

        /* LUCAS · the sotOs-private syscall range (1000..).  unveil was
         * uncategorised, so a sotBox could rewrite its own path visibility
         * under any mask. */
        case LX_SYS_pledge:
        case LX_SYS_unveil:
        case LX_SYS_shm_open:
        case LX_SYS_shm_unlink:
            return PLEDGE_LUCAS;

        /* PRIVOP · kernel surface.  No honeypot guest has a legitimate reason
         * to reach any of these, and every one was dispatched and
         * uncategorised, so the tripwire was blind to precisely the calls an
         * attacker escalates with.  These are the highest-signal violations
         * the gate can raise. */
        case LX_SYS_ptrace:
        case LX_SYS_mount:
        case LX_SYS_umount2:
        case LX_SYS_chroot:
        case LX_SYS_pivot_root:
        case LX_SYS_init_module:
        case LX_SYS_finit_module:
        case LX_SYS_delete_module:
        case LX_SYS_bpf:
        case LX_SYS_keyctl:
        case LX_SYS_add_key:
        case LX_SYS_perf_event_open:
        case LX_SYS_reboot:
        case LX_SYS_settimeofday:
        case LX_SYS_clock_settime:
        case LX_SYS_adjtimex:
        case LX_SYS_sethostname:
        case LX_SYS_setdomainname:
        /* Leer o escribir la memoria de otro proceso y robarle un descriptor piden en Linux el mismo acceso que
         * ptrace (PTRACE_MODE_ATTACH); syslog es el anillo del kernel (dmesg) y su control. */
        case LX_SYS_process_vm_readv:
        case LX_SYS_process_vm_writev:
        case LX_SYS_pidfd_getfd:
        case LX_SYS_syslog:
            return PLEDGE_PRIVOP;

        /* Genuinely unknown to this table, so allowed.  Keep this empty in
         * practice: src/test/pledge_host asserts that every syscall dispatch.c
         * handles is categorised above, because an uncategorised syscall can
         * never trip the wire no matter what mask is set. */
        default:
            return 0;
    }
}

/* ────────────────────────────────────────────────────────────────────
 * OBSD-δ-2 · argument-aware classification.
 *
 * pledge_category() sees only the syscall number, which is not enough for
 * three calls whose category depends on an argument.  Each of them left a
 * documented bit unreachable until it was routed here:
 *
 *   open/openat  the mode.  Routing every open to RPATH let a
 *                T_CANARY_TARGET sotBox (stdio+rpath, no wpath) call
 *                openat(O_WRONLY) and pass · maintainer M1 audit follow-up #2.
 *   socket/      the domain.  PLEDGE_UNIX was documented as "socket(AF_UNIX)"
 *   socketpair   but every family returned PLEDGE_INET, so the bit could never
 *                be the answer and an AF_UNIX socket was gated by the inet
 *                promise.
 *   ioctl        the request code.  PLEDGE_TTY was documented as
 *                "ioctl(TIOCGWINSZ/TCSETS)" but ioctl sat wholesale in the
 *                STDIO case, so that bit was unreachable too.
 *
 * Everything else falls through to the plain pledge_category() table.
 *
 * The dispatch gate (src/lucas/dispatch.c) is the only caller.
 * ──────────────────────────────────────────────────────────────────── */
#define LX_O_ACCMODE  0x3   /* O_RDONLY | O_WRONLY | O_RDWR */
#define LX_AF_UNIX    1     /* socket(2) domain · AF_UNIX / AF_LOCAL */

pledge_mask_t pledge_check_args(uint64_t sysno, const uint64_t args[6]) {
    switch (sysno) {
        case LX_SYS_open: {
            /* int open(const char *pathname, int flags, mode_t mode) */
            uint64_t access_mode = args[1] & LX_O_ACCMODE;
            return (access_mode == 0) ? PLEDGE_RPATH : PLEDGE_WPATH;
        }
        case LX_SYS_openat: {
            /* int openat(int dirfd, const char *pathname, int flags, mode_t mode) */
            uint64_t access_mode = args[2] & LX_O_ACCMODE;
            return (access_mode == 0) ? PLEDGE_RPATH : PLEDGE_WPATH;
        }
        case LX_SYS_creat:
            /* creat(path, mode) is open(path, O_CREAT|O_WRONLY|O_TRUNC) · it
             * carries no flags argument to inspect and is always a write. */
            return PLEDGE_WPATH;

        case LX_SYS_socket:
        case LX_SYS_socketpair: {
            /* socket(domain, type, protocol) · socketpair(domain, type, ...).
             * PLEDGE_UNIX was defined and documented as "socket(AF_UNIX)" but
             * pledge_category() returned PLEDGE_INET for every family, so the
             * bit was unreachable and an AF_UNIX socket was gated by the INET
             * promise.  Route by domain, which is args[0] in both. */
            return (args[0] == LX_AF_UNIX) ? PLEDGE_UNIX : PLEDGE_INET;
        }

        case LX_SYS_ioctl: {
            /* ioctl(fd, request, ...) · PLEDGE_TTY was documented as
             * "ioctl(TIOCGWINSZ/TCSETS)" and was likewise unreachable, because
             * ioctl sat in the STDIO case wholesale.  Route the terminal
             * request codes to TTY and leave everything else on STDIO, so a
             * template that grants stdio without tty stops silently passing
             * terminal control. */
            switch (args[1]) {
                case LX_TCGETS:
                case LX_TCSETS:
                case LX_TCSETSW:
                case LX_TCSETSF:
                case LX_TIOCGWINSZ:
                case LX_TIOCSWINSZ:
                    return PLEDGE_TTY;
                default:
                    return PLEDGE_STDIO;
            }
        }

        default:
            return pledge_category(sysno);
    }
}

/* ────────────────────────────────────────────────────────────────────
 * Promise-string parser.
 *
 * Accepts OpenBSD-style space/comma-separated promise tokens (e.g.
 * "stdio rpath inet" or "stdio,rpath,inet").  Unknown tokens are ignored
 * for forward compatibility.  A fixed table keeps the parser at < 1 KiB.
 * ──────────────────────────────────────────────────────────────────── */
struct pledge_name_entry {
    const char     *name;
    pledge_mask_t   bit;
};

static const struct pledge_name_entry pledge_class_table[] = {
    { "stdio",   PLEDGE_STDIO  },
    { "rpath",   PLEDGE_RPATH  },
    { "wpath",   PLEDGE_WPATH  },
    { "inet",    PLEDGE_INET   },
    { "unix",    PLEDGE_UNIX   },
    { "proc",    PLEDGE_PROC   },
    { "exec",    PLEDGE_EXEC   },   /* OBSD-δ-3: distinct bit from PROC */
    { "setid",   PLEDGE_SETID  },
    { "fattr",   PLEDGE_FATTR  },
    { "vminfo",  PLEDGE_VMINFO },
    { "tty",     PLEDGE_TTY    },
    { "lucas",   PLEDGE_LUCAS  },
    { "sotfs",   PLEDGE_SOTFS  },
    { "privop",  PLEDGE_PRIVOP },   /* kernel surface: ptrace, mount, chroot, module load, bpf, reboot */
};
#define PLEDGE_CLASS_TABLE_LEN (sizeof(pledge_class_table) / sizeof(pledge_class_table[0]))

static int pledge_is_sep(char c) {
    return c == ' ' || c == '\t' || c == ',' || c == '\n' || c == '\r';
}

/* Case-insensitive ASCII compare of `tok` (length `len`) against `name`
 * (NUL-terminated). Returns 1 if equal. */
static int pledge_token_eq(const char *tok, size_t len, const char *name) {
    for (size_t i = 0; i < len; i++) {
        char a = tok[i];
        char b = name[i];
        if (b == '\0') return 0;
        if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
        if (a != b) return 0;
    }
    return name[len] == '\0';
}

pledge_mask_t pledge_parse(const char *promise_str) {
    if (promise_str == NULL) return 0;
    pledge_mask_t mask = 0;
    const char *p = promise_str;
    while (*p != '\0') {
        while (*p != '\0' && pledge_is_sep(*p)) p++;
        if (*p == '\0') break;
        const char *tok_start = p;
        while (*p != '\0' && !pledge_is_sep(*p)) p++;
        size_t tok_len = (size_t)(p - tok_start);
        for (size_t i = 0; i < PLEDGE_CLASS_TABLE_LEN; i++) {
            if (pledge_token_eq(tok_start, tok_len, pledge_class_table[i].name)) {
                mask |= pledge_class_table[i].bit;
                break;
            }
        }
    }
    return mask;
}

/* ────────────────────────────────────────────────────────────────────
 * SPAWN-PLEDGE-CLI · template-name lookup.
 *
 * Operators name pledge templates symbolically (e.g. "T_PYTHON_SANDBOX")
 * on the sotShell `python --pledge <name>` flag. We map names to the
 * PLEDGE_T_* bitmask defines from pledge.h. The table is kept here so
 * that any future consumer of `orch_spawn_msg_t.pledge` (not just
 * sotShell) can resolve the same names consistently.
 *
 * Unknown names return PLEDGE_ALL with *ok = 0 so the caller can
 * surface an error to the user while we still have a safe default in
 * the absence of caller-side checks. "none" is the explicit pass-
 * through that maps to PLEDGE_ALL with *ok = 1.
 * ──────────────────────────────────────────────────────────────────── */
struct pledge_template_entry {
    const char *name;
    uint64_t    mask;
};

static const struct pledge_template_entry pledge_template_table[] = {
    { "none",              PLEDGE_ALL              },
    { "T_TRUSTED_ROOT",    PLEDGE_T_TRUSTED_ROOT   },
    { "T_SHELL",           PLEDGE_T_SHELL          },
    { "T_DAEMON_NETWORK",  PLEDGE_T_DAEMON_NETWORK },
    { "T_CANARY_TARGET",    PLEDGE_T_CANARY_TARGET   },
    { "T_PYTHON_SANDBOX",  PLEDGE_T_PYTHON_SANDBOX },
    { "T_COMPUTE_ONLY",    PLEDGE_T_COMPUTE_ONLY   },
    { "T_PIPELINE_STAGE",  PLEDGE_T_PIPELINE_STAGE },
    { "T_NET_CLIENT",      PLEDGE_T_NET_CLIENT     },
};
#define PLEDGE_TEMPLATE_TABLE_LEN \
    (sizeof(pledge_template_table) / sizeof(pledge_template_table[0]))

uint64_t lucas_pledge_template_from_name(const char *name, int *ok) {
    if (name == NULL) {
        if (ok) *ok = 1;
        return PLEDGE_ALL;
    }
    for (size_t i = 0; i < PLEDGE_TEMPLATE_TABLE_LEN; i++) {
        if (strcmp(name, pledge_template_table[i].name) == 0) {
            if (ok) *ok = 1;
            return pledge_template_table[i].mask;
        }
    }
    if (ok) *ok = 0;
    return PLEDGE_ALL;
}

const char *pledge_class_name(pledge_mask_t single_bit) {
    /* Reject zero and non-single-bit inputs · class names are per-bit. */
    if (single_bit == 0) return "?";
    if ((single_bit & (single_bit - 1)) != 0) return "?";
    for (size_t i = 0; i < PLEDGE_CLASS_TABLE_LEN; i++) {
        if (pledge_class_table[i].bit == single_bit) {
            return pledge_class_table[i].name;
        }
    }
    return "?";
}

/* Render a mask as space-separated promise names ("stdio rpath vminfo").
 * Unnamed bits are skipped; an empty mask renders as "(none)".  Used by the
 * census report, which has to be readable by whoever decides what to arm. */
const char *pledge_mask_str(pledge_mask_t m, char *buf, size_t bufsz)
{
    if (!buf || bufsz == 0) return "";
    buf[0] = '\0';
    size_t used = 0;
    for (size_t i = 0; i < PLEDGE_CLASS_TABLE_LEN; i++) {
        if (!(m & pledge_class_table[i].bit)) continue;
        const char *n = pledge_class_table[i].name;
        size_t need = strlen(n) + (used ? 1 : 0);
        if (used + need + 1 >= bufsz) break;
        if (used) buf[used++] = ' ';
        memcpy(buf + used, n, strlen(n));
        used += strlen(n);
        buf[used] = '\0';
    }
    if (used == 0) {
        const char *none = "(none)";
        if (bufsz > strlen(none)) memcpy(buf, none, strlen(none) + 1);
    }
    return buf;
}
