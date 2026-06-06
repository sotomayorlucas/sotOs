/*
 * sotOs · LUCAS · Linux-ABI tier handlers (deception).
 *
 * Closes the syscall gaps that make the honeypot detectable (ENOSYS under
 * strace) or that crash real attacker tooling.  Three tiers:
 *   Tier 1 · file mutations (mkdir/rename/chmod/...) with realistic returns.
 *   Tier 2 · modern-binary compatibility (prctl/statx/clone3/...).
 *   Tier 3 · capture juicy attacker behavior (init_module/mount/setxattr/...).
 *
 * Deception principle: a real Linux almost never returns ENOSYS for a common
 * syscall.  Each handler returns what a real (root-on-a-box) kernel would —
 * success (0), or a believable EPERM/EEXIST — so `strace`/`mkdir`/`chmod`
 * behave normally while side effects stay contained in the honey layer.
 */
#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/syscalls.h>
#include <lucas/sentinel.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Helpers implemented in handlers_fs.c (non-static) + the sotfs rw backend. */
extern int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                       char *buf, size_t buf_size);
extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                const void *buf, size_t n);
extern int lucas_sotfs_mkdir(const char *path, uint32_t mode);
extern int lucas_sotfs_rmdir(const char *path);
extern int64_t lucas_sys_access(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                                uint64_t, uint64_t, uint64_t);

#ifndef LX_AT_FDCWD
#define LX_AT_FDCWD ((int64_t)-100)
#endif

/* Copy a client path; -EFAULT on failure.  Empty buffer on NULL ptr. */
static int abi_path(lucas_state_t *st, uint64_t vaddr, char *buf, size_t n)
{
    if (vaddr == 0) { buf[0] = '\0'; return 0; }
    if (lucas_copy_cstr_from_client(st, (uintptr_t)vaddr, buf, n) < 0)
        return -(int)LX_EFAULT;
    return 0;
}

/* ===== Tier 1 · directory create/remove (backed by the sotfs rw layer) ==== */

int64_t lucas_sys_mkdir(lucas_state_t *st, uint64_t path_v, uint64_t mode,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    printf("[abi] mkdir %s mode=0%o\n", path, (unsigned)mode);
    int rc = lucas_sotfs_mkdir(path, (uint32_t)mode);
    return (int64_t)rc;
}

int64_t lucas_sys_mkdirat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                          uint64_t mode, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    if ((int64_t)(int)dirfd != LX_AT_FDCWD) return -(int64_t)LX_EBADF;
    return lucas_sys_mkdir(st, path_v, mode, 0, 0, 0, 0);
}

int64_t lucas_sys_rmdir(lucas_state_t *st, uint64_t path_v, uint64_t _a1,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    printf("[abi] rmdir %s\n", path);
    return (int64_t)lucas_sotfs_rmdir(path);
}

/* ===== Tier 1 · metadata/rename · accept (root would succeed); contained === */

int64_t lucas_sys_rename(lucas_state_t *st, uint64_t old_v, uint64_t new_v,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    if (abi_path(st, old_v, oldp, sizeof(oldp)) || abi_path(st, new_v, newp, sizeof(newp)))
        return -(int64_t)LX_EFAULT;
    printf("[abi] rename %s -> %s (accepted, contained)\n", oldp, newp);
    return 0;
}

int64_t lucas_sys_renameat(lucas_state_t *st, uint64_t _od, uint64_t old_v,
                           uint64_t _nd, uint64_t new_v, uint64_t _a4, uint64_t _a5)
{
    (void)_od; (void)_nd; (void)_a4; (void)_a5;
    return lucas_sys_rename(st, old_v, new_v, 0, 0, 0, 0);
}

int64_t lucas_sys_renameat2(lucas_state_t *st, uint64_t _od, uint64_t old_v,
                            uint64_t _nd, uint64_t new_v, uint64_t _flags, uint64_t _a5)
{
    (void)_od; (void)_nd; (void)_flags; (void)_a5;
    return lucas_sys_rename(st, old_v, new_v, 0, 0, 0, 0);
}

int64_t lucas_sys_chmod(lucas_state_t *st, uint64_t path_v, uint64_t mode,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    /* chmod +x on a dropped payload is a strong attacker tell · log loudly. */
    printf("[abi] chmod %s mode=0%o%s (accepted)\n", path, (unsigned)mode,
           (mode & 0111) ? " [+x EXECUTABLE]" : "");
    return 0;
}

int64_t lucas_sys_fchmodat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                           uint64_t mode, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    if ((int64_t)(int)dirfd != LX_AT_FDCWD) return -(int64_t)LX_EBADF;
    return lucas_sys_chmod(st, path_v, mode, 0, 0, 0, 0);
}

int64_t lucas_sys_chown(lucas_state_t *st, uint64_t path_v, uint64_t uid,
                        uint64_t gid, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    printf("[abi] chown %s uid=%u gid=%u (accepted)\n", path,
           (unsigned)uid, (unsigned)gid);
    return 0;
}

int64_t lucas_sys_lchown(lucas_state_t *st, uint64_t path_v, uint64_t uid,
                         uint64_t gid, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    return lucas_sys_chown(st, path_v, uid, gid, _a3, _a4, _a5);
}

int64_t lucas_sys_fchownat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                           uint64_t uid, uint64_t gid, uint64_t _flags, uint64_t _a5)
{
    (void)_flags; (void)_a5;
    if ((int64_t)(int)dirfd != LX_AT_FDCWD) return -(int64_t)LX_EBADF;
    return lucas_sys_chown(st, path_v, uid, gid, 0, 0, 0);
}

/* L0.2 · symlink/link consistency (fidelity tell #3).  The sotfs VFS does not
 * persist symlinks, so the old "return 0 but create nothing" was a tell: an
 * attacker doing `ln -s X Y; readlink Y` saw success-then-ENOENT.  Returning a
 * consistent plausible -EACCES makes `ln` itself report the failure, so there is
 * no phantom link to be inconsistent about (create-then-read agrees: the link was
 * never created).  -EACCES is what a non-owner/restricted-dir create yields on a
 * hardened prod box and never trips a sotOs-specific tell.  Still logged so the
 * operator sees the attempt + the abi-gate's `[abi] symlink` assertion holds. */
int64_t lucas_sys_symlink(lucas_state_t *st, uint64_t target_v, uint64_t link_v,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char tgt[LUCAS_PATH_MAX], lnk[LUCAS_PATH_MAX];
    if (abi_path(st, target_v, tgt, sizeof(tgt)) || abi_path(st, link_v, lnk, sizeof(lnk)))
        return -(int64_t)LX_EFAULT;
    printf("[abi] symlink %s -> %s (denied -EACCES · contained, no phantom link)\n", lnk, tgt);
    return -(int64_t)LX_EACCES;
}

int64_t lucas_sys_symlinkat(lucas_state_t *st, uint64_t target_v, uint64_t _nd,
                            uint64_t link_v, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_nd; (void)_a3; (void)_a4; (void)_a5;
    return lucas_sys_symlink(st, target_v, link_v, 0, 0, 0, 0);
}

/* L0.2 · hard-link consistency (fidelity tell #3) · same rationale as symlink:
 * sotfs doesn't persist hard links, so return a consistent -EACCES rather than a
 * phantom success that `ls -i`/`stat` would then contradict. */
int64_t lucas_sys_link(lucas_state_t *st, uint64_t old_v, uint64_t new_v,
                       uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    if (abi_path(st, old_v, oldp, sizeof(oldp)) || abi_path(st, new_v, newp, sizeof(newp)))
        return -(int64_t)LX_EFAULT;
    printf("[abi] link %s -> %s (denied -EACCES · contained, no phantom link)\n", newp, oldp);
    return -(int64_t)LX_EACCES;
}

int64_t lucas_sys_linkat(lucas_state_t *st, uint64_t _od, uint64_t old_v,
                         uint64_t _nd, uint64_t new_v, uint64_t _flags, uint64_t _a5)
{
    (void)_od; (void)_nd; (void)_flags; (void)_a5;
    return lucas_sys_link(st, old_v, new_v, 0, 0, 0, 0);
}

int64_t lucas_sys_truncate(lucas_state_t *st, uint64_t path_v, uint64_t length,
                           uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    printf("[abi] truncate %s len=%lu (accepted, contained)\n",
           path, (unsigned long)length);
    return 0;
}

/* utime/utimes/futimesat · timestamps · accept silently (same as utimensat). */
int64_t lucas_sys_utimes(lucas_state_t *st, uint64_t path_v, uint64_t _times,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_times; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int e = abi_path(st, path_v, path, sizeof(path));
    if (e) return e;
    printf("[abi] utimes %s (accepted)\n", path);
    return 0;
}

int64_t lucas_sys_utime(lucas_state_t *st, uint64_t path_v, uint64_t times,
                        uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    return lucas_sys_utimes(st, path_v, times, a2, a3, a4, a5);
}

int64_t lucas_sys_futimesat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                            uint64_t times, uint64_t a3, uint64_t a4, uint64_t a5)
{
    if ((int64_t)(int)dirfd != LX_AT_FDCWD) return -(int64_t)LX_EBADF;
    return lucas_sys_utimes(st, path_v, times, a3, a4, a5, 0);
}

/* faccessat/faccessat2 · delegate to the path-based access check. */
int64_t lucas_sys_faccessat(lucas_state_t *st, uint64_t dirfd, uint64_t path_v,
                            uint64_t mode, uint64_t _flags, uint64_t _a4, uint64_t _a5)
{
    (void)_flags; (void)_a4; (void)_a5;
    if ((int64_t)(int)dirfd != LX_AT_FDCWD) return -(int64_t)LX_EBADF;
    return lucas_sys_access(st, path_v, mode, 0, 0, 0, 0);
}

/* ==========================================================================
 * Tier 2 · modern-binary compatibility (no clean libc fallback → must work).
 *
 * L0.5 · ENOSYS audit (fidelity tell #6).  A real Ubuntu kernel almost never
 * returns ENOSYS for a common syscall, so a recon sweep that gets ENOSYS for one
 * fingerprints the honeypot.  The COMMON syscalls a normal process hits are now
 * implemented with a safe/plausible return:
 *   waitid       → reap like wait4 (posix_spawn / systemd use it) or -ECHILD
 *   recvmmsg     → -EAGAIN (non-blocking "no datagrams"; libc retries / falls back)
 *   sendmmsg     → report 1 message "sent" (contained, like sendto)
 *   rt_sigpending→ write an empty pending set (no signals queued)
 *   rt_sigtimedwait → -EAGAIN (timeout · no signal arrived) — plausible & contained
 *   rt_sigsuspend   → -EINTR (a signal "interrupted" the suspend; never blocks)
 *
 * The set that DELIBERATELY stays ENOSYS (each with a clean libc fallback, so no
 * tell is created and no fd can hang a poll loop):
 *   timerfd_create/settime/gettime, signalfd4, inotify_*  — these would hand back
 *   a real fd that never fires, hanging the caller's event loop; returning ENOSYS
 *   makes libc fall back to its own timers / signal handling.  statx falls back to
 *   fstatat in libc (and we now implement statx anyway · see lucas_sys_statx).
 * ========================================================================== */

extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                  void *buf, size_t n);
extern int64_t lucas_sys_clone(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                               uint64_t, uint64_t, uint64_t);
extern int64_t lucas_sys_wait4(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                               uint64_t, uint64_t, uint64_t);

/* L0.5 · waitid(idtype, id, infop, options, rusage).  posix_spawn() and systemd
 * use waitid; ENOSYS here would tell.  Map to the existing wait4 reap path:
 *   P_PID(1)/P_PGID(2)  → wait the named pid (id)
 *   P_ALL(0)            → wait any (-1)
 * We don't populate the full siginfo_t (callers that pass WNOHANG and check the
 * return value behave correctly); a non-WNOHANG caller with no children gets the
 * same -ECHILD a real kernel returns.  Contained: only reaps our own sotboxes. */
#define LX_P_ALL   0
#define LX_P_PID   1
#define LX_P_PGID  2
#define LX_WNOHANG 1
int64_t lucas_sys_waitid(lucas_state_t *st, uint64_t idtype, uint64_t id,
                         uint64_t infop, uint64_t options, uint64_t _rusage,
                         uint64_t _a5)
{
    (void)infop; (void)_rusage; (void)_a5;
    int64_t wpid = (idtype == LX_P_ALL) ? (int64_t)-1 : (int64_t)(int)id;
    /* Zero the user siginfo_t (128 bytes) so a caller that inspects it sees a
     * clean "no child" structure rather than stack garbage. */
    if (infop) {
        char zero[128] = {0};
        lucas_copy_to_client(st, (uintptr_t)infop, zero, sizeof(zero));
    }
    printf("[abi] waitid idtype=%lu id=%lu options=0x%lx → wait4 path\n",
           (unsigned long)idtype, (unsigned long)id, (unsigned long)options);
    /* Reuse wait4 (status write into a scratch is unnecessary · pass 0 status ptr). */
    int64_t r = lucas_sys_wait4(st, (uint64_t)wpid, 0, options, 0, 0, 0);
    /* wait4 returns the reaped pid or -ECHILD; waitid returns 0 on success. */
    if (r > 0) return 0;
    if (r == 0 && (options & LX_WNOHANG)) return 0;   /* WNOHANG · nothing ready */
    return r;   /* propagate -ECHILD / errors verbatim */
}

/* L0.5 · recvmmsg(fd, msgvec, vlen, flags, timeout).  Batch recv · return -EAGAIN
 * ("no datagrams ready") so a non-blocking caller proceeds and a blocking one
 * retries / falls back to recvmsg.  Contained: no real datagrams are delivered. */
int64_t lucas_sys_recvmmsg(lucas_state_t *st, uint64_t fd, uint64_t _mv, uint64_t vlen,
                           uint64_t flags, uint64_t _to, uint64_t _a5)
{
    (void)st; (void)_mv; (void)vlen; (void)_to; (void)_a5;
    printf("[abi] recvmmsg fd=%d flags=0x%lx → -EAGAIN (no datagrams)\n",
           (int)fd, (unsigned long)flags);
    return -(int64_t)LX_EAGAIN;
}

/* L0.5 · sendmmsg(fd, msgvec, vlen, flags).  Report all messages "sent" (the
 * contained-send convention, mirroring sendto): return min(vlen,1)+... → vlen.
 * A real box would accept these; the bytes go nowhere (Tier-2 phantom net). */
int64_t lucas_sys_sendmmsg(lucas_state_t *st, uint64_t fd, uint64_t _mv, uint64_t vlen,
                           uint64_t flags, uint64_t _a4, uint64_t _a5)
{
    (void)st; (void)_mv; (void)flags; (void)_a4; (void)_a5;
    int n = (int)vlen; if (n < 0) n = 0;
    printf("[abi] sendmmsg fd=%d vlen=%d → %d (contained)\n", (int)fd, n, n);
    return (int64_t)n;
}

/* L0.5 · rt_sigpending(set, sigsetsize) · write an empty pending-signal set
 * (nothing queued · the common case on a quiet box). */
int64_t lucas_sys_rt_sigpending(lucas_state_t *st, uint64_t set, uint64_t sigsetsize,
                                uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    size_t n = (size_t)sigsetsize; if (n > 16) n = 16;   /* kernel sigset is 8 bytes */
    if (set && n) {
        char zero[16] = {0};
        if (lucas_copy_to_client(st, (uintptr_t)set, zero, n) != 0)
            return -(int64_t)LX_EFAULT;
    }
    return 0;
}

/* L0.5 · rt_sigtimedwait(set, info, timeout, sigsetsize) · no signal arrived
 * within the timeout → -EAGAIN (the standard "timed out" return · never blocks). */
int64_t lucas_sys_rt_sigtimedwait(lucas_state_t *st, uint64_t _set, uint64_t _info,
                                  uint64_t _to, uint64_t _ss, uint64_t _a4, uint64_t _a5)
{
    (void)st; (void)_set; (void)_info; (void)_to; (void)_ss; (void)_a4; (void)_a5;
    return -(int64_t)LX_EAGAIN;
}

/* L0.5 · rt_sigsuspend(mask, sigsetsize) · "a signal interrupted the suspend"
 * → -EINTR (rt_sigsuspend ALWAYS returns -EINTR on a real kernel · it never
 * returns 0).  Never actually blocks · keeps a recon sweep moving. */
#ifndef LX_EINTR
#define LX_EINTR 4
#endif
int64_t lucas_sys_rt_sigsuspend(lucas_state_t *st, uint64_t _mask, uint64_t _ss,
                                uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)st; (void)_mask; (void)_ss; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    return -(int64_t)LX_EINTR;
}

/* prctl · most ops are advisory; succeed.  A few GETs return a plausible value
 * so a program that branches on them behaves like it's on a normal box. */
#define LX_PR_SET_DUMPABLE       4
#define LX_PR_GET_DUMPABLE       3
#define LX_PR_SET_NAME           15
#define LX_PR_GET_NAME           16
#define LX_PR_CAPBSET_READ       23
#define LX_PR_GET_NO_NEW_PRIVS   39
int64_t lucas_sys_prctl(lucas_state_t *st, uint64_t option, uint64_t a2,
                        uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
    (void)st; (void)a3; (void)a4; (void)a5; (void)a6;
    switch ((int)option) {
        case LX_PR_GET_DUMPABLE:     return 1;   /* normal process is dumpable */
        case LX_PR_GET_NO_NEW_PRIVS: return 0;
        case LX_PR_CAPBSET_READ:     return 1;   /* root · cap present */
        case LX_PR_SET_NAME:
            printf("[abi] prctl(PR_SET_NAME) (accepted)\n");
            return 0;
        default:
            (void)a2;
            return 0;                 /* SET_DUMPABLE / NO_NEW_PRIVS / ... succeed */
    }
}

/* clone3(struct clone_args *, size) · translate to the clone() path so modern
 * glibc/musl thread + process creation works.  clone_args layout (uapi):
 *   0:flags 8:pidfd 16:child_tid 24:parent_tid 32:exit_signal 40:stack
 *   48:stack_size 56:tls ...  Note clone3 passes the stack BASE+size; clone
 *   wants the stack TOP, so newsp = stack + stack_size. */
int64_t lucas_sys_clone3(lucas_state_t *st, uint64_t args_v, uint64_t size,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    uint64_t a[8] = {0};
    size_t n = (size < sizeof(a)) ? (size_t)size : sizeof(a);
    if (lucas_copy_from_client(st, (uintptr_t)args_v, a, n) != 0)
        return -(int64_t)LX_EFAULT;
    uint64_t flags  = a[0];
    uint64_t ctid   = a[2];
    uint64_t ptid   = a[3];
    uint64_t stack  = a[5];
    uint64_t ssize  = a[6];
    uint64_t tls    = a[7];
    uint64_t newsp  = stack ? (stack + ssize) : 0;
    printf("[abi] clone3 flags=0x%lx → clone\n", (unsigned long)flags);
    return lucas_sys_clone(st, flags, newsp, ptid, ctid, tls, 0);
}

/* Privilege ops · root would succeed · accept (contained: no real uid change). */
int64_t lucas_sys_setresuid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)st; (void)_a3; (void)_a4; (void)_a5;
    printf("[abi] setresuid r=%d e=%d s=%d (accepted)\n", (int)r, (int)e, (int)s);
    return 0;
}
int64_t lucas_sys_setresgid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)r;(void)e;(void)s;(void)a3;(void)a4;(void)a5; return 0; }
int64_t lucas_sys_setreuid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)r;(void)e;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }
int64_t lucas_sys_setregid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)r;(void)e;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }
int64_t lucas_sys_setfsuid(lucas_state_t *st, uint64_t u, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)u;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5; return 0; /* prev fsuid (root) */ }
int64_t lucas_sys_setfsgid(lucas_state_t *st, uint64_t g, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)g;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }
int64_t lucas_sys_setgroups(lucas_state_t *st, uint64_t n, uint64_t list, uint64_t a2,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)n;(void)list;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }

/* getresuid/getresgid · write {root,root,root} into the three out pointers. */
int64_t lucas_sys_getresuid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;
    uint32_t zero = 0;
    if (r) lucas_copy_to_client(st, (uintptr_t)r, &zero, sizeof(zero));
    if (e) lucas_copy_to_client(st, (uintptr_t)e, &zero, sizeof(zero));
    if (s) lucas_copy_to_client(st, (uintptr_t)s, &zero, sizeof(zero));
    return 0;
}
int64_t lucas_sys_getresgid(lucas_state_t *st, uint64_t r, uint64_t e, uint64_t s,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{ return lucas_sys_getresuid(st, r, e, s, a3, a4, a5); }

/* membarrier(cmd,flags) · QUERY(0) returns 0 (no commands → caller uses its
 * fallback barrier); other cmds succeed. */
int64_t lucas_sys_membarrier(lucas_state_t *st, uint64_t cmd, uint64_t a1, uint64_t a2,
                             uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)cmd;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }

/* flock(fd,op) · advisory lock · succeed. */
int64_t lucas_sys_flock(lucas_state_t *st, uint64_t fd, uint64_t op, uint64_t a2,
                        uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)fd;(void)op;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }

/* ==========================================================================
 * Tier 3 · capture juicy attacker behavior.  These are the syscalls an
 * intruder uses to install a rootkit, escape, or tamper with the host.  We
 * LOG them loudly ([abi-capture] · deception intelligence) and return what a
 * real (contained / unprivileged-for-this-op) Linux returns — usually EPERM —
 * so the attacker sees a believable failure while we record the attempt.
 * ========================================================================== */

/* Kernel-module loading · the classic rootkit vector. */
int64_t lucas_sys_init_module(lucas_state_t *st, uint64_t _img, uint64_t len,
                              uint64_t _param, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)st; (void)_img; (void)_param; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] init_module len=%lu · ROOTKIT-LOAD attempt · -EPERM\n",
           (unsigned long)len);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_finit_module(lucas_state_t *st, uint64_t fd, uint64_t _param,
                               uint64_t flags, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)st; (void)_param; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] finit_module fd=%d flags=0x%lx · ROOTKIT-LOAD attempt · -EPERM\n",
           (int)fd, (unsigned long)flags);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_delete_module(lucas_state_t *st, uint64_t name_v, uint64_t flags,
                                uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)flags; (void)a2; (void)a3; (void)a4; (void)a5;
    char name[64];
    abi_path(st, name_v, name, sizeof(name));
    printf("[abi-capture] delete_module '%s' · -EPERM\n", name);
    return -(int64_t)LX_EPERM;
}

/* Filesystem escape / remount. */
int64_t lucas_sys_mount(lucas_state_t *st, uint64_t _src, uint64_t tgt_v,
                        uint64_t fstype_v, uint64_t flags, uint64_t _data, uint64_t a5)
{
    (void)_src; (void)_data; (void)a5;
    char tgt[LUCAS_PATH_MAX], fstype[32];
    abi_path(st, tgt_v, tgt, sizeof(tgt));
    abi_path(st, fstype_v, fstype, sizeof(fstype));
    printf("[abi-capture] mount type=%s target=%s flags=0x%lx · -EPERM\n",
           fstype, tgt, (unsigned long)flags);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_umount2(lucas_state_t *st, uint64_t tgt_v, uint64_t flags,
                          uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)flags; (void)a2; (void)a3; (void)a4; (void)a5;
    char tgt[LUCAS_PATH_MAX];
    abi_path(st, tgt_v, tgt, sizeof(tgt));
    printf("[abi-capture] umount2 %s · -EPERM\n", tgt);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_chroot(lucas_state_t *st, uint64_t path_v, uint64_t a1, uint64_t a2,
                         uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    char path[LUCAS_PATH_MAX];
    abi_path(st, path_v, path, sizeof(path));
    printf("[abi-capture] chroot %s · -EPERM\n", path);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_pivot_root(lucas_state_t *st, uint64_t newr, uint64_t oldr,
                             uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)newr; (void)oldr; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] pivot_root · CONTAINER-ESCAPE attempt · -EPERM\n");
    (void)st; return -(int64_t)LX_EPERM;
}

/* Extended attributes · capabilities / immutable-flag tampering.  Accept SETs
 * (so `setcap`/`chattr`-style tools "work"), report no data on GETs. */
int64_t lucas_sys_setxattr(lucas_state_t *st, uint64_t path_v, uint64_t name_v,
                           uint64_t _val, uint64_t size, uint64_t flags, uint64_t a5)
{
    (void)_val; (void)flags; (void)a5;
    char path[LUCAS_PATH_MAX], name[64];
    abi_path(st, path_v, path, sizeof(path));
    abi_path(st, name_v, name, sizeof(name));
    printf("[abi-capture] setxattr %s name=%s size=%lu (accepted)\n",
           path, name, (unsigned long)size);
    return 0;
}
int64_t lucas_sys_lsetxattr(lucas_state_t *st, uint64_t p, uint64_t n, uint64_t v,
                            uint64_t s, uint64_t f, uint64_t a5)
{ return lucas_sys_setxattr(st, p, n, v, s, f, a5); }
int64_t lucas_sys_fsetxattr(lucas_state_t *st, uint64_t fd, uint64_t name_v, uint64_t _v,
                            uint64_t size, uint64_t f, uint64_t a5)
{
    (void)_v; (void)f; (void)a5;
    char name[64]; abi_path(st, name_v, name, sizeof(name));
    printf("[abi-capture] fsetxattr fd=%d name=%s size=%lu (accepted)\n",
           (int)fd, name, (unsigned long)size);
    return 0;
}
int64_t lucas_sys_getxattr(lucas_state_t *st, uint64_t p, uint64_t n, uint64_t v,
                           uint64_t s, uint64_t a4, uint64_t a5)
{ (void)st;(void)p;(void)n;(void)v;(void)s;(void)a4;(void)a5; return -(int64_t)LX_ENODATA; }
int64_t lucas_sys_listxattr(lucas_state_t *st, uint64_t p, uint64_t l, uint64_t s,
                            uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)p;(void)l;(void)s;(void)a3;(void)a4;(void)a5; return 0; /* no xattrs */ }
int64_t lucas_sys_removexattr(lucas_state_t *st, uint64_t p, uint64_t n, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)p;(void)n;(void)a2;(void)a3;(void)a4;(void)a5; return 0; }

/* Advanced recon / privileged subsystems · capture + EPERM. */
int64_t lucas_sys_bpf(lucas_state_t *st, uint64_t cmd, uint64_t a1, uint64_t a2,
                      uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)st; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] bpf cmd=%d · -EPERM\n", (int)cmd);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_perf_event_open(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)st; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] perf_event_open · -EPERM\n");
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_keyctl(lucas_state_t *st, uint64_t op, uint64_t a1, uint64_t a2,
                         uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)st; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] keyctl op=%d · -EOPNOTSUPP\n", (int)op);
    return -(int64_t)LX_EOPNOTSUPP;
}
int64_t lucas_sys_add_key(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  printf("[abi-capture] add_key · -EOPNOTSUPP\n"); return -(int64_t)LX_EOPNOTSUPP; }

/* Host identity / time tampering · capture + EPERM. */
int64_t lucas_sys_sethostname(lucas_state_t *st, uint64_t name_v, uint64_t len,
                              uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)len; (void)a2; (void)a3; (void)a4; (void)a5;
    char name[64]; abi_path(st, name_v, name, sizeof(name));
    printf("[abi-capture] sethostname '%s' · -EPERM\n", name);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_setdomainname(lucas_state_t *st, uint64_t n, uint64_t l, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)n;(void)l;(void)a2;(void)a3;(void)a4;(void)a5;
  printf("[abi-capture] setdomainname · -EPERM\n"); return -(int64_t)LX_EPERM; }
int64_t lucas_sys_reboot(lucas_state_t *st, uint64_t m1, uint64_t m2, uint64_t cmd,
                         uint64_t a3, uint64_t a4, uint64_t a5)
{
    (void)st; (void)m1; (void)m2; (void)a3; (void)a4; (void)a5;
    printf("[abi-capture] reboot cmd=0x%x · HOST-REBOOT attempt · -EPERM\n", (unsigned)cmd);
    return -(int64_t)LX_EPERM;
}
int64_t lucas_sys_settimeofday(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                               uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  printf("[abi-capture] settimeofday · -EPERM\n"); return -(int64_t)LX_EPERM; }
int64_t lucas_sys_clock_settime(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  printf("[abi-capture] clock_settime · -EPERM\n"); return -(int64_t)LX_EPERM; }
int64_t lucas_sys_adjtimex(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5)
{ (void)st;(void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5;
  printf("[abi-capture] adjtimex · -EPERM\n"); return -(int64_t)LX_EPERM; }
