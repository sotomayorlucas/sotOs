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

int64_t lucas_sys_symlink(lucas_state_t *st, uint64_t target_v, uint64_t link_v,
                          uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char tgt[LUCAS_PATH_MAX], lnk[LUCAS_PATH_MAX];
    if (abi_path(st, target_v, tgt, sizeof(tgt)) || abi_path(st, link_v, lnk, sizeof(lnk)))
        return -(int64_t)LX_EFAULT;
    printf("[abi] symlink %s -> %s (accepted, contained)\n", lnk, tgt);
    return 0;
}

int64_t lucas_sys_symlinkat(lucas_state_t *st, uint64_t target_v, uint64_t _nd,
                            uint64_t link_v, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_nd; (void)_a3; (void)_a4; (void)_a5;
    return lucas_sys_symlink(st, target_v, link_v, 0, 0, 0, 0);
}

int64_t lucas_sys_link(lucas_state_t *st, uint64_t old_v, uint64_t new_v,
                       uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char oldp[LUCAS_PATH_MAX], newp[LUCAS_PATH_MAX];
    if (abi_path(st, old_v, oldp, sizeof(oldp)) || abi_path(st, new_v, newp, sizeof(newp)))
        return -(int64_t)LX_EFAULT;
    printf("[abi] link %s -> %s (accepted, contained)\n", newp, oldp);
    return 0;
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
 * statx/waitid/recvmmsg/timerfd/signalfd/inotify deliberately stay ENOSYS:
 * libc falls back (fstatat/wait4/recvmsg) and an inert timerfd/inotify fd
 * would risk hanging a poll loop — a clean error is safer + still plausible.
 * ========================================================================== */

extern int lucas_copy_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                  void *buf, size_t n);
extern int64_t lucas_sys_clone(lucas_state_t *, uint64_t, uint64_t, uint64_t,
                               uint64_t, uint64_t, uint64_t);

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
