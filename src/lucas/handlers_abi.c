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
