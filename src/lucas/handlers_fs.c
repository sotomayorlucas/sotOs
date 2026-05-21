/*
 * sotOs · LUCAS · fs handlers · lucas_sys_write, lucas_sys_read.
 *
 * L1 only handles fd in {1, 2} for write (stdout/stderr → serial)
 * and fd == 0 for read (always returns 0 / EOF). No real fd table yet.
 *
 * NOTE: sel4utils_copy_from_vspace does not exist in this version of
 * seL4_libs. We use the manual fallback (Option B):
 *   1. vspace_get_cap(&st->client_vspace_abs, page_vaddr) → frame cap
 *   2. sel4utils_dup_and_map(vka, parent_vspace, cap, seL4_PageBits) → local ptr
 *   3. memcpy the relevant bytes
 *   4. sel4utils_unmap_dup to release the temporary mapping
 *
 * This is done one 4 KiB page at a time, spanning the exact byte range
 * [buf_vaddr, buf_vaddr + count).
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/vfs.h>

#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <sel4/sel4.h>
#include <stdio.h>
#include <string.h>

/* Output one byte to the serial console. seL4 debug build provides
 * seL4_DebugPutChar. */
static void serial_putc(char c)
{
#ifdef CONFIG_PRINTING
    seL4_DebugPutChar(c);
#else
    (void)c;
#endif
}

/* Copy a NUL-terminated C string from client_vaddr in the client's
 * vspace into the local `buf` (size `buf_size`).  Returns the string
 * length on success, or -1 on EFAULT.  Walks page-by-page to support
 * paths spanning page boundaries. */
int lucas_copy_cstr_from_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 char *buf, size_t buf_size) {
    if (buf_size == 0) return -1;
    size_t out = 0;
    while (out < buf_size - 1) {
        uintptr_t addr = client_vaddr + out;
        uintptr_t page_base = addr & ~0xFFFUL;
        size_t   off_in_page = (size_t)(addr - page_base);
        size_t   in_page_remaining = 4096 - off_in_page;
        if (in_page_remaining > buf_size - 1 - out) {
            in_page_remaining = buf_size - 1 - out;
        }

        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) {
            printf("[lucas] copy_cstr: no frame at 0x%lx\n",
                   (unsigned long)page_base);
            return -1;
        }
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) return -1;
        const char *src = (const char *)local + off_in_page;
        for (size_t i = 0; i < in_page_remaining; ++i) {
            char c = src[i];
            buf[out++] = c;
            if (c == '\0') {
                sel4utils_unmap_dup(st->vka, st->parent_vspace,
                                    local, seL4_PageBits);
                return (int)(out - 1);
            }
        }
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    }
    buf[buf_size - 1] = '\0';
    return (int)(buf_size - 1);
}

int64_t lucas_sys_write(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                        uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;

    if (fd != 1 && fd != 2) {
        return -(int64_t)LX_EBADF;
    }
    if (count == 0) {
        return 0;
    }

    const size_t page_sz = (size_t)1 << seL4_PageBits; /* 4096 */
    size_t total_written = 0;

    while (total_written < (size_t)count) {
        uintptr_t cur_vaddr  = buf_vaddr + total_written;
        uintptr_t page_base  = cur_vaddr & ~(page_sz - 1);
        size_t    page_off   = cur_vaddr - page_base;
        size_t    remaining  = (size_t)count - total_written;
        size_t    this_chunk = remaining < (page_sz - page_off)
                               ? remaining : (page_sz - page_off);

        /* Step 1: look up the frame cap in the client's vspace. */
        seL4_CPtr frame_cap = vspace_get_cap(&st->client_vspace_abs,
                                              (void *)page_base);
        if (frame_cap == seL4_CapNull) {
            ZF_LOGE("[lucas] sys_write: vspace_get_cap failed for vaddr 0x%lx",
                    (unsigned long)page_base);
            return -(int64_t)LX_EFAULT;
        }

        /* Step 2: duplicate + map the frame into our (parent) vspace. */
        void *mapped = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                              frame_cap, seL4_PageBits);
        if (mapped == NULL) {
            ZF_LOGE("[lucas] sys_write: sel4utils_dup_and_map failed");
            return -(int64_t)LX_EFAULT;
        }

        /* Step 3: emit bytes to serial. */
        const char *src = (const char *)mapped + page_off;
        for (size_t i = 0; i < this_chunk; ++i) {
            serial_putc(src[i]);
        }

        /* Step 4: unmap (and free the duplicated cap). */
        sel4utils_unmap_dup(st->vka, st->parent_vspace, mapped, seL4_PageBits);

        total_written += this_chunk;
    }

    return (int64_t)total_written;
}

int64_t lucas_sys_read(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                       uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)st; (void)buf_vaddr; (void)count;
    (void)_a3; (void)_a4; (void)_a5;

    if (fd != 0) {
        return -(int64_t)LX_EBADF;
    }
    /* L1: stdin is always EOF. */
    return 0;
}

static int alloc_fd(lucas_state_t *st) {
    for (int i = 3; i < LUCAS_MAX_FDS; ++i) {
        if (st->fds[i].mount == NULL && !st->fds[i].is_std) return i;
    }
    return -1;
}

int64_t lucas_sys_open(lucas_state_t *st, uint64_t path_vaddr,
                       uint64_t flags, uint64_t mode,
                       uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    int slen = lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path));
    if (slen < 0) return -(int64_t)LX_EFAULT;

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->open) return -(int64_t)2;  /* -ENOENT */

    void *handle = NULL;
    int rc = m->ops->open(m->backend_state, suffix, (int)flags,
                           (uint32_t)mode, &handle);
    if (rc < 0) return (int64_t)rc;

    int fd = alloc_fd(st);
    if (fd < 0) {
        if (m->ops->close) m->ops->close(m->backend_state, handle);
        return -(int64_t)24;  /* -EMFILE */
    }
    st->fds[fd].mount  = m;
    st->fds[fd].handle = handle;
    st->fds[fd].cursor = 0;
    st->fds[fd].flags  = (int)flags;
    st->fds[fd].is_std = false;
    printf("[lucas] open('%s', flags=0x%lx) -> fd=%d\n", path,
           (unsigned long)flags, fd);
    return (int64_t)fd;
}

int64_t lucas_sys_close(lucas_state_t *st, uint64_t fd,
                        uint64_t _a1, uint64_t _a2, uint64_t _a3,
                        uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (e->is_std) {
        e->is_std = false;
        return 0;
    }
    if (!e->mount) return -(int64_t)LX_EBADF;
    int rc = 0;
    if (e->mount->ops->close) {
        rc = e->mount->ops->close(e->mount->backend_state, e->handle);
    }
    e->mount  = NULL;
    e->handle = NULL;
    e->cursor = 0;
    return (int64_t)rc;
}

/* Copy `size` bytes from local `src_buf` into the client's vspace at
 * client_vaddr.  Returns 0 on success, -1 on EFAULT.  Walks page-by-page. */
int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                         const void *src_buf, size_t size) {
    const uint8_t *src = src_buf;
    size_t copied = 0;
    while (copied < size) {
        uintptr_t addr = client_vaddr + copied;
        uintptr_t page_base = addr & ~0xFFFUL;
        size_t off = (size_t)(addr - page_base);
        size_t in_page = 4096 - off;
        if (in_page > size - copied) in_page = size - copied;
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) return -1;
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) return -1;
        memcpy((uint8_t *)local + off, src + copied, in_page);
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
        copied += in_page;
    }
    return 0;
}

int64_t lucas_sys_stat(lucas_state_t *st, uint64_t path_vaddr,
                       uint64_t out_statbuf, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path)) < 0)
        return -(int64_t)LX_EFAULT;

    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->stat) return -(int64_t)2;  /* -ENOENT */

    struct lx_stat sb;
    int rc = m->ops->stat(m->backend_state, suffix, &sb);
    if (rc < 0) return (int64_t)rc;

    return lucas_copy_to_client(st, out_statbuf, &sb, sizeof(sb))
            ? -(int64_t)LX_EFAULT : 0;
}

int64_t lucas_sys_fstat(lucas_state_t *st, uint64_t fd, uint64_t out_statbuf,
                        uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    struct lx_stat sb;
    memset(&sb, 0, sizeof(sb));
    if (e->is_std) {
        sb.st_mode = LX_S_IFCHR | 0666;
        sb.st_rdev = 0x500 + fd;
        sb.st_blksize = 4096;
        sb.st_nlink = 1;
    } else if (e->mount && e->mount->ops->fstat) {
        int rc = e->mount->ops->fstat(e->mount->backend_state, e->handle, &sb);
        if (rc < 0) return (int64_t)rc;
    } else {
        return -(int64_t)LX_EBADF;
    }
    return lucas_copy_to_client(st, out_statbuf, &sb, sizeof(sb))
            ? -(int64_t)LX_EFAULT : 0;
}

/* newfstatat(dirfd, path, statbuf, flags) · L2 ignores dirfd and flags. */
int64_t lucas_sys_newfstatat(lucas_state_t *st, uint64_t dirfd, uint64_t path_vaddr,
                              uint64_t statbuf, uint64_t flags,
                              uint64_t _a4, uint64_t _a5) {
    (void)dirfd; (void)flags; (void)_a4; (void)_a5;
    return lucas_sys_stat(st, path_vaddr, statbuf, 0, 0, 0, 0);
}

int64_t lucas_sys_lseek(lucas_state_t *st, uint64_t fd, uint64_t offset,
                        uint64_t whence, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->mount && !e->is_std) return -(int64_t)LX_EBADF;
    if (e->is_std) return -(int64_t)29;  /* -ESPIPE */
    int64_t new_cursor;
    switch (whence) {
        case 0:  new_cursor = (int64_t)offset; break;             /* SEEK_SET */
        case 1:  new_cursor = e->cursor + (int64_t)offset; break;  /* SEEK_CUR */
        case 2:  return -(int64_t)22;                              /* SEEK_END · L2 defers */
        default: return -(int64_t)22;                              /* -EINVAL */
    }
    if (new_cursor < 0) return -(int64_t)22;
    e->cursor = new_cursor;
    return new_cursor;
}

int64_t lucas_sys_getdents64(lucas_state_t *st, uint64_t fd, uint64_t dirp_vaddr,
                              uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->mount || !e->mount->ops->getdents) return -(int64_t)LX_EBADF;

    /* Allocate a local bounded buffer · 2 KiB is enough for most dir
     * snapshots; client may need multiple syscalls if the dir is huge. */
    static uint8_t local[2048];
    size_t local_count = count < sizeof(local) ? count : sizeof(local);

    int64_t got = e->mount->ops->getdents(e->mount->backend_state,
                                           e->handle, local,
                                           local_count, &e->cursor);
    if (got < 0) return got;
    if (got == 0) return 0;

    if (lucas_copy_to_client(st, dirp_vaddr, local, (size_t)got))
        return -(int64_t)LX_EFAULT;
    return got;
}

int64_t lucas_sys_access(lucas_state_t *st, uint64_t path_vaddr,
                         uint64_t mode, uint64_t _a2, uint64_t _a3,
                         uint64_t _a4, uint64_t _a5) {
    (void)mode; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path)) < 0)
        return -(int64_t)LX_EFAULT;
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->stat) return -(int64_t)2;
    struct lx_stat sb;
    int rc = m->ops->stat(m->backend_state, suffix, &sb);
    if (rc < 0) return (int64_t)rc;
    return 0;
}

int64_t lucas_sys_readlink(lucas_state_t *st, uint64_t path_vaddr,
                           uint64_t buf_vaddr, uint64_t size,
                           uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    char path[LUCAS_PATH_MAX];
    if (lucas_copy_cstr_from_client(st, path_vaddr, path, sizeof(path)) < 0)
        return -(int64_t)LX_EFAULT;
    const char *suffix;
    const vfs_mount_t *m = vfs_resolve(st, path, &suffix);
    if (!m || !m->ops->readlink) return -(int64_t)22;
    char local[256];
    int got = m->ops->readlink(m->backend_state, suffix, local,
                                (size < sizeof(local) ? size : sizeof(local)));
    if (got < 0) return (int64_t)got;
    if (lucas_copy_to_client(st, buf_vaddr, local, (size_t)got))
        return -(int64_t)LX_EFAULT;
    return got;
}

/* === L2 fcntl stub ====================================================== */

int64_t lucas_sys_fcntl(lucas_state_t *st, uint64_t fd, uint64_t cmd,
                        uint64_t arg, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)arg; (void)_a3; (void)_a4; (void)_a5;
    if (fd >= LUCAS_MAX_FDS) return -(int64_t)LX_EBADF;
    lucas_fd_t *e = &st->fds[fd];
    if (!e->mount && !e->is_std) return -(int64_t)LX_EBADF;
    switch (cmd) {
        case 1:  /* F_GETFD */
        case 2:  /* F_SETFD · ignore CLOEXEC for L2 */
            return 0;
        case 3:  /* F_GETFL */
            return e->flags;
        case 4:  /* F_SETFL */
            e->flags = (int)arg;
            return 0;
        case 0:  /* F_DUPFD */
        case 1030: /* F_DUPFD_CLOEXEC */
            /* L2: not implementing dup-via-fcntl; busybox typically uses dup2 */
            return -(int64_t)22;  /* -EINVAL */
        default:
            return 0;  /* unknown cmd · permissive */
    }
}

/* === L2 writev: scatter-gather write ====================================== */

struct lx_iovec { uint64_t iov_base; uint64_t iov_len; };

int64_t lucas_sys_writev(lucas_state_t *st, uint64_t fd, uint64_t iov_vaddr,
                         uint64_t iovcnt, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)_a3; (void)_a4; (void)_a5;
    if (fd != 1 && fd != 2) return -(int64_t)LX_EBADF;
    if (iovcnt == 0) return 0;
    if (iovcnt > 32) iovcnt = 32;  /* L2 bounded · matches IOV_MAX expectation */

    /* Copy the iovec array from client vspace into a local buffer. */
    struct lx_iovec local_iovs[32];
    if (lucas_copy_cstr_from_client(st, iov_vaddr, (char *)local_iovs,
                                     sizeof(struct lx_iovec) * iovcnt) < 0) {
        /* lucas_copy_cstr stops at NUL · for binary data we need a raw copy. */
    }
    /* Raw copy via memcpy from a dup_and_map of the iovec page. */
    {
        uintptr_t addr = (uintptr_t)iov_vaddr;
        uintptr_t page_base = addr & ~0xFFFUL;
        size_t   off = (size_t)(addr - page_base);
        size_t   want = sizeof(struct lx_iovec) * iovcnt;
        if (off + want > 4096) want = 4096 - off;  /* L2: don't cross pages */
        seL4_CPtr frame = vspace_get_cap(&st->client_vspace_abs, (void *)page_base);
        if (!frame) return -(int64_t)LX_EFAULT;
        void *local = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                             frame, seL4_PageBits);
        if (!local) return -(int64_t)LX_EFAULT;
        memcpy(local_iovs, (uint8_t *)local + off, want);
        sel4utils_unmap_dup(st->vka, st->parent_vspace, local, seL4_PageBits);
    }

    int64_t total = 0;
    for (uint64_t i = 0; i < iovcnt; ++i) {
        if (local_iovs[i].iov_len == 0) continue;
        int64_t n = lucas_sys_write(st, fd, local_iovs[i].iov_base,
                                     local_iovs[i].iov_len, 0, 0, 0);
        if (n < 0) {
            if (total > 0) return total;
            return n;
        }
        total += n;
        if ((uint64_t)n < local_iovs[i].iov_len) break;  /* short write */
    }
    return total;
}
