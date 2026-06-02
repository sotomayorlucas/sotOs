/*
 * sotOs · LUCAS L2 · proc VFS backend.
 *
 * Synthesizes per-pid entries under /proc. In L2 we only support a
 * handful: /proc/self/cmdline, /proc/self/exe (symlink), /proc/self
 * directory listing. More entries arrive in L3 with the orchestrator.
 *
 * IMPORTANT (per spec Section 7.5): /proc/self/maps will be synthesized
 * to look like a credible Linux process map · NOT exposing seL4 frames.
 * That's L3 work; L2 returns ENOENT for /proc/self/maps so we don't
 * fingerprint sotOs accidentally.
 */

#include <lucas/vfs.h>
#include "state.h"
#include <string.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <sotos/pidrand.h>   /* P3 · seed st->display_pid for /self/status Pid */

/* Per-companion state pointer · so the backend can read st->fake_pid. */
typedef struct {
    struct lucas_state *st;
} proc_state_t;

typedef struct {
    int   kind;        /* 1 = cmdline, 2 = exe (symlink target), 3 = self dir, 4 = maps, 5 = status */
    int64_t inode;
    char  buf[1024];
    size_t buf_len;
    size_t cursor_dir;  /* getdents iterator */
} proc_handle_t;

#define LUCAS_PROC_MAX_OPEN 8
static proc_handle_t proc_pool[LUCAS_PROC_MAX_OPEN];
static proc_state_t  proc_state_singleton;

/* /proc/self/ direct children we expose for getdents. */
static const struct { const char *name; uint8_t type; } proc_self_children[] = {
    { "cmdline", LX_DT_REG },
    { "exe",     LX_DT_LNK },
    { "status",  LX_DT_REG },
    { "maps",    LX_DT_REG },
};
#define PROC_SELF_CHILDREN_N (sizeof(proc_self_children)/sizeof(proc_self_children[0]))

static int alloc_handle(int kind, proc_handle_t **out) {
    for (size_t i = 0; i < LUCAS_PROC_MAX_OPEN; ++i) {
        if (proc_pool[i].kind == 0) {
            proc_pool[i].kind = kind;
            proc_pool[i].cursor_dir = 0;
            proc_pool[i].buf_len = 0;
            *out = &proc_pool[i];
            return 0;
        }
    }
    return -24;
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                    void **out_handle) {
    (void)flags; (void)mode;
    proc_handle_t *h = NULL;

    /* path is the suffix after "/proc"; e.g. "/", "/self", "/self/cmdline". */
    if (strcmp(path, "/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 1000;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self") == 0 || strcmp(path, "/self/") == 0) {
        int rc = alloc_handle(3, &h);
        if (rc) return rc;
        h->inode = 2000;
        *out_handle = h;
        return 0;
    }
    if (strcmp(path, "/self/cmdline") == 0) {
        int rc = alloc_handle(1, &h);
        if (rc) return rc;
        /* For L2 hardcode "busybox\0" · when orchestrator lands we read
         * argv from the client. */
        const char synth[] = "busybox\0";
        memcpy(h->buf, synth, sizeof(synth));
        h->buf_len = sizeof(synth);
        *out_handle = h;
        return 0;
    }
    /* /self/maps · synthesize a credible Linux-format /proc/self/maps.
     * Per spec Section 7.5: never expose seL4 frame addresses. */
    if (strcmp(path, "/self/maps") == 0) {
        int rc = alloc_handle(4 /* kind=maps */, &h);
        if (rc) return rc;

        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = ps ? ps->st : NULL;

        char *mbuf = h->buf;
        int total = 0;
        int n;

        /* TEXT (read-execute) · canonical Linux x86-64 text range */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "00400000-00500000 r-xp 00000000 08:01 1001       /bin/busybox\n");
        total += n;

        /* DATA (read-write) */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "00600000-00800000 rw-p 00200000 08:01 1001       /bin/busybox\n");
        total += n;

        /* BRK / heap · only emit if brk has been grown */
        if (st && st->brk_top > st->brk_base && st->brk_base > 0) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0           [heap]\n",
                         (unsigned long)st->brk_base,
                         (unsigned long)((st->brk_top + 0xFFFUL) & ~0xFFFUL));
            total += n;
        }

        /* MMAP region · only emit if mmap has been used */
        if (st && st->mmap_high_water > 0x40000000UL) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0\n",
                         0x40000000UL,
                         (unsigned long)st->mmap_high_water);
            total += n;
        }

        /* STACK */
        if (st && st->stack_top > 0) {
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "%08lx-%08lx rw-p 00000000 00:00 0           [stack]\n",
                         (unsigned long)(st->stack_top - 16 * 4096),
                         (unsigned long)((st->stack_top + 0xFFFUL) & ~0xFFFUL));
            total += n;
        } else {
            /* Fallback stack entry when st is unavailable */
            n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                         "0fff0000-10000000 rw-p 00000000 00:00 0           [stack]\n");
            total += n;
        }

        /* Synthetic VDSO entries (expected by many Linux-aware probers) */
        n = snprintf(mbuf + total, sizeof(h->buf) - (size_t)total,
                     "7ffff7ffd000-7ffff7ffe000 r--p 00000000 00:00 0           [vvar]\n"
                     "7ffff7ffe000-7ffff7fff000 r-xp 00000000 00:00 0           [vdso]\n");
        total += n;

        h->buf_len = (size_t)total;
        *out_handle = h;
        printf("[proc_vfs] open /self/maps · synthesized %d bytes\n", total);
        return 0;
    }

    /* /self/status · synthesize a credible Linux-format /proc/self/status.
     * P3 anti-debug fidelity: TracerPid:0 (untraced) + Pid == display_pid so a
     * prober comparing status-Pid to getpid() sees a consistent identity. */
    if (strcmp(path, "/self/status") == 0) {
        int rc = alloc_handle(5 /* kind=status */, &h);
        if (rc) return rc;

        proc_state_t *ps = (proc_state_t *)backend;
        struct lucas_state *st = ps ? ps->st : NULL;

        /* Mirror getpid's lazy display_pid seeding so the value matches
         * exactly what the client's getpid() returns. */
        uint32_t pid = 1;
        if (st) {
            if (st->display_pid == 0)
                st->display_pid = sotos_pid_display((uint32_t)st->fake_pid);
            pid = st->display_pid;
        }

        int total = snprintf(h->buf, sizeof(h->buf),
                     "Name:\tsotsh\n"
                     "State:\tR (running)\n"
                     "Tgid:\t%u\n"
                     "Pid:\t%u\n"
                     "PPid:\t1\n"
                     "TracerPid:\t0\n"
                     "Uid:\t0\t0\t0\t0\n"
                     "Gid:\t0\t0\t0\t0\n"
                     "VmRSS:\t  2048 kB\n"
                     "Threads:\t1\n",
                     pid, pid);
        h->buf_len = (total > 0) ? (size_t)total : 0;
        *out_handle = h;
        printf("[proc_vfs] open /self/status · synthesized %d bytes (Pid=%u)\n",
               total, pid);
        return 0;
    }

    /* /self/exe is a symlink · client should call readlink, not open. */
    return -2;  /* -ENOENT */
}

static int op_close(void *backend, void *handle) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    h->kind = 0;
    return 0;
}

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;  /* -EBADF */
    if (h->kind != 1 && h->kind != 4 && h->kind != 5) return -9;  /* only cmdline/maps/status support read */
    if (cursor >= (int64_t)h->buf_len) return 0;
    size_t avail = h->buf_len - (size_t)cursor;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, h->buf + cursor, to_copy);
    return (int64_t)to_copy;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out) {
    (void)backend;
    memset(out, 0, sizeof(*out));
    if (strcmp(path, "/") == 0 || strcmp(path, "/self") == 0) {
        out->st_mode    = LX_S_IFDIR | 0555;
        out->st_nlink   = 2;
        out->st_blksize = 4096;
        return 0;
    }
    if (strcmp(path, "/self/cmdline") == 0 ||
        strcmp(path, "/self/status") == 0  ||
        strcmp(path, "/self/maps") == 0) {
        out->st_mode    = LX_S_IFREG | 0444;
        out->st_size    = 0;   /* /proc files lie about size */
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    if (strcmp(path, "/self/exe") == 0) {
        out->st_mode    = LX_S_IFLNK | 0777;
        out->st_size    = 16;
        out->st_blksize = 4096;
        out->st_nlink   = 1;
        return 0;
    }
    return -2;
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out) {
    (void)backend;
    proc_handle_t *h = handle;
    if (!h) return -9;
    memset(out, 0, sizeof(*out));
    /* kind 1=cmdline (REG), 3=directory (DIR), 4=maps (REG).  Python's
     * open() in text mode rejects directories (errno EISDIR) when fstat
     * reports S_IFDIR · classify kind 4 (synthetic /self/maps) and kind 5
     * (synthetic /self/status) as REG. */
    if (h->kind == 1 || h->kind == 4 || h->kind == 5) {
        out->st_mode = LX_S_IFREG | 0444;
        out->st_size = (h->buf_len > 0) ? (int64_t)h->buf_len : 0;
    } else {
        out->st_mode = LX_S_IFDIR | 0555;
    }
    out->st_nlink   = 1;
    out->st_blksize = 4096;
    return 0;
}

static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor) {
    (void)backend; (void)cursor;
    proc_handle_t *h = handle;
    if (!h || h->kind != 3) return -20;

    uint8_t *out = dirp;
    size_t written = 0;
    while (h->cursor_dir < PROC_SELF_CHILDREN_N) {
        const char *name = proc_self_children[h->cursor_dir].name;
        uint8_t type     = proc_self_children[h->cursor_dir].type;
        size_t name_len = strlen(name) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
        if (written + reclen > count) break;
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = 3000 + h->cursor_dir;
        de->d_off    = (int64_t)(h->cursor_dir + 1);
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = type;
        memcpy(de->d_name, name, name_len);
        written += reclen;
        ++h->cursor_dir;
    }
    return (int64_t)written;
}

static int op_readlink(void *backend, const char *path, char *buf, size_t size) {
    (void)backend;
    if (strcmp(path, "/self/exe") != 0) return -22;
    const char *target = "/bin/busybox";
    size_t tlen = strlen(target);
    if (tlen > size) tlen = size;
    memcpy(buf, target, tlen);
    return (int)tlen;
}

static int64_t op_write_stub(void *backend, void *handle, const void *buf,
                              size_t count, int64_t cursor) {
    (void)backend; (void)handle; (void)buf; (void)count; (void)cursor;
    return -22;
}

const vfs_ops_t vfs_proc_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write_stub,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
};

void *vfs_proc_state(struct lucas_state *st) {
    proc_state_singleton.st = st;
    return &proc_state_singleton;
}
