/*
 * sotOs · LUCAS L2 · static VFS backend.
 *
 * Hardcoded content for /etc/passwd, /etc/hostname, /etc/os-release,
 * /etc/group, /proc/version, etc. Identity is Alpine-coherent for L2
 * (the userland we ship in L2 is Alpine busybox). The profile system
 * (L5) will let us switch to Ubuntu/Debian later.
 */

#include <lucas/vfs.h>
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

/* === Static entries (path, content, size, mode, dirent_type). === */
typedef struct {
    const char *path;
    const char *content;
    size_t      size;
    uint32_t    mode;
    uint8_t     dirent_type;
} static_entry_t;

static const char etc_passwd[] =
    "root:x:0:0:root:/root:/bin/ash\n"
    "lucas:x:1000:1000:Linux user:/home/lucas:/bin/ash\n";

static const char etc_hostname[] = "alpine-host\n";

static const char etc_group[] =
    "root:x:0:\n"
    "wheel:x:10:root\n"
    "users:x:100:lucas\n";

static const char etc_os_release[] =
    "NAME=\"Alpine Linux\"\n"
    "ID=alpine\n"
    "VERSION_ID=3.18.4\n"
    "PRETTY_NAME=\"Alpine Linux v3.18\"\n"
    "HOME_URL=\"https://alpinelinux.org/\"\n"
    "BUG_REPORT_URL=\"https://gitlab.alpinelinux.org/alpine/aports/issues\"\n";

static const char etc_resolv_conf[] =
    "nameserver 1.1.1.1\nnameserver 8.8.8.8\n";

static const char proc_version[] =
    "Linux version 6.1.0 (root@build) (gcc) "
    "#1 SMP PREEMPT_DYNAMIC Wed May 21 2026\n";

static const char proc_cpuinfo[] =
    "processor\t: 0\n"
    "vendor_id\t: GenuineIntel\n"
    "model name\t: Intel(R) Xeon(R) CPU E5-2680 v3 @ 2.50GHz\n"
    "cpu family\t: 6\n"
    "cpu MHz\t\t: 2500.000\n"
    "cache size\t: 30720 KB\n"
    "siblings\t: 1\n"
    "cpu cores\t: 1\n"
    "\n";

static const char proc_meminfo[] =
    "MemTotal:        2097152 kB\n"
    "MemFree:         1572864 kB\n"
    "MemAvailable:    1572864 kB\n"
    "Buffers:               0 kB\n"
    "Cached:                0 kB\n";

static const char etc_alpine_release[] = "3.18.4\n";
static const char etc_shells[]         = "/bin/sh\n/bin/ash\n";

#define ENTRY(path_, content_, mode_, type_) \
    { (path_), (content_), sizeof(content_) - 1, (mode_), (type_) }

/* L3b-T6: stub content for busybox applet symlinks in /bin.
 * These appear as regular files (mode 0755 executable) so that access()
 * and stat() succeed.  The actual binary is loaded from CPIO by execve.c
 * (resolve_path maps them all to busybox-static.bin). */
static const char bin_busybox_stub[] = "";

static const static_entry_t entries[] = {
    /* Directories first · listed for getdents on their parents. */
    ENTRY("/etc",                "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/proc",               "",                 LX_S_IFDIR | 0555, LX_DT_DIR),
    ENTRY("/bin",                "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/sbin",               "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/usr",                "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/usr/bin",            "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home",               "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    ENTRY("/home/lucas",         "",                 LX_S_IFDIR | 0755, LX_DT_DIR),
    /* /bin busybox applets (stub · execve maps them to busybox-static.bin). */
    ENTRY("/bin/busybox",        bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/sh",             bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ash",            bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/ls",             bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/grep",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/cat",            bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/echo",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/printf",         bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/test",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/true",           bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/bin/false",          bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/busybox",    bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/ls",         bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    ENTRY("/usr/bin/grep",       bin_busybox_stub,   LX_S_IFREG | 0755, LX_DT_REG),
    /* Files. */
    ENTRY("/etc/passwd",         etc_passwd,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/group",          etc_group,          LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/hostname",       etc_hostname,       LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/os-release",     etc_os_release,     LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/alpine-release", etc_alpine_release, LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/resolv.conf",    etc_resolv_conf,    LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/etc/shells",         etc_shells,         LX_S_IFREG | 0644, LX_DT_REG),
    ENTRY("/proc/version",       proc_version,       LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/cpuinfo",       proc_cpuinfo,       LX_S_IFREG | 0444, LX_DT_REG),
    ENTRY("/proc/meminfo",       proc_meminfo,       LX_S_IFREG | 0444, LX_DT_REG),
};
#define ENTRIES_COUNT (sizeof(entries) / sizeof(entries[0]))

/* Open handle: pointer to the matched entry · cursor lives in fds[fd].cursor. */
typedef struct {
    const static_entry_t *entry;
    size_t                next_child_idx;  /* getdents iterator state */
} static_handle_t;

/* Bounded pool of open handles. */
#define LUCAS_STATIC_MAX_OPEN  16
static static_handle_t handle_pool[LUCAS_STATIC_MAX_OPEN];

static const static_entry_t *find_entry(const char *path) {
    for (size_t i = 0; i < ENTRIES_COUNT; ++i) {
        if (strcmp(entries[i].path, path) == 0) return &entries[i];
    }
    return NULL;
}

/* For directory iteration: enumerate entries whose path is "<dir>/X"
 * where X has no further '/'. */
static bool is_direct_child_of(const char *parent, const char *path) {
    size_t plen = strlen(parent);
    if (plen == 1 && parent[0] == '/') {
        if (path[0] != '/') return false;
        const char *rest = path + 1;
        return *rest != '\0' && strchr(rest, '/') == NULL;
    }
    if (strncmp(path, parent, plen) != 0) return false;
    if (path[plen] != '/') return false;
    const char *rest = path + plen + 1;
    return *rest != '\0' && strchr(rest, '/') == NULL;
}

static const char *basename_of(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                    void **out_handle) {
    (void)backend; (void)flags; (void)mode;
    const static_entry_t *e = find_entry(path);
    if (!e) return -2;  /* -ENOENT */
    for (size_t i = 0; i < LUCAS_STATIC_MAX_OPEN; ++i) {
        if (handle_pool[i].entry == NULL) {
            handle_pool[i].entry = e;
            handle_pool[i].next_child_idx = 0;
            *out_handle = &handle_pool[i];
            return 0;
        }
    }
    return -24;  /* -EMFILE */
}

static int op_close(void *backend, void *handle) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h) return -9;  /* -EBADF */
    h->entry = NULL;
    return 0;
}

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    const static_entry_t *e = h->entry;
    if ((e->mode & LX_S_IFMT) == LX_S_IFDIR) {
        return -21;  /* -EISDIR · client must use getdents */
    }
    if (cursor >= (int64_t)e->size) return 0;
    size_t avail = e->size - (size_t)cursor;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, e->content + cursor, to_copy);
    return (int64_t)to_copy;
}

static int op_stat(void *backend, const char *path, struct lx_stat *out) {
    (void)backend;
    const static_entry_t *e = find_entry(path);
    if (!e) return -2;  /* -ENOENT */
    memset(out, 0, sizeof(*out));
    out->st_mode    = e->mode;
    out->st_size    = (int64_t)e->size;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)e->size + 511) / 512;
    out->st_nlink   = 1;
    out->st_uid     = 0;
    out->st_gid     = 0;
    out->st_dev     = 1;
    out->st_ino     = (uint64_t)(e - entries) + 1;
    return 0;
}

static int op_fstat(void *backend, void *handle, struct lx_stat *out) {
    (void)backend;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    return op_stat(backend, h->entry->path, out);
}

static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor) {
    (void)backend; (void)cursor;
    static_handle_t *h = handle;
    if (!h || !h->entry) return -9;
    if ((h->entry->mode & LX_S_IFMT) != LX_S_IFDIR) return -20;  /* -ENOTDIR */

    uint8_t *out = dirp;
    size_t written = 0;

    while (h->next_child_idx < ENTRIES_COUNT) {
        const static_entry_t *child = &entries[h->next_child_idx];
        if (!is_direct_child_of(h->entry->path, child->path)) {
            ++h->next_child_idx;
            continue;
        }
        const char *name = basename_of(child->path);
        size_t name_len = strlen(name) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~7UL;
        if (written + reclen > count) break;
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = (uint64_t)(child - entries) + 1;
        de->d_off    = (int64_t)(h->next_child_idx + 1);
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = child->dirent_type;
        memcpy(de->d_name, name, name_len);
        written += reclen;
        ++h->next_child_idx;
    }
    return (int64_t)written;
}

static int op_readlink(void *backend, const char *path, char *buf, size_t size) {
    (void)backend; (void)path; (void)buf; (void)size;
    return -22;  /* -EINVAL · no symlinks in static_vfs L2 */
}

static int64_t op_write_stub(void *backend, void *handle, const void *buf,
                              size_t count, int64_t cursor) {
    (void)backend; (void)handle; (void)buf; (void)count; (void)cursor;
    return -1;  /* read-only */
}

const vfs_ops_t vfs_static_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write_stub,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
};

void *vfs_static_state(void) {
    /* Backend state is file-scope global (handle_pool, entries).
     * Return non-NULL so 'absent backend' checks don't fire. */
    return (void *)1;
}
