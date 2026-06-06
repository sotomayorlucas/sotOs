/*
 * sotOs · LUCAS · musl sysroot VFS backend (tcc-libc).
 * Mounts the read-only musl tree at "/usr": /usr/include/* + /usr/lib/*.
 * Reads the entry table once (lazy-init) and serves open/read/stat/getdents
 * from the baked tree in sotfs.img [64,112 MiB) via virtio_blk_read_sector.
 */
#include <lucas/backends_sysroot.h>
#include <lucas/vfs.h>
#include <sotfs/layout.h>
#include <sotfs/sysroot.h>
#include <sotfs/storage_virtio_blk.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

static sotfs_sysroot_header_t g_hdr;
static sotfs_sysroot_entry_t  g_entries[SOTFS_SYSROOT_MAX_ENTRIES];
static int g_initialized = 0, g_ready = 0;

static int sysroot_lazy_init(void)
{
    if (g_initialized) return g_ready ? 0 : -2;
    g_initialized = 1;

    uint8_t sec[512];
    uint64_t base = (uint64_t)SOTFS_SYSROOT_HEADER_OFFSET / 512u;
    if (virtio_blk_read_sector(base, sec) != 0) return -2;
    memcpy(&g_hdr, sec, sizeof(g_hdr));
    if (g_hdr.magic != SOTFS_SYSROOT_MAGIC) {
        printf("[sysroot] magic mismatch · got 0x%x · region not populated\n", g_hdr.magic);
        return -2;
    }
    if (g_hdr.count == 0 || g_hdr.count > SOTFS_SYSROOT_MAX_ENTRIES) return -2;

    /* Entry table follows the 16-byte header at SOTFS_SYSROOT_HEADER_OFFSET. */
    uint64_t tbl_off  = (uint64_t)SOTFS_SYSROOT_HEADER_OFFSET + sizeof(g_hdr);
    size_t   tbl_size = g_hdr.count * sizeof(sotfs_sysroot_entry_t);
    uint8_t *dst = (uint8_t *)g_entries;
    size_t got = 0;
    while (got < tbl_size) {
        uint64_t off = tbl_off + got;
        if (virtio_blk_read_sector(off / 512u, sec) != 0) return -2;
        size_t inner = (size_t)(off % 512u);
        size_t chunk = 512 - inner;
        if (chunk > tbl_size - got) chunk = tbl_size - got;
        memcpy(dst + got, sec + inner, chunk);
        got += chunk;
    }
    g_ready = 1;
    printf("[sysroot] ready · %u entries · mounted /usr\n", g_hdr.count);
    return 0;
}

/* Strip the leading '/' the VFS layer leaves on the mount-relative suffix. */
static const char *rel(const char *path) { return (path[0] == '/') ? path + 1 : path; }

static const sotfs_sysroot_entry_t *find(const char *relpath)
{
    for (uint32_t i = 0; i < g_hdr.count; ++i)
        if (strncmp(g_entries[i].path, relpath, SOTFS_SYSROOT_PATH_BYTES) == 0)
            return &g_entries[i];
    return NULL;
}

struct sysroot_handle { bool in_use; int entry_idx; };
#define SYSROOT_MAX_HANDLES 16
static struct sysroot_handle g_handles[SYSROOT_MAX_HANDLES];

static int op_open(void *b, const char *path, int flags, uint32_t mode, void **out)
{
    (void)b; (void)flags; (void)mode;
    if (sysroot_lazy_init() != 0) return -2;
    const char *r = rel(path);
    const sotfs_sysroot_entry_t *e = (*r == '\0') ? NULL : find(r);
    if (!e && *r != '\0') return -2;        /* ENOENT */
    int idx = e ? (int)(e - g_entries) : -1; /* -1 = the /usr root dir */
    for (int i = 0; i < SYSROOT_MAX_HANDLES; ++i)
        if (!g_handles[i].in_use) {
            g_handles[i].in_use = true; g_handles[i].entry_idx = idx;
            *out = &g_handles[i]; return 0;
        }
    return -24; /* EMFILE */
}

static int op_close(void *b, void *h)
{ (void)b; if (h) ((struct sysroot_handle *)h)->in_use = false; return 0; }

static int64_t op_read(void *b, void *h, void *buf, size_t count, int64_t cursor)
{
    (void)b;
    struct sysroot_handle *hd = (struct sysroot_handle *)h;
    if (!hd || !hd->in_use || hd->entry_idx < 0) return -9;
    const sotfs_sysroot_entry_t *e = &g_entries[hd->entry_idx];
    if (e->type != SOTFS_SYSROOT_TYPE_FILE) return -21; /* EISDIR */
    if (cursor < 0) return -22;
    if ((uint64_t)cursor >= e->size) return 0;
    uint64_t remaining = e->size - (uint64_t)cursor;
    if ((uint64_t)count > remaining) count = (size_t)remaining;
    uint64_t disk = e->offset + (uint64_t)cursor;
    size_t copied = 0; static uint8_t sec[512];
    extern void lucas_doom_probe(const char *tag);
    lucas_doom_probe("sysroot:op_read-entry");
    while (copied < count) {
        uint64_t s = disk / 512u; size_t inner = (size_t)(disk % 512u);
        if (virtio_blk_read_sector(s, sec) != 0) return -5;
        lucas_doom_probe("sysroot:after-blk-read");
        size_t chunk = 512 - inner;
        if (chunk > count - copied) chunk = count - copied;
        memcpy((uint8_t *)buf + copied, sec + inner, chunk);
        lucas_doom_probe("sysroot:after-memcpy-to-buf");
        copied += chunk; disk += chunk;
    }
    return (int64_t)copied;
}

static void fill_stat(const sotfs_sysroot_entry_t *e, struct lx_stat *out)
{
    memset(out, 0, sizeof(*out));
    if (!e || e->type == SOTFS_SYSROOT_TYPE_DIR) {
        out->st_mode = LX_S_IFDIR | 0555; out->st_nlink = 2;
    } else {
        out->st_mode = LX_S_IFREG | 0444; out->st_size = (int64_t)e->size;
        out->st_blocks = ((int64_t)e->size + 511) / 512; out->st_nlink = 1;
    }
    out->st_blksize = 4096; out->st_dev = 7; out->st_ino = 1;
}

static int op_stat(void *b, const char *path, struct lx_stat *out)
{
    (void)b;
    if (sysroot_lazy_init() != 0) return -2;
    const char *r = rel(path);
    if (*r == '\0') { fill_stat(NULL, out); return 0; }   /* /usr root */
    const sotfs_sysroot_entry_t *e = find(r);
    if (!e) return -2;
    fill_stat(e, out); return 0;
}

static int op_fstat(void *b, void *h, struct lx_stat *out)
{
    (void)b;
    struct sysroot_handle *hd = (struct sysroot_handle *)h;
    if (!hd || !hd->in_use) return -9;
    fill_stat(hd->entry_idx < 0 ? NULL : &g_entries[hd->entry_idx], out);
    return 0;
}

/* getdents: list entries whose parent dir == the open dir's relpath. */
static int64_t op_getdents(void *b, void *h, void *dirp, size_t count, int64_t *cursor)
{
    (void)b;
    struct sysroot_handle *hd = (struct sysroot_handle *)h;
    if (!hd || !hd->in_use || !cursor) return -22;
    const char *dir = (hd->entry_idx < 0) ? "" : g_entries[hd->entry_idx].path;
    size_t dirlen = strlen(dir);

    uint8_t *out = (uint8_t *)dirp; size_t written = 0;
    /* *cursor walks the entry table; we emit children of `dir` only. */
    while (*cursor < (int64_t)g_hdr.count) {
        const sotfs_sysroot_entry_t *e = &g_entries[*cursor];
        (*cursor)++;
        const char *p = e->path;
        /* child iff p starts with dir + "/" and has no further '/' after. */
        if (dirlen) {
            if (strncmp(p, dir, dirlen) != 0 || p[dirlen] != '/') continue;
            p += dirlen + 1;
        }
        if (*p == '\0' || strchr(p, '/')) continue;   /* skip self / grandchildren */
        size_t name_len = strlen(p) + 1;
        size_t reclen = (offsetof(struct lx_dirent64, d_name) + name_len + 7) & ~(size_t)7;
        if (written + reclen > count) { if (written == 0) return -22; (*cursor)--; break; }
        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino = (uint64_t)(*cursor); de->d_off = *cursor; de->d_reclen = (uint16_t)reclen;
        de->d_type = (e->type == SOTFS_SYSROOT_TYPE_DIR) ? LX_DT_DIR : LX_DT_REG;
        memcpy(de->d_name, p, name_len);
        written += reclen;
    }
    return (int64_t)written;
}

static const vfs_ops_t sysroot_ops = {
    .open = op_open, .close = op_close, .read = op_read, .write = NULL,
    .stat = op_stat, .fstat = op_fstat, .getdents = op_getdents, .readlink = NULL,
};

vfs_mount_t lucas_sysroot_mount(void)
{
    memset(g_handles, 0, sizeof(g_handles));
    /* Eagerly read the entry table so '[sysroot] ready · N entries · mounted /usr'
     * prints at boot (when vfs_install_defaults runs) rather than on the first
     * /usr open/stat.  virtio-blk is ready by mount time — backends_sotfs.c
     * relies on the same precondition for its boot-time graph-capacity print. */
    sysroot_lazy_init();
    return (vfs_mount_t){ .prefix = "/usr", .ops = &sysroot_ops, .backend_state = (void *)1 };
}
