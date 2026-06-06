/* Host unit test for the sysroot LNK runtime (backends_sysroot.c).
 *   cc -I include src/test/sysroot_lnk_unit/sysroot_lnk_unit.c \
 *      src/lucas/backends_sysroot.c -o /tmp/srlnk && /tmp/srlnk
 * Compiles the REAL backend against a synthetic in-memory sysroot region
 * (virtio_blk_read_sector stubbed below) and drives it through the public
 * vfs_ops surface (lucas_sysroot_mount).  Covers: bounded symlink follow
 * (chain of 7 resolves, 8 → -ELOOP, a↔b loop → -ELOOP), relative targets
 * (same dir + subdir parent join), absolute /usr/... + /lib/... alias
 * targets, "." / ".." normalization, link-to-DIR (stat + getdents through
 * it), dangling links (stat ENOENT but readlink verbatim), readlink
 * semantics (exact bytes, silent truncate, EINVAL on non-link, ENOENT),
 * open+read through a link (content + EOF clamp), open(O_NOFOLLOW) handle
 * to the link itself (fstat → IFLNK · the fill_stat LNK branch), and
 * getdents d_type REG/DIR/LNK. */
#include <lucas/backends_sysroot.h>
#include <lucas/vfs.h>
#include <sotfs/layout.h>
#include <sotfs/sysroot.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

static int fails = 0;
#define CHECK(c) do{ if(!(c)){printf("FAIL: %s (line %d)\n",#c,__LINE__);fails++;} }while(0)

#define LX_ENOENT  (-2)
#define LX_EINVAL  (-22)
#define LX_ELOOP   (-40)

/* ── synthetic in-memory sysroot region ─────────────────────────────────────
 * Models sotfs.img bytes [SYSROOT_OFFSET, SYSROOT_OFFSET + 512K table area
 * + 128K data ⇒ 32 4-KiB blob slots).  The blk stub serves zeroes outside it
 * (never fails), so the backend's sector math is exercised for real,
 * absolute offsets included. */
static uint8_t g_region[(512u + 128u) * 1024u];
#define REGION_BASE ((uint64_t)SOTFS_SYSROOT_OFFSET)

int virtio_blk_read_sector(uint64_t sector, void *out)
{
    uint64_t off = sector * 512u;
    memset(out, 0, 512);
    if (off >= REGION_BASE && off + 512u <= REGION_BASE + sizeof(g_region))
        memcpy(out, g_region + (off - REGION_BASE), 512);
    return 0;
}

void lucas_doom_probe(const char *tag) { (void)tag; }   /* op_read probe stub */

/* ── fixture builder · same wire shape as scripts/build-sysroot.sh ────────── */
static uint32_t g_count;
static uint64_t g_next_blob = (uint64_t)SOTFS_SYSROOT_DATA_OFFSET;

static void die(const char *msg)
{ printf("FATAL fixture overflow: %s\n", msg); __builtin_trap(); }

static void add_entry(const char *path, uint32_t type, uint64_t off, uint64_t size)
{
    size_t end = sizeof(sotfs_sysroot_header_t)
               + ((size_t)g_count + 1) * sizeof(sotfs_sysroot_entry_t);
    if (end > 512u * 1024u) die("entry table past the 512K header area");
    sotfs_sysroot_entry_t *e = (sotfs_sysroot_entry_t *)
        (g_region + sizeof(sotfs_sysroot_header_t)) + g_count++;
    memset(e, 0, sizeof(*e));
    snprintf(e->path, sizeof(e->path), "%s", path);
    e->type = type; e->offset = off; e->size = size;
}

static void add_dir(const char *path) { add_entry(path, SOTFS_SYSROOT_TYPE_DIR, 0, 0); }

static void add_blob(const char *path, uint32_t type, const void *data, size_t n)
{
    if (g_next_blob - REGION_BASE + n > sizeof(g_region))
        die("blob data past the synthetic region");
    memcpy(g_region + (g_next_blob - REGION_BASE), data, n);
    add_entry(path, type, g_next_blob, n);
    g_next_blob = (g_next_blob + n + 4095u) & ~4095ull;   /* 4 KiB-align next */
}

static void add_file(const char *path, const void *data, size_t n)
{ add_blob(path, SOTFS_SYSROOT_TYPE_FILE, data, n); }

static void add_link(const char *path, const char *target)
{ add_blob(path, SOTFS_SYSROOT_TYPE_LNK, target, strlen(target)); }

static void fixture_finalize(void)
{
    sotfs_sysroot_header_t *h = (sotfs_sysroot_header_t *)g_region;
    h->magic = SOTFS_SYSROOT_MAGIC; h->version = SOTFS_SYSROOT_VERSION;
    h->count = g_count;
}

int main(void)
{
    /* 700-byte payload mirrors the packer round-trip fixture */
    static uint8_t payload[700];
    for (int i = 0; i < 700; i++) payload[i] = "ELFDATA"[i % 7];

    add_dir("include");
    add_dir("lib");
    add_dir("lib/sub");
    add_file("lib/libvfsprobe.so.1", payload, sizeof(payload));
    add_link("lib/libvfsprobe.so", "libvfsprobe.so.1");        /* relative, same dir */
    add_file("lib/sub/nested.so", "NESTED", 6);
    add_link("lib/sub/nested-link.so", "nested.so");           /* relative, subdir */
    add_link("lib/sublink", "sub");                            /* link to a DIR */
    add_link("lib/abs", "/usr/lib/libvfsprobe.so.1");          /* absolute /usr */
    add_link("lib/alias", "/lib/libvfsprobe.so.1");            /* /lib alias */
    add_link("lib/updown", "sub/../libvfsprobe.so.1");         /* ".." collapse */
    add_link("lib/dotty", "./libvfsprobe.so.1");               /* "." drop */
    add_link("lib/dangling", "missing.so");                    /* dangling */
    add_link("lib/empty", "");                                 /* empty target */
    add_link("lib/h1", "libvfsprobe.so.1");                    /* chain h8→…→h1→file */
    add_link("lib/h2", "h1");
    add_link("lib/h3", "h2");
    add_link("lib/h4", "h3");
    add_link("lib/h5", "h4");
    add_link("lib/h6", "h5");
    add_link("lib/h7", "h6");                                  /* 7 hops · resolves */
    add_link("lib/h8", "h7");                                  /* 8 hops · ELOOP */
    add_link("lib/loop-a", "loop-b");                          /* a↔b loop */
    add_link("lib/loop-b", "loop-a");
    fixture_finalize();

    vfs_mount_t m = lucas_sysroot_mount();
    const vfs_ops_t *ops = m.ops;
    void *b = m.backend_state;
    struct lx_stat st;

    /* ── stat follows links (relative, subdir, absolute, normalized) ─────── */
    CHECK(ops->stat(b, "/lib/libvfsprobe.so", &st) == 0);
    CHECK((st.st_mode & LX_S_IFMT) == LX_S_IFREG && st.st_size == 700);
    CHECK(ops->stat(b, "/lib/sub/nested-link.so", &st) == 0);
    CHECK((st.st_mode & LX_S_IFMT) == LX_S_IFREG && st.st_size == 6);
    CHECK(ops->stat(b, "/lib/abs", &st) == 0 && st.st_size == 700);
    CHECK(ops->stat(b, "/lib/alias", &st) == 0 && st.st_size == 700);
    CHECK(ops->stat(b, "/lib/updown", &st) == 0 && st.st_size == 700);
    CHECK(ops->stat(b, "/lib/dotty", &st) == 0 && st.st_size == 700);

    /* link to a DIR · stat reports the directory */
    CHECK(ops->stat(b, "/lib/sublink", &st) == 0);
    CHECK((st.st_mode & LX_S_IFMT) == LX_S_IFDIR);

    /* mount root + plain dir + ENOENT */
    CHECK(ops->stat(b, "/", &st) == 0 && (st.st_mode & LX_S_IFMT) == LX_S_IFDIR);
    CHECK(ops->stat(b, "/lib/sub", &st) == 0 && (st.st_mode & LX_S_IFMT) == LX_S_IFDIR);
    CHECK(ops->stat(b, "/lib/missing", &st) == LX_ENOENT);

    /* ── bounded follow · exact boundary + loops + dangling ──────────────── */
    CHECK(ops->stat(b, "/lib/h7", &st) == 0 && st.st_size == 700);  /* 7 hops OK */
    CHECK(ops->stat(b, "/lib/h8", &st) == LX_ELOOP);                /* 8 hops → ELOOP */
    CHECK(ops->stat(b, "/lib/loop-a", &st) == LX_ELOOP);
    CHECK(ops->stat(b, "/lib/dangling", &st) == LX_ENOENT);         /* dangling ≠ ELOOP */
    CHECK(ops->stat(b, "/lib/empty", &st) == LX_ENOENT);            /* empty target ≠ parent dir */

    /* ── readlink · NO follow · verbatim target bytes ─────────────────────── */
    char buf[64];
    memset(buf, 0xAA, sizeof(buf));
    CHECK(ops->readlink(b, "/lib/libvfsprobe.so", buf, sizeof(buf)) == 16);
    CHECK(memcmp(buf, "libvfsprobe.so.1", 16) == 0);
    memset(buf, 0xAA, sizeof(buf));
    CHECK(ops->readlink(b, "/lib/libvfsprobe.so", buf, 4) == 4);    /* silent truncate */
    CHECK(memcmp(buf, "libv", 4) == 0 && (uint8_t)buf[4] == 0xAA);  /* no overwrite past size */
    CHECK(ops->readlink(b, "/lib/dangling", buf, sizeof(buf)) == 10);
    CHECK(memcmp(buf, "missing.so", 10) == 0);                      /* dangling still readable */
    CHECK(ops->readlink(b, "/lib/h8", buf, sizeof(buf)) == 2);      /* the link itself, no follow */
    CHECK(memcmp(buf, "h7", 2) == 0);
    CHECK(ops->readlink(b, "/lib/libvfsprobe.so.1", buf, sizeof(buf)) == LX_EINVAL);
    CHECK(ops->readlink(b, "/lib", buf, sizeof(buf)) == LX_EINVAL);
    CHECK(ops->readlink(b, "/lib/missing", buf, sizeof(buf)) == LX_ENOENT);
    memset(buf, 0xAA, sizeof(buf));
    CHECK(ops->readlink(b, "/lib/libvfsprobe.so", buf, 0) == 0);    /* size=0 · no write */
    CHECK((uint8_t)buf[0] == 0xAA);
    CHECK(ops->readlink(b, "/lib/empty", buf, sizeof(buf)) == 0);   /* empty target readable */

    /* ── open + read through a link · content + EOF clamp ─────────────────── */
    void *h = NULL;
    CHECK(ops->open(b, "/lib/dangling", 0, 0, &h) == LX_ENOENT);    /* dangling open */
    CHECK(ops->open(b, "/lib/libvfsprobe.so", 0, 0, &h) == 0 && h);
    CHECK(ops->fstat(b, h, &st) == 0);
    CHECK((st.st_mode & LX_S_IFMT) == LX_S_IFREG && st.st_size == 700);
    static uint8_t rd[700];
    CHECK(ops->read(b, h, rd, sizeof(rd), 0) == 700);
    CHECK(memcmp(rd, payload, 700) == 0);
    CHECK(ops->read(b, h, rd, 16, 696) == 4);                       /* EOF clamp */
    CHECK(ops->read(b, h, rd, 16, 700) == 0);                       /* at EOF */
    CHECK(ops->close(b, h) == 0);

    /* ── O_NOFOLLOW · handle to the link itself (fill_stat LNK branch) ───── */
    CHECK(ops->open(b, "/lib/libvfsprobe.so", LX_O_NOFOLLOW, 0, &h) == 0);
    CHECK(ops->fstat(b, h, &st) == 0);
    CHECK((st.st_mode & LX_S_IFMT) == LX_S_IFLNK && st.st_size == 16);
    CHECK(ops->close(b, h) == 0);
    /* O_NOFOLLOW on a non-link is unaffected (Linux semantics) */
    CHECK(ops->open(b, "/lib/libvfsprobe.so.1", LX_O_NOFOLLOW, 0, &h) == 0);
    CHECK(ops->fstat(b, h, &st) == 0 && (st.st_mode & LX_S_IFMT) == LX_S_IFREG);
    CHECK(ops->close(b, h) == 0);
    /* loops: plain open → ELOOP; O_NOFOLLOW open of the link succeeds */
    CHECK(ops->open(b, "/lib/h8", 0, 0, &h) == LX_ELOOP);
    CHECK(ops->open(b, "/lib/h8", LX_O_NOFOLLOW, 0, &h) == 0);
    CHECK(ops->fstat(b, h, &st) == 0 && (st.st_mode & LX_S_IFMT) == LX_S_IFLNK);
    CHECK(ops->close(b, h) == 0);

    /* ── getdents · d_type REG/DIR/LNK + listing through a dir link ──────── */
    CHECK(ops->open(b, "/lib", 0, 0, &h) == 0);
    {
        uint8_t dents[4096]; int64_t cur = 0;
        int64_t n = ops->getdents(b, h, dents, sizeof(dents), &cur);
        CHECK(n > 0);
        int saw_reg = 0, saw_dir = 0, saw_lnk = 0;
        for (int64_t off = 0; off < n;) {
            struct lx_dirent64 *de = (struct lx_dirent64 *)(dents + off);
            if (strcmp(de->d_name, "libvfsprobe.so.1") == 0) saw_reg = (de->d_type == LX_DT_REG);
            if (strcmp(de->d_name, "sub") == 0)              saw_dir = (de->d_type == LX_DT_DIR);
            if (strcmp(de->d_name, "libvfsprobe.so") == 0)   saw_lnk = (de->d_type == LX_DT_LNK);
            off += de->d_reclen;
        }
        CHECK(saw_reg && saw_dir && saw_lnk);
    }
    CHECK(ops->close(b, h) == 0);
    /* opening a link-to-dir lists the TARGET dir's children */
    CHECK(ops->open(b, "/lib/sublink", 0, 0, &h) == 0);
    {
        uint8_t dents[4096]; int64_t cur = 0;
        int64_t n = ops->getdents(b, h, dents, sizeof(dents), &cur);
        CHECK(n > 0);
        int saw_nested = 0, saw_nlink = 0;
        for (int64_t off = 0; off < n;) {
            struct lx_dirent64 *de = (struct lx_dirent64 *)(dents + off);
            if (strcmp(de->d_name, "nested.so") == 0)      saw_nested = 1;
            if (strcmp(de->d_name, "nested-link.so") == 0) saw_nlink = 1;
            off += de->d_reclen;
        }
        CHECK(saw_nested && saw_nlink);
    }
    CHECK(ops->close(b, h) == 0);

    if (fails == 0) printf("sysroot_lnk_unit: ALL PASS\n");
    return fails ? 1 : 0;
}
