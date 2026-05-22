/*
 * sotOs · sotFS-γ Phase 1 · Write-Ahead Log + storage abstraction.
 *
 * Every DPO rewrite that commits emits a sotfs_wal_record_t serialized
 * to the storage backend.  Phase 1 backend is RAM; Phase 2 is virtio-blk.
 * The record format is stable across phases · once Phase 2 lands,
 * existing logs replay correctly on reboot.
 *
 * Log layout: linear, append-only.  Offset 0 starts the first record;
 * each record's `length` field walks the iterator forward.  EOF is the
 * first record where magic != SOTFS_WAL_MAGIC.
 */
#include <sotfs/wal.h>
#include <sotfs/graph.h>
#include <stdio.h>
#include <string.h>
#include <sotos/string.h>

static sotfs_storage_t g_storage;
static uint64_t        g_offset;       /* write cursor · next record goes here */
static int             g_initialised;

static uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

void sotfs_wal_init(sotfs_storage_t *storage) {
    g_storage    = *storage;
    g_offset     = 0;
    g_initialised = 1;
    printf("[wal] init · backend capacity=%lu bytes\n",
           (unsigned long)g_storage.ops->capacity_bytes(g_storage.backend_state));
}

int sotfs_wal_append(const sotfs_wal_record_t *rec) {
    if (!g_initialised) return -22;
    uint64_t cap = g_storage.ops->capacity_bytes(g_storage.backend_state);
    if (g_offset + rec->length > cap) {
        printf("[wal] capacity exhausted · offset=%lu len=%u cap=%lu\n",
               (unsigned long)g_offset, rec->length, (unsigned long)cap);
        return -28;
    }
    int rc = g_storage.ops->write_block(g_storage.backend_state,
                                         g_offset, rec, rec->length);
    if (rc < 0) return rc;
    g_offset += rec->length;
    return 0;
}

int sotfs_wal_replay(sotfs_graph_t *g) {
    if (!g_initialised) return -22;
    (void)g;
    int n = 0;
    uint64_t off = 0;
    uint64_t cap = g_storage.ops->capacity_bytes(g_storage.backend_state);
    while (off + sizeof(sotfs_wal_record_t) <= cap) {
        sotfs_wal_record_t rec;
        int rc = g_storage.ops->read_block(g_storage.backend_state,
                                             off, &rec, sizeof(rec));
        if (rc < 0) break;
        if (rec.magic != SOTFS_WAL_MAGIC) break;   /* end of log */
        /* Phase 1 doesn't actually apply the rewrite · the in-memory
         * graph is the source of truth this boot.  Phase 2 with real
         * persistence applies the rewrite to reconstruct g. */
        n++;
        off += rec.length;
    }
    if (n > 0) {
        printf("[wal] replay scanned %d records (Phase 1 · not applied to graph)\n", n);
    }
    return n;
}

void sotfs_wal_flush(void) {
    if (g_initialised) g_storage.ops->flush(g_storage.backend_state);
}

/* --- per-kind emitters --- */

static void prep_header(sotfs_wal_record_t *rec, uint16_t kind, uint64_t tx) {
    memset(rec, 0, sizeof(*rec));
    rec->magic     = SOTFS_WAL_MAGIC;
    rec->length    = sizeof(*rec);
    rec->tx_id     = tx;
    rec->timestamp = rdtsc_now();
    rec->kind      = kind;
}

void sotfs_wal_log_create_file(uint64_t tx, int parent, const char *name, uint32_t mode) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_CREATE_FILE, tx);
    r.parent_id = parent;
    r.mode      = mode;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    r.blob_len  = (uint32_t)strnlen(r.name, SOTFS_WAL_NAME_BYTES);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=create_file parent=%d name=%s mode=%o\n",
           (unsigned long)tx, parent, r.name, mode);
}

void sotfs_wal_log_mkdir(uint64_t tx, int parent, const char *name, uint32_t mode) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_MKDIR, tx);
    r.parent_id = parent;
    r.mode      = mode;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=mkdir parent=%d name=%s mode=%o\n",
           (unsigned long)tx, parent, r.name, mode);
}

void sotfs_wal_log_unlink(uint64_t tx, int parent, const char *name) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_UNLINK, tx);
    r.parent_id = parent;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=unlink parent=%d name=%s\n",
           (unsigned long)tx, parent, r.name);
}

void sotfs_wal_log_rmdir(uint64_t tx, int parent, const char *name) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_RMDIR, tx);
    r.parent_id = parent;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=rmdir parent=%d name=%s\n",
           (unsigned long)tx, parent, r.name);
}

void sotfs_wal_log_rename(uint64_t tx, int p_src, const char *old_name,
                            int p_dst, const char *new_name) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_RENAME, tx);
    r.parent_id     = p_src;
    r.new_parent_id = p_dst;
    sotos_strlcpy(r.name,  old_name, SOTFS_WAL_NAME_BYTES);
    sotos_strlcpy(r.name2, new_name, SOTFS_WAL_NAME_BYTES);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=rename %d:%s -> %d:%s\n",
           (unsigned long)tx, p_src, r.name, p_dst, r.name2);
}

void sotfs_wal_log_write(uint64_t tx, int file_id, uint32_t offset,
                          const void *buf, uint32_t len) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_WRITE, tx);
    r.target_id = file_id;
    r.offset    = offset;
    uint32_t n = len > SOTFS_WAL_MAX_BLOB ? SOTFS_WAL_MAX_BLOB : len;
    r.blob_len  = n;
    memcpy(r.blob, buf, n);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=write inode=%d off=%u len=%u\n",
           (unsigned long)tx, file_id, offset, len);
}

void sotfs_wal_log_plant(uint64_t tx, const char *path,
                          const void *content, uint32_t len) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_PLANT, tx);
    sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
    uint32_t n = len > SOTFS_WAL_MAX_BLOB ? SOTFS_WAL_MAX_BLOB : len;
    r.blob_len = n;
    memcpy(r.blob, content, n);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=plant path=%s len=%u\n",
           (unsigned long)tx, path, len);
}
