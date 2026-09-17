/*
 * Host unit · the WAL must stay inside its own region, and a full log must be
 * recoverable by compaction rather than terminal.
 *
 * Two defects this pins down, both found by running the gVisor syscall suite
 * inside sotOs until the log filled:
 *
 *  1. sotfs_wal_append bounded itself by the ENTIRE image capacity instead of
 *     SOTFS_WAL_REGION_BYTES.  Past 272 MiB it wrote filesystem records through
 *     the data heap's superblock, the whole free bitmap and the first data
 *     blocks — 197,280 bytes of that in one measured boot.
 *
 *  2. The log is append-only and accumulates ACROSS boots, so a create/unlink
 *     pair from three boots ago still cost its frame forever.  Once full, every
 *     later mutation was logged into nothing.
 *
 * The test churns far more records than the region holds, then asserts that the
 * surviving tree still replays, the churn does not, and the data heap's
 * superblock was never touched.
 */
#include <sotfs/wal.h>
#include <sotfs/graph.h>
#include <sotfs/rewrite.h>
#include <sotfs/blkdev.h>
#include <sotfs/layout.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
#define CHECK(cond, ...) do {                                   \
    if (!(cond)) { failures++; printf("FAIL · "); printf(__VA_ARGS__); printf("\n"); } \
    else         { printf("ok   · "); printf(__VA_ARGS__); printf("\n"); }             \
} while (0)

/* ── storage over one sparse in-RAM image ─────────────────────────────── */
static uint8_t *g_img;
static int img_write(void *b, uint64_t off, const void *buf, size_t len) {
    (void)b;
    if (off + len > SOTFS_IMG_TOTAL_BYTES) return -28;
    memcpy(g_img + off, buf, len);
    return (int)len;
}
static int img_read(void *b, uint64_t off, void *buf, size_t len) {
    (void)b;
    if (off + len > SOTFS_IMG_TOTAL_BYTES) return -22;
    memcpy(buf, g_img + off, len);
    return (int)len;
}
static int img_flush(void *b) { (void)b; return 0; }
static uint64_t img_capacity(void *b) { (void)b; return SOTFS_IMG_TOTAL_BYTES; }
static const sotfs_storage_ops_t img_ops = {
    .write_block = img_write, .read_block = img_read,
    .flush = img_flush, .capacity_bytes = img_capacity,
};

static sotfs_graph_t g_graph;
static sotfs_graph_t *graph_source(void) { return &g_graph; }

/* Mirrors what the lucas layer does: mutate the graph, then log it. */
static int mk_dir(int parent, const char *name) {
    int id = sotfs_rewrite_mkdir(&g_graph, parent, name, 0755);
    if (id > 0) sotfs_wal_log_mkdir(0, parent, name, 0755);
    return id;
}
static int mk_file(int parent, const char *name) {
    int id = sotfs_rewrite_create_file(&g_graph, parent, name, 0644);
    if (id > 0) sotfs_wal_log_create_file(0, parent, name, 0644);
    return id;
}

int main(void) {
    g_img = calloc(1, SOTFS_IMG_TOTAL_BYTES);
    if (!g_img) { printf("FAIL · cannot allocate the test image\n"); return 1; }

    sotfs_storage_t st = { .ops = &img_ops, .backend_state = NULL };
    sotfs_wal_init(&st);
    sotfs_wal_set_graph_source(graph_source);
    if (sotfs_blkdev_init(&st, SOTFS_DATA_OFFSET, SOTFS_DATA_REGION_BYTES, 1) != 0) {
        printf("FAIL · blkdev init\n");
        return 1;
    }
    /* The superblock the overrun used to destroy. */
    uint8_t sb_before[4096];
    memcpy(sb_before, g_img + SOTFS_DATA_OFFSET, sizeof(sb_before));

    sotfs_graph_init(&g_graph);
    const int root = g_graph.root_id;

    /* A small tree that must survive any number of compactions. */
    int keep = mk_dir(root, "keep");
    int deep = mk_dir(keep, "deep");
    int deeper = mk_dir(deep, "deeper");
    int fid = mk_file(deeper, "f");
    static uint8_t payload[1500];
    for (size_t i = 0; i < sizeof(payload); ++i) payload[i] = (uint8_t)(i * 7 + 3);
    sotfs_file_write(&g_graph, fid, 0, payload, sizeof(payload));
    for (uint32_t off = 0; off < sizeof(payload); off += SOTFS_WAL_MAX_BLOB) {
        uint32_t n = (uint32_t)sizeof(payload) - off;
        if (n > SOTFS_WAL_MAX_BLOB) n = SOTFS_WAL_MAX_BLOB;
        sotfs_wal_log_write_path(0, "/keep/deep/deeper/f", off, payload + off, n);
    }

    /* Truncation has to release the blocks past the new end, not just move the
     * size: a later write that re-extends the file would otherwise land on the
     * stale block and read back what the file used to hold. */
    {
        int tid = mk_file(keep, "trunc");
        CHECK(tid > 0, "created /keep/trunc");
        sotfs_file_write(&g_graph, tid, 0, payload, sizeof(payload));
        CHECK(sotfs_file_truncate(&g_graph, tid, 100) == SOTFS_OK,
              "truncate to 100 succeeds");
        CHECK(g_graph.inodes[tid - 1].size == 100,
              "size is 100 (got %u)", g_graph.inodes[tid - 1].size);
        static uint8_t back[1500];
        memset(back, 0xAB, sizeof(back));
        int got = sotfs_file_read(&g_graph, tid, 0, back, sizeof(back));
        CHECK(got == 100, "a read stops at the new end (got %d)", got);
        CHECK(memcmp(back, payload, 100) == 0, "the first 100 bytes are intact");

        /* The leak this guards: re-extend the file and read the gap.  If
         * truncation only moved the size, the old bytes are still in the block
         * and come straight back. */
        const uint8_t tail[4] = { 9, 9, 9, 9 };
        sotfs_file_write(&g_graph, tid, 1400, tail, sizeof(tail));
        memset(back, 0xAB, sizeof(back));
        got = sotfs_file_read(&g_graph, tid, 0, back, sizeof(back));
        CHECK(got == 1404, "the re-extended file reads to its new end (got %d)", got);
        int zeros = 1;
        for (size_t i = 100; i < 1400; ++i) if (back[i] != 0) { zeros = 0; break; }
        CHECK(zeros, "and the gap reads as zero, not as the truncated content");
        CHECK(sotfs_file_truncate(&g_graph, tid, 0) == SOTFS_OK, "truncate to 0 succeeds");
        CHECK(sotfs_file_truncate(&g_graph, keep, 0) == SOTFS_ERR_ISDIR,
              "a directory cannot be truncated");
        sotfs_rewrite_unlink(&g_graph, keep, "trunc");
        sotfs_wal_log_unlink(0, keep, "trunc");
    }

    /* A directory's nlink counts its subdirectories' "..". */
    CHECK(g_graph.inodes[keep - 1].nlink == 3,
          "/keep has nlink 3 with one subdirectory (got %d)",
          g_graph.inodes[keep - 1].nlink);
    CHECK(g_graph.inodes[root - 1].nlink >= 3,
          "and the root counts /keep too (got %d)", g_graph.inodes[root - 1].nlink);

    /* A hard link · a second naming edge onto the same inode.  Compaction names
     * each inode through one edge, so the second name has to be emitted as its
     * own LINK record or it silently disappears on the next boot. */
    int lrc = sotfs_rewrite_link(&g_graph, keep, "hardlink", fid);
    CHECK(lrc == SOTFS_OK, "sotfs_rewrite_link creates a second name (rc=%d)", lrc);
    if (lrc == SOTFS_OK) sotfs_wal_log_link(0, "/keep/hardlink", "/keep/deep/deeper/f");
    CHECK(g_graph.inodes[fid - 1].nlink == 2,
          "nlink is 2 after the link (got %d)", g_graph.inodes[fid - 1].nlink);
    CHECK(sotfs_rewrite_link(&g_graph, keep, "nodirs", deep) == SOTFS_ERR_ISDIR,
          "a directory cannot be hard-linked");

    /* Churn · every one of these is created and immediately removed, which is
     * what a syscall test suite does thousands of times.  Far more records than
     * the region holds, so compaction has to run. */
    const uint32_t frame = 24 + (uint32_t)sizeof(sotfs_wal_record_t);
    const int churn = (int)((SOTFS_WAL_REGION_BYTES / frame) * 2);
    for (int i = 0; i < churn; ++i) {
        char name[64];
        snprintf(name, sizeof(name), "tmp%d", i);
        mk_file(root, name);
        sotfs_rewrite_unlink(&g_graph, root, name);
        sotfs_wal_log_unlink(0, root, name);
    }
    printf("[test] churned %d create/unlink pairs · cursor=%lu\n",
           churn, (unsigned long)sotfs_wal_cursor());

    /* 1 · the cursor never leaves the region. */
    CHECK(sotfs_wal_cursor() <= (uint64_t)SOTFS_WAL_OFFSET + SOTFS_WAL_REGION_BYTES,
          "cursor stays inside the WAL region (%lu <= %lu)",
          (unsigned long)sotfs_wal_cursor(),
          (unsigned long)((uint64_t)SOTFS_WAL_OFFSET + SOTFS_WAL_REGION_BYTES));

    /* 2 · the data heap's superblock is untouched. */
    CHECK(memcmp(sb_before, g_img + SOTFS_DATA_OFFSET, sizeof(sb_before)) == 0,
          "the data heap superblock survived the churn");

    /* 3 · compaction actually ran · the log is far shorter than the churn. */
    CHECK((uint64_t)sotfs_wal_cursor() - SOTFS_WAL_OFFSET < (uint64_t)churn * frame,
          "log is shorter than the history that produced it");

    /* 4 · replay of the compacted log reproduces the surviving tree. */
    static sotfs_graph_t replayed;
    sotfs_graph_init(&replayed);
    int applied = sotfs_wal_replay_files(&replayed);
    printf("[test] replay applied %d record(s)\n", applied);

    /* The compacted log must replay as the SHORT log it is.  A single zero
     * header at the cursor is not enough to end it — the next append overwrites
     * that header and replay walks on into stale pre-compaction frames, which
     * still carry valid seqs and valid CRCs.  Measured at 4945 records before
     * the tail was erased. */
    CHECK(applied > 0 && applied < 100,
          "replay reads the compacted log, not the erased history (%d records)",
          applied);

    CHECK(sotfs_resolve_path(&replayed, "/keep") > 0, "/keep replays");
    CHECK(sotfs_resolve_path(&replayed, "/keep/deep/deeper") > 0, "/keep/deep/deeper replays");
    int rf = sotfs_resolve_path(&replayed, "/keep/deep/deeper/f");
    CHECK(rf > 0, "/keep/deep/deeper/f replays");
    if (rf > 0) {
        static uint8_t got[1500];
        int rc = sotfs_file_read(&replayed, rf, 0, got, sizeof(got));
        CHECK(rc == (int)sizeof(got) && memcmp(got, payload, sizeof(payload)) == 0,
              "its %zu bytes of content replay byte for byte (read %d)",
              sizeof(payload), rc);
    }
    int rl = sotfs_resolve_path(&replayed, "/keep/hardlink");
    CHECK(rl > 0 && rl == rf, "the hard link replays onto the SAME inode (%d vs %d)", rl, rf);
    CHECK(rl > 0 && replayed.inodes[rl - 1].nlink == 2,
          "and nlink comes back as 2 (got %d)", rl > 0 ? replayed.inodes[rl - 1].nlink : -1);

    CHECK(sotfs_resolve_path(&replayed, "/tmp0") == 0,
          "a created-then-unlinked file does not come back");
    CHECK(sotfs_resolve_path(&replayed, "/keep/deep/deeper/f") > 0 &&
          replayed.inodes[sotfs_resolve_path(&replayed, "/keep") - 1].kind == SOTFS_KIND_DIR,
          "/keep replays as a directory, not a file");

    printf(failures ? "\nFAILED · %d check(s)\n" : "\nPASS\n", failures);
    return failures ? 1 : 0;
}
