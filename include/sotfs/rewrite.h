#ifndef SOTFS_REWRITE_H
#define SOTFS_REWRITE_H

#include <sotfs/graph.h>

typedef enum {
    SOTFS_OK              =  0,
    SOTFS_ERR_EXISTS      = -1,
    SOTFS_ERR_NOENT       = -2,
    SOTFS_ERR_NOTDIR      = -3,
    SOTFS_ERR_ISDIR       = -4,
    SOTFS_ERR_NOTEMPTY    = -5,
    SOTFS_ERR_NOSPACE     = -6,
    SOTFS_ERR_NAMETOOLONG = -7,
    SOTFS_ERR_INVAL       = -8,
} sotfs_err_t;

int sotfs_rewrite_create_file(sotfs_graph_t *g, int parent_id,
                                const char *name, uint32_t mode);
int sotfs_rewrite_mkdir(sotfs_graph_t *g, int parent_id,
                          const char *name, uint32_t mode);
int sotfs_rewrite_unlink(sotfs_graph_t *g, int parent_id, const char *name);
/* Hard link · a second naming edge onto an existing non-directory inode.
 * SOTFS_ERR_ISDIR for a directory target (the caller reports EPERM). */
int sotfs_rewrite_link(sotfs_graph_t *g, int parent_id, const char *name,
                       int target_id);
int sotfs_rewrite_rmdir(sotfs_graph_t *g, int parent_id, const char *name);
int sotfs_rewrite_rename(sotfs_graph_t *g, int p_src, const char *old_name,
                           int p_dst, const char *new_name);

/* Create every missing directory along an absolute path, and return the id of
 * the last one (0 on failure).  Idempotent: components that already exist are
 * descended into, not recreated.
 *
 * At graph level, not in the lucas layer, because the WAL replay needs it: a
 * KIND_MKDIRP record is keyed by PATH and this is what applies it. The lucas
 * layer had its own copy that created directories WITHOUT journalling them,
 * which is why a replayed block map for /lib/dpkg/status could not resolve its
 * parent and was dropped -- with its blocks left owned by nobody. */
/* `mode` applies to the FINAL component only; intermediates get 0755, which is
 * `mkdir -p -m` semantics. 0 means 0755 throughout. It is a parameter because
 * hardcoding 0755 quietly changed /.wine from the 0700 its creator asked for --
 * a directory coming back from a reboot with different permissions than the
 * thing that made it is a tell, not just an inaccuracy. */
int sotfs_rewrite_mkdir_p(sotfs_graph_t *g, const char *abspath, uint32_t mode);

int sotfs_file_write(sotfs_graph_t *g, int file_id, uint32_t offset,
                       const uint8_t *buf, uint32_t len);

/* Same write, and it also reports WHICH disk blocks now hold the bytes, so the
 * caller can journal the map instead of the content.
 *
 * The report is an out-parameter rather than a separate lookup because the
 * alternative is scanning all SOTFS_MAX_BLOCKS (49152) mapping entries per
 * write to find the ones in range -- fine for the ~31 journalled writes a boot
 * does, quadratic for anything hot. The write loop already has each block in
 * hand; this just hands it back.
 *
 * `out` may be NULL (then out_max/out_n are ignored and this is exactly
 * sotfs_file_write). If the write touches more than out_max blocks, *out_n is
 * set to the number that WOULD have been reported -- so the caller can tell a
 * clipped map from a complete one instead of silently journalling a file with
 * holes. */
int sotfs_file_write_mapped(sotfs_graph_t *g, int file_id, uint32_t offset,
                       const uint8_t *buf, uint32_t len,
                       sotfs_blkmap_t *out, uint32_t out_max, uint32_t *out_n);
int sotfs_file_read(const sotfs_graph_t *g, int file_id, uint32_t offset,
                      uint8_t *buf, uint32_t len);
/* Set a file's length, releasing the blocks past it (see src/sotfs/io.c). */
int sotfs_file_truncate(sotfs_graph_t *g, int file_id, uint32_t newlen);

#endif /* SOTFS_REWRITE_H */
