/*
 * sotOs · sotFS- Phase 1 · File IO helpers
 *
 * sotfs_file_write / sotfs_file_read operate at the block level.
 *
 * Sparse-zero semantics: unwritten regions of a file read as zero.
 * A block covers exactly SOTFS_BLOCK_SIZE (4096) bytes aligned to
 * SOTFS_BLOCK_SIZE boundaries.  A write that crosses a block boundary
 * allocates multiple blocks as needed.
 */

#include <sotfs/graph.h>
#include <sotfs/blkdev.h>
#include <sotfs/rewrite.h>
#include <stddef.h>
#include <string.h>

/* ── helpers ──────────────────────────────────────────────────────────── */

/* Return the block slot index for a given id, or -1 on invalid id. */
static inline int
_block_slot(int id)
{
    if (id <= 0 || id > SOTFS_MAX_BLOCKS)
        return -1;
    return id - 1;
}

/* Find the block for a given (file_id, aligned_offset), or 0 if absent. */
static int
_find_block(const sotfs_graph_t *g, int file_id, uint32_t aligned_offset)
{
    int i;
    for (i = 0; i < SOTFS_MAX_BLOCKS; i++) {
        const sotfs_block_t *b = &g->blocks[i];
        if (b->id != 0 && b->file_id == file_id &&
            b->offset == aligned_offset)
            return b->id;
    }
    return 0;
}

/* Find the inode slot for file_id, or -1 on error. */
static inline int
_inode_slot(int id)
{
    if (id <= 0 || id > SOTFS_MAX_INODES)
        return -1;
    return id - 1;
}

/* ── sotfs_file_write ────────────────────────────────────────────────── */

/*
 * Write len bytes from buf into file file_id at byte offset.
 * Allocates blocks as needed.  Returns number of bytes written on
 * success (== len), or a negative SOTFS_ERR_* code.
 */
int
sotfs_file_write(sotfs_graph_t *g, int file_id, uint32_t offset,
                   const uint8_t *buf, uint32_t len)
{
    return sotfs_file_write_mapped(g, file_id, offset, buf, len, NULL, 0, NULL);
}

int
sotfs_file_write_mapped(sotfs_graph_t *g, int file_id, uint32_t offset,
                   const uint8_t *buf, uint32_t len,
                   sotfs_blkmap_t *out, uint32_t out_max, uint32_t *out_n)
{
    int inode_slot;
    uint32_t written = 0;
    uint32_t mapped  = 0;   /* blocks this write touched · may exceed out_max */

    if (out_n) *out_n = 0;
    if (!buf || len == 0)
        return 0;

    /* Validate inode */
    inode_slot = _inode_slot(file_id);
    if (inode_slot < 0)
        return SOTFS_ERR_NOENT;
    if (g->inodes[inode_slot].id == 0)
        return SOTFS_ERR_NOENT;
    if (g->inodes[inode_slot].kind != SOTFS_KIND_FILE)
        return SOTFS_ERR_ISDIR;

    /* Original size BEFORE this write · a block at/beyond it is fresh territory
     * that cannot already exist → skip the O(n) _find_block scan, keeping a
     * sequential append (apt's 50 MiB cache write) O(1) per block, not O(n²)
     * once SOTFS_MAX_BLOCKS is large. */
    uint32_t orig_size = g->inodes[inode_slot].size;

    while (written < len) {
        uint32_t cur_off     = offset + written;
        uint32_t blk_off     = cur_off & ~(uint32_t)(SOTFS_BLOCK_SIZE - 1);
        uint32_t blk_intra   = cur_off - blk_off;
        uint32_t blk_remain  = SOTFS_BLOCK_SIZE - blk_intra;
        uint32_t chunk       = len - written;
        int      blk_id, blk_slot;

        if (chunk > blk_remain)
            chunk = blk_remain;

        /* Find or allocate the block (append past orig_size → skip the scan) */
        blk_id = (blk_off >= orig_size) ? 0 : _find_block(g, file_id, blk_off);
        if (blk_id == 0) {
            blk_id = sotfs_alloc_block(g, file_id, blk_off);
            if (blk_id == 0)
                return (written > 0) ? (int)written : SOTFS_ERR_NOSPACE;
        }

        blk_slot = _block_slot(blk_id);
        if (blk_slot < 0)
            return SOTFS_ERR_INVAL;

        /* Write chunk into block · read-modify-write through the disk store.
         * The 4 KiB data lives on sotfs_blkdev now, not in blocks[].data. */
        {
            uint8_t page[SOTFS_BLOCK_SIZE];
            int     disk = g->blocks[blk_slot].disk_blk;

            /* Load the current block contents.  A new/sparse block (disk==0 ·
             * store down) or a read miss reads back as zero, preserving the
             * bytes outside [blk_intra, blk_intra+chunk). */
            if (disk == 0 || sotfs_blk_read(disk, page) != 0)
                memset(page, 0, sizeof(page));

            memcpy(&page[blk_intra], buf + written, chunk);

            /* Persist · a no-op when the block is unbacked (store down): the
             * write silently drops, matching the sparse-hole/ENOSPC contract. */
            if (disk != 0)
                sotfs_blk_write(disk, page);
        }

        /* Update block length to cover the written region */
        {
            uint32_t end_intra = blk_intra + chunk;
            if (end_intra > g->blocks[blk_slot].length)
                g->blocks[blk_slot].length = end_intra;
        }

        /* Report the mapping · AFTER the length update, so what the caller
         * journals is the block as it now stands and not as it was mid-write.
         * A disk_blk of 0 is a sparse hole (store down): there is nothing on
         * the device to point at, so it is not reported and the caller falls
         * back to journalling content for this file. */
        if (g->blocks[blk_slot].disk_blk != 0) {
            if (out && mapped < out_max) {
                out[mapped].offset   = g->blocks[blk_slot].offset;
                out[mapped].length   = g->blocks[blk_slot].length;
                out[mapped].disk_blk = g->blocks[blk_slot].disk_blk;
            }
            mapped++;
        }

        written += chunk;
    }
    if (out_n) *out_n = mapped;

    /* Update inode size */
    {
        uint32_t new_end = offset + len;
        if (new_end > g->inodes[inode_slot].size)
            g->inodes[inode_slot].size = new_end;
    }

    return (int)written;
}

/* ── sotfs_file_read ─────────────────────────────────────────────────── */

/*
 * Read up to len bytes from file file_id starting at byte offset into buf.
 * Unallocated regions (sparse holes) read as zero.
 * Returns number of bytes read (may be 0 if offset >= file size), or
 * a negative SOTFS_ERR_* code.
 */
int
sotfs_file_read(const sotfs_graph_t *g, int file_id, uint32_t offset,
                  uint8_t *buf, uint32_t len)
{
    int inode_slot;
    uint32_t file_size, read_len, done;

    if (!buf || len == 0)
        return 0;

    /* Validate inode */
    inode_slot = _inode_slot(file_id);
    if (inode_slot < 0)
        return SOTFS_ERR_NOENT;
    if (g->inodes[inode_slot].id == 0)
        return SOTFS_ERR_NOENT;
    if (g->inodes[inode_slot].kind != SOTFS_KIND_FILE)
        return SOTFS_ERR_ISDIR;

    file_size = g->inodes[inode_slot].size;

    /* Clamp to file size */
    if (offset >= file_size)
        return 0;
    read_len = file_size - offset;
    if (read_len > len)
        read_len = len;

    done = 0;
    while (done < read_len) {
        uint32_t cur_off    = offset + done;
        uint32_t blk_off    = cur_off & ~(uint32_t)(SOTFS_BLOCK_SIZE - 1);
        uint32_t blk_intra  = cur_off - blk_off;
        uint32_t blk_remain = SOTFS_BLOCK_SIZE - blk_intra;
        uint32_t chunk      = read_len - done;
        int      blk_id, blk_slot;

        if (chunk > blk_remain)
            chunk = blk_remain;

        blk_id = _find_block(g, file_id, blk_off);
        if (blk_id == 0) {
            /* Sparse hole: fill with zeros */
            memset(buf + done, 0, chunk);
        } else {
            uint8_t page[SOTFS_BLOCK_SIZE];
            int     disk;

            blk_slot = _block_slot(blk_id);
            if (blk_slot < 0)
                return SOTFS_ERR_INVAL;

            /* Read the 4 KiB from the disk store.  An unbacked block (disk==0 ·
             * store down) or a read miss reads back as zero — same as a sparse
             * hole. */
            disk = g->blocks[blk_slot].disk_blk;
            if (disk == 0 || sotfs_blk_read(disk, page) != 0)
                memset(page, 0, sizeof(page));

            memcpy(buf + done, &page[blk_intra], chunk);
        }

        done += chunk;
    }

    return (int)done;
}

/* ── sotfs_file_truncate ─────────────────────────────────────────────── */

/*
 * Set a file's length to newlen, releasing the blocks past it.
 *
 * Both directions matter.  Shrinking has to free the storage AND the block
 * mapping, or the bytes stay reachable: a later write that re-extends the file
 * lands on the stale block and reads back the old content, which is how a
 * "truncated" file leaks what it used to hold.  Growing is sparse — the graph
 * already reads unwritten regions as zero — so it only moves the size.
 *
 * Returns 0, or a negative SOTFS_ERR_*.
 */
int
sotfs_file_truncate(sotfs_graph_t *g, int file_id, uint32_t newlen)
{
    int slot = _inode_slot(file_id);
    if (slot < 0 || g->inodes[slot].id == 0)
        return SOTFS_ERR_NOENT;
    if (g->inodes[slot].kind == SOTFS_KIND_DIR)
        return SOTFS_ERR_ISDIR;

    for (int i = 0; i < SOTFS_MAX_BLOCKS; i++) {
        sotfs_block_t *b = &g->blocks[i];
        if (b->id == 0 || b->file_id != file_id) continue;
        if (b->offset >= newlen) {
            sotfs_free_block(g, b->id);          /* releases the disk bitmap too */
            continue;
        }
        if (b->offset + b->length <= newlen) continue;

        /* The partial block at the new end.  Shortening the recorded length is
         * NOT enough: sotfs_file_read copies out of the 4 KiB page and does not
         * consult b->length, so the discarded bytes come straight back as soon
         * as the file is extended again.  Zero them on the disk block.
         *
         * That is not tidiness — truncate-then-extend is how a program reuses a
         * file, and handing it back the content it just discarded is a
         * disclosure with no syscall in between. */
        uint32_t keep = newlen - b->offset;
        if (b->disk_blk != 0) {
            uint8_t page[SOTFS_BLOCK_SIZE];
            if (sotfs_blk_read(b->disk_blk, page) != 0)
                memset(page, 0, sizeof(page));
            memset(page + keep, 0, sizeof(page) - keep);
            (void)sotfs_blk_write(b->disk_blk, page);
        }
        b->length = keep;
    }
    g->inodes[slot].size = newlen;
    return SOTFS_OK;
}
