/*
 * sotOs · sotfs.img on-disk layout constants (L11-γ).
 *
 * The single 128 MiB sotfs.img backing store is partitioned into:
 *
 *   [0..4 KiB)        · stdlib header
 *   [4 KiB..28 MiB)   · python312.zip + free space
 *   [28 MiB..64 MiB)  · binary blob region (binstore · read-only)
 *   [64 MiB..128 MiB) · musl sysroot tree (read-only · mounted /usr)
 *   [128 MiB..140 MiB)· writable binary store (rwbinstore)
 *   [140 MiB..144 MiB)· sotFS WAL region
 *
 * The packer (scripts/build-python-stdlib-zip.sh) writes the header + zip at
 * build time.  The VFS backend (src/lucas/backends_python_stdlib.c) reads
 * them at runtime.  The WAL code (src/sotfs/wal.c) starts its cursor at
 * SOTFS_WAL_OFFSET so the two regions don't collide.
 */

#ifndef SOTFS_LAYOUT_H
#define SOTFS_LAYOUT_H

#include <stdint.h>

#define SOTFS_IMG_TOTAL_BYTES        (144u * 1024u * 1024u)  /* 96 -> 128 (real lib tree) -> 144 (v2.6 librsvg + Adwaita) */
#define SOTFS_STDLIB_HEADER_OFFSET   0u
#define SOTFS_STDLIB_ZIP_OFFSET      4096u
#define SOTFS_STDLIB_REGION_BYTES    (28u * 1024u * 1024u)
#define SOTFS_STDLIB_MAX_BYTES       (SOTFS_STDLIB_REGION_BYTES - SOTFS_STDLIB_ZIP_OFFSET)
/* SP2 · read-only binary blob region (binstore) · [28 MiB, 64 MiB).
 * GROWN 32 -> 36 MiB (round-11 fix): chocodoom.bin (2.2 MiB) pushed the binstore
 * data past the old 60 MiB end INTO the sysroot region, whose packer then
 * overwrote chocodoom's tail with sysroot files (mtio.h) → the long-hunted
 * "chocolate text corruption". The sysroot start moves 60 -> 64 MiB to match. */
#define SOTFS_BINARIES_OFFSET        (28u * 1024u * 1024u)
#define SOTFS_BINARIES_REGION_BYTES  (36u * 1024u * 1024u)
#define SOTFS_BINSTORE_HEADER_OFFSET SOTFS_BINARIES_OFFSET
#define SOTFS_BINSTORE_DATA_OFFSET   (SOTFS_BINARIES_OFFSET + 4096u)
/* read-only musl sysroot tree · [64 MiB, 112 MiB). */
#define SOTFS_SYSROOT_OFFSET         (64u * 1024u * 1024u)
#define SOTFS_SYSROOT_REGION_BYTES   (64u * 1024u * 1024u)   /* 16 -> 48 -> 64 (v2.6 librsvg + Adwaita icons) */
#define SOTFS_SYSROOT_HEADER_OFFSET  SOTFS_SYSROOT_OFFSET
#define SOTFS_SYSROOT_DATA_OFFSET    (SOTFS_SYSROOT_OFFSET + 512u * 1024u)  /* 64K -> 512K header+table area */
/* writable on-disk binary store (rwbinstore) · [112 MiB, 124 MiB). */
#define SOTFS_RWBIN_OFFSET           (128u * 1024u * 1024u)  /* 80 -> 112 -> 128 (sysroot +16) */
#define SOTFS_RWBIN_REGION_BYTES     (12u * 1024u * 1024u)
#define SOTFS_RWBIN_HEADER_OFFSET    SOTFS_RWBIN_OFFSET
#define SOTFS_RWBIN_DATA_OFFSET      (SOTFS_RWBIN_OFFSET + 4096u)
#define SOTFS_WAL_OFFSET             (140u * 1024u * 1024u)  /* 92 -> 124 -> 140 (sysroot +16) */
#define SOTFS_WAL_REGION_BYTES       (4u * 1024u * 1024u)
#define SOTFS_STDLIB_MAGIC           0x53544c42u   /* 'STLB' */
#define SOTFS_STDLIB_VERSION         1u

struct sotfs_stdlib_header {
    uint32_t magic;       /* SOTFS_STDLIB_MAGIC */
    uint32_t version;     /* SOTFS_STDLIB_VERSION */
    uint64_t zip_size;    /* size of python312.zip in bytes */
    uint8_t  reserved[16];
} __attribute__((packed));

/* ── layout invariants · the five regions must tile [0, IMG_TOTAL_BYTES) with
 *    no gap and no overlap.  Any region resize that forgets to shift the ones
 *    after it trips one of these at compile time. ───────────────────────────── */
_Static_assert(SOTFS_STDLIB_REGION_BYTES == SOTFS_BINARIES_OFFSET,
               "stdlib region must end exactly at binstore start");
_Static_assert(SOTFS_BINARIES_OFFSET + SOTFS_BINARIES_REGION_BYTES == SOTFS_SYSROOT_OFFSET,
               "binstore region must end exactly at sysroot start");
_Static_assert(SOTFS_SYSROOT_OFFSET + SOTFS_SYSROOT_REGION_BYTES == SOTFS_RWBIN_OFFSET,
               "sysroot region must end exactly at rwbinstore start");
_Static_assert(SOTFS_RWBIN_OFFSET + SOTFS_RWBIN_REGION_BYTES == SOTFS_WAL_OFFSET,
               "rwbinstore region must end exactly at WAL start");
_Static_assert(SOTFS_WAL_OFFSET + SOTFS_WAL_REGION_BYTES == SOTFS_IMG_TOTAL_BYTES,
               "WAL region must end exactly at the image total size");
_Static_assert(SOTFS_SYSROOT_DATA_OFFSET > SOTFS_SYSROOT_HEADER_OFFSET
                 && SOTFS_SYSROOT_DATA_OFFSET < SOTFS_SYSROOT_OFFSET + SOTFS_SYSROOT_REGION_BYTES,
               "sysroot data offset must lie inside the sysroot region, past its header");

#endif /* SOTFS_LAYOUT_H */
