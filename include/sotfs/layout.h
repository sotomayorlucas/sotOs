/*
 * sotOs · sotfs.img on-disk layout constants (L11-γ).
 *
 * The single 96 MiB sotfs.img backing store is partitioned into:
 *
 *   [0..4 KiB)        · stdlib header (struct sotfs_stdlib_header)
 *   [4 KiB..28 MiB)   · python312.zip + free space
 *   [28 MiB..64 MiB)  · binary blob region (binstore · SP2 · read-only)
 *   [64 MiB..80 MiB)  · musl sysroot tree (read-only · tcc-libc · mounted /usr)
 *   [80 MiB..92 MiB)  · writable binary store (rwbinstore · A2)
 *   [92 MiB..96 MiB)  · sotFS WAL region
 *
 * The packer (scripts/build-python-stdlib-zip.sh) writes the header + zip at
 * build time.  The VFS backend (src/lucas/backends_python_stdlib.c) reads
 * them at runtime.  The WAL code (src/sotfs/wal.c) starts its cursor at
 * SOTFS_WAL_OFFSET so the two regions don't collide.
 */

#ifndef SOTFS_LAYOUT_H
#define SOTFS_LAYOUT_H

#include <stdint.h>

#define SOTFS_IMG_TOTAL_BYTES        (96u * 1024u * 1024u)   /* rwbinstore · grown 80 -> 96 MiB */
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
/* tcc-libc · read-only musl sysroot tree · [64 MiB, 80 MiB). */
#define SOTFS_SYSROOT_OFFSET         (64u * 1024u * 1024u)
#define SOTFS_SYSROOT_REGION_BYTES   (16u * 1024u * 1024u)
#define SOTFS_SYSROOT_HEADER_OFFSET  SOTFS_SYSROOT_OFFSET
#define SOTFS_SYSROOT_DATA_OFFSET    (SOTFS_SYSROOT_OFFSET + 64u * 1024u)  /* 64 KiB header+table area */
/* A2 · writable on-disk binary store (rwbinstore) · [80 MiB, 92 MiB). */
#define SOTFS_RWBIN_OFFSET           (80u * 1024u * 1024u)
#define SOTFS_RWBIN_REGION_BYTES     (12u * 1024u * 1024u)
#define SOTFS_RWBIN_HEADER_OFFSET    SOTFS_RWBIN_OFFSET
#define SOTFS_RWBIN_DATA_OFFSET      (SOTFS_RWBIN_OFFSET + 4096u)
#define SOTFS_WAL_OFFSET             (92u * 1024u * 1024u)   /* rwbinstore · moved 76 -> 92 MiB */
#define SOTFS_WAL_REGION_BYTES       (4u * 1024u * 1024u)
#define SOTFS_STDLIB_MAGIC           0x53544c42u   /* 'STLB' */
#define SOTFS_STDLIB_VERSION         1u

struct sotfs_stdlib_header {
    uint32_t magic;       /* SOTFS_STDLIB_MAGIC */
    uint32_t version;     /* SOTFS_STDLIB_VERSION */
    uint64_t zip_size;    /* size of python312.zip in bytes */
    uint8_t  reserved[16];
} __attribute__((packed));

#endif /* SOTFS_LAYOUT_H */
