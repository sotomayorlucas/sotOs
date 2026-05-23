/*
 * sotOs · sotfs.img on-disk layout constants (L11-γ).
 *
 * The single 32 MiB sotfs.img backing store is partitioned into:
 *
 *   [0..4 KiB)        · stdlib header (struct sotfs_stdlib_header)
 *   [4 KiB..28 MiB)   · python312.zip + free space (28 MiB - 4 KiB usable)
 *   [28 MiB..32 MiB)  · sotFS WAL region (sotfs_wal_append cursor lives here)
 *
 * The packer (scripts/build-python-stdlib-zip.sh) writes the header + zip at
 * build time.  The VFS backend (src/lucas/backends_python_stdlib.c) reads
 * them at runtime.  The WAL code (src/sotfs/wal.c) starts its cursor at
 * SOTFS_WAL_OFFSET so the two regions don't collide.
 */

#ifndef SOTFS_LAYOUT_H
#define SOTFS_LAYOUT_H

#include <stdint.h>

#define SOTFS_IMG_TOTAL_BYTES        (32u * 1024u * 1024u)
#define SOTFS_STDLIB_HEADER_OFFSET   0u
#define SOTFS_STDLIB_ZIP_OFFSET      4096u
#define SOTFS_STDLIB_REGION_BYTES    (28u * 1024u * 1024u)
#define SOTFS_STDLIB_MAX_BYTES       (SOTFS_STDLIB_REGION_BYTES - SOTFS_STDLIB_ZIP_OFFSET)
#define SOTFS_WAL_OFFSET             (28u * 1024u * 1024u)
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
