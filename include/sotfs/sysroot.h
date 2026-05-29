#ifndef SOTFS_SYSROOT_H
#define SOTFS_SYSROOT_H
/*
 * sotOs · musl sysroot region format (tcc-libc).
 * Read-only directory tree baked into sotfs.img [60,76 MiB), mounted at /usr.
 * Header at SOTFS_SYSROOT_HEADER_OFFSET, entry table immediately after, file
 * data 4-KiB-aligned from SOTFS_SYSROOT_DATA_OFFSET.  One entry per directory
 * AND per file; the tree is implicit in the `path` strings (parent = path
 * minus its last component).
 */
#include <stdint.h>

#define SOTFS_SYSROOT_MAGIC        0x52535953u   /* "SYSR" on disk (bytes 53 59 53 52) */
#define SOTFS_SYSROOT_VERSION      1u
#define SOTFS_SYSROOT_MAX_ENTRIES  384            /* 181 headers + ~30 dirs + lib + headroom */
#define SOTFS_SYSROOT_PATH_BYTES   128

#define SOTFS_SYSROOT_TYPE_DIR  0u
#define SOTFS_SYSROOT_TYPE_FILE 1u

typedef struct sotfs_sysroot_entry {
    char     path[SOTFS_SYSROOT_PATH_BYTES];  /* relative to /usr, e.g. "include/sys/stat.h" */
    uint32_t type;                            /* DIR or FILE */
    uint32_t _pad;
    uint64_t offset;                          /* absolute image byte offset (0 for dir) */
    uint64_t size;                            /* file size (0 for dir) */
} sotfs_sysroot_entry_t;   /* 152 bytes */

typedef struct sotfs_sysroot_header {
    uint32_t magic;     /* SOTFS_SYSROOT_MAGIC */
    uint32_t version;
    uint32_t count;     /* number of valid entries */
    uint32_t _pad;
} sotfs_sysroot_header_t;

#endif /* SOTFS_SYSROOT_H */
