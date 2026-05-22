#ifndef SOTFS_WAL_H
#define SOTFS_WAL_H

#include <stdint.h>
#include <stddef.h>
#include <sotfs/graph.h>

#define SOTFS_WAL_MAGIC          0xDF50FA01u   /* "sotFS WAL v1" */
#define SOTFS_WAL_NAME_BYTES     32
#define SOTFS_WAL_MAX_BLOB       512

/* Record kinds · one per DPO rewrite. */
typedef enum {
    SOTFS_WAL_KIND_NONE        = 0,
    SOTFS_WAL_KIND_CREATE_FILE = 1,
    SOTFS_WAL_KIND_MKDIR       = 2,
    SOTFS_WAL_KIND_UNLINK      = 3,
    SOTFS_WAL_KIND_RMDIR       = 4,
    SOTFS_WAL_KIND_RENAME      = 5,
    SOTFS_WAL_KIND_WRITE       = 6,
    SOTFS_WAL_KIND_PLANT       = 7,    /* sotFS-ζ honey planting */
} sotfs_wal_kind_t;

typedef struct sotfs_wal_record {
    uint32_t magic;          /* SOTFS_WAL_MAGIC · validates the record */
    uint32_t length;         /* total record size including this header */
    uint64_t tx_id;          /* STO transaction id from sto_local */
    uint64_t timestamp;      /* rdtsc snapshot · debugging + ordering */
    uint16_t kind;           /* sotfs_wal_kind_t */
    uint16_t reserved;
    int32_t  parent_id;      /* for create / mkdir / unlink / rmdir / rename src */
    int32_t  target_id;      /* for write · file inode */
    int32_t  new_parent_id;  /* for rename · destination dir */
    uint32_t mode;           /* for create / mkdir */
    uint32_t offset;         /* for write */
    uint32_t blob_len;       /* bytes in blob[] · NAME for create/mkdir/etc., DATA for write/plant */
    char     name[SOTFS_WAL_NAME_BYTES];     /* primary name */
    char     name2[SOTFS_WAL_NAME_BYTES];    /* secondary · for rename */
    uint8_t  blob[SOTFS_WAL_MAX_BLOB];       /* file content for write/plant */
} sotfs_wal_record_t;

/* Storage backend · phase-agnostic interface · Phase 2 swaps virtio-blk. */
typedef struct sotfs_storage_ops {
    int  (*write_block)(void *backend, uint64_t offset, const void *buf, size_t len);
    int  (*read_block) (void *backend, uint64_t offset,       void *buf, size_t len);
    int  (*flush)      (void *backend);
    uint64_t (*capacity_bytes)(void *backend);
} sotfs_storage_ops_t;

typedef struct sotfs_storage {
    const sotfs_storage_ops_t *ops;
    void                      *backend_state;
} sotfs_storage_t;

/* RAM-backed storage constructor · Phase 1. */
sotfs_storage_t sotfs_storage_ram(void);

/* WAL operations · public API. */
void  sotfs_wal_init(sotfs_storage_t *storage);
int   sotfs_wal_append(const sotfs_wal_record_t *rec);
int   sotfs_wal_replay(sotfs_graph_t *g);
void  sotfs_wal_flush(void);

/* Convenience emitters · one per kind.  Each builds a record and
 * calls sotfs_wal_append. */
void  sotfs_wal_log_create_file(uint64_t tx, int parent, const char *name, uint32_t mode);
void  sotfs_wal_log_mkdir      (uint64_t tx, int parent, const char *name, uint32_t mode);
void  sotfs_wal_log_unlink     (uint64_t tx, int parent, const char *name);
void  sotfs_wal_log_rmdir      (uint64_t tx, int parent, const char *name);
void  sotfs_wal_log_rename     (uint64_t tx, int p_src,  const char *old_name,
                                              int p_dst,  const char *new_name);
void  sotfs_wal_log_write      (uint64_t tx, int file_id, uint32_t offset,
                                  const void *buf, uint32_t len);
void  sotfs_wal_log_plant      (uint64_t tx, const char *path,
                                  const void *content, uint32_t len);

#endif /* SOTFS_WAL_H */
