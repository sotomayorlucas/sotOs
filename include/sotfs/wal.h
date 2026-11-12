#ifndef SOTFS_WAL_H
#define SOTFS_WAL_H

#include <stdint.h>
#include <stddef.h>
#include <sotfs/graph.h>

#define SOTFS_WAL_MAGIC          0xDF50FA01u   /* "sotFS WAL v1" */
#define SOTFS_WAL_NAME_BYTES     128 /* 32 -> 64 -> 128 · match SOTFS_MAX_NAME so create/
                                      * rename/unlink WAL records carry full leaf names
                                      * (apt list filenames up to ~100 chars) un-truncated. */
#define SOTFS_WAL_MAX_BLOB       512

/* CREATE_FILE / MKDIR · parent_id sentinel meaning "name[] is a full path ·
 * resolve the parent directory from it".  Inode ids are not stable across
 * replay, which is why the WRITE record already carries a path; compacted
 * records carry one for the same reason (see sotfs_wal_compact in wal.c).
 * Records written with a real parent_id (>= 0) replay exactly as before. */
#define SOTFS_WAL_PARENT_BY_PATH (-1)

#define SOTFS_WAL_VERSION 2u  /* was 1 ·  adds non-fs kinds */

/* v2 outer header · prepended to every record on disk.
 * Existing v1 records had no CRC and no separate header · v2 wraps
 * the old layout for FS records and uses new payload structs for
 * non-FS kinds.
 */
typedef struct {
    uint64_t seq;
    uint32_t kind;     /* sotfs_wal_kind_t */
    uint32_t len;      /* total bytes incl. this header */
    uint64_t crc64;    /* of payload bytes only */
} sotfs_wal_v2_header_t;

_Static_assert(sizeof(sotfs_wal_v2_header_t) == 24,
               "wal v2 header must be 24 B");

/* Record kinds · one per DPO rewrite. */
typedef enum {
    SOTFS_WAL_KIND_NONE        = 0,
    SOTFS_WAL_KIND_CREATE_FILE = 1,
    SOTFS_WAL_KIND_MKDIR       = 2,
    SOTFS_WAL_KIND_UNLINK      = 3,
    SOTFS_WAL_KIND_RMDIR       = 4,
    SOTFS_WAL_KIND_RENAME      = 5,
    SOTFS_WAL_KIND_WRITE       = 6,
    SOTFS_WAL_KIND_INSTALL       = 7,    /* sotFS-ζ canary installing */
    /* BLOCK MAP · the record that carries where the bytes ARE instead of the
     * bytes themselves.  See sotfs_wal_blkmap_ent_t below for why. */
    SOTFS_WAL_KIND_BLKMAP        = 8,
    /* mkdir -p KEYED BY PATH.  KIND_MKDIR above carries a numeric parent_id,
     * which sotfs_alloc_inode hands out by scanning for a free slot -- so a
     * graph with holes (any boot that unlinked something) renumbers, and the
     * record points at the wrong parent on replay.  A path has no such
     * ambiguity, which is why KIND_WRITE and KIND_BLKMAP are keyed that way
     * too. */
    SOTFS_WAL_KIND_MKDIRP        = 9,
    /* unlink KEYED BY PATH · KIND_UNLINK carries a numeric parent_id, so it is
     * only replay-safe where that parent is the root. A deletion under any other
     * directory had no safe record at all, which is why some of them were simply
     * not journalled -- and an unjournalled deletion replays as a resurrection,
     * which is dangerous now that replay REATTACHES blocks rather than rewriting
     * content (see docs/known-gaps.md §10d). */
    SOTFS_WAL_KIND_UNLINKP       = 10,
    /* rename KEYED BY PATH, y el clobber POSIX ADENTRO del mismo record.
     *
     * Dos problemas de KIND_RENAME arriba, y el primero esta medido.
     *
     * UNO · lleva parent_id numerico, y los ids de inodo no son estables
     * entre replays (sotfs_alloc_inode reparte escaneando ranuras libres, asi
     * que cualquier arranque que haya borrado algo renumera). Medido sobre un
     * arranque: los records que se journalan son
     *     kind=rename 224:<x>.NEW -> 224:<x>
     * o sea parent 224, NO la raiz, y los cuatro BLKMAP que fallan el replay
     * con -28 son exactamente esos cuatro `.NEW`. El rename no aterriza donde
     * debe, quedan el `.NEW` y la base en el grafo, y se pelean el bloque.
     *
     * DOS · el clobber va en un record aparte (log_unlink del destino). El
     * comentario del sitio de llamada explica con cuidado que por eso se
     * emiten DESPUES de que las dos mutaciones en RAM salieron bien -- pero
     * eso ordena la escritura, no la hace atomica: si el WAL se llena entre
     * los dos appends, el replay borra el destino y no hace el rename. Un
     * solo record con el clobber adentro del apply cierra ese hueco.
     *
     * Sin cambio de layout: name y name2 ya estan en el record. */
    SOTFS_WAL_KIND_RENAMEP       = 11,
    /* hard link · name=new path, name2=existing path.  12 (not 8): 8..11 were
     * already taken by the path-keyed kinds on the other lineage. */
    SOTFS_WAL_KIND_LINK          = 12,

    /*  · v2 non-FS kinds */
    SOTFS_WAL_KIND_PROCD_MUT      = 0x10,
    SOTFS_WAL_KIND_ANOMALY_EV    = 0x20,
    SOTFS_WAL_KIND_SOTNET_SYNTH = 0x30,
    /* Fase 6 · la configuracion PERSISTENTE del engano (persona, politica de egreso) tras cada transaccion CONFIRMADA.  Cada registro lleva el estado ENTERO, no el
     * delta: el mas nuevo basta para restaurar, y la compactacion solo tiene que conservar los ultimos (wal_carry_config).  Lo escribe orch (mgmt_cfg.c). */
    SOTFS_WAL_KIND_CONFIG       = 0x40,
    SOTFS_WAL_KIND_CHECKPOINT     = 0xF0,
    /* §10 · FIRST frame of a compacted half · written LAST, so its presence is
     * what makes that half current. Skipped by the FS replay like every other
     * kind >= PROCD_MUT. */
    SOTFS_WAL_KIND_EPOCH          = 0xF1,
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
    uint32_t blob_len;       /* bytes in blob[] · NAME for create/mkdir/etc., DATA for write/install */
    char     name[SOTFS_WAL_NAME_BYTES];     /* primary name */
    char     name2[SOTFS_WAL_NAME_BYTES];    /* secondary · for rename */
    uint8_t  blob[SOTFS_WAL_MAX_BLOB];       /* file content for write/install */
} sotfs_wal_record_t;

/*  · non-FS payloads.  Each goes inside a v2 record body following
 * the sotfs_wal_v2_header_t.  Total record bytes on disk =
 * sizeof(header) + sizeof(payload). */

typedef struct {
    uint32_t slot;
    uint32_t synthetic_pid;
    uint32_t ppid;
    uint32_t pgid;
    uint32_t sid;
    uint16_t tier;
    uint16_t functor_fs;
    uint16_t functor_net;
    uint16_t functor_proc;
    uint8_t  state;
    uint8_t  _pad[7];
    uint64_t pledge_mask;
} sotfs_wal_payload_procd_mut_t;

typedef struct {
    uint64_t timestamp;
    uint32_t pid;
    uint16_t kind;
    uint16_t _pad;
    uint32_t arg0;
    uint32_t arg1;
} sotfs_wal_payload_anomaly_ev_t;

typedef struct {
    uint32_t src_slot;
    uint32_t dst_ip_be;
    uint16_t dst_port_be;
    uint16_t _pad;
    uint32_t bytes_redirected;
} sotfs_wal_payload_sotnet_synth_t;

typedef struct {
    uint64_t epoch_seq;
    uint32_t simreboot_count;
    uint32_t shutdown_reason;
    uint64_t total_records;
} sotfs_wal_payload_checkpoint_t;

typedef struct {
    uint64_t cfg_id;        /* id de la transaccion de configuracion (numeracion de orch: reinicia en cada arranque) */
    uint64_t sto_seq;       /* commit_seq del servidor STO que respaldo esa transaccion */
    uint32_t kind;          /* 0 cambio · 1 revert */
    uint32_t _pad;
    uint64_t persona;       /* pin de persona: indice del catalogo, o 0xFFFF = round-robin */
    uint64_t egress;        /* 0 off · 3 guarded · 1 abierto */
} sotfs_wal_payload_config_t;

/* Budget asserts · sizes reflect actual C alignment.
 * procd_mut has uint64_t pledge_mask at end · struct align = 8, fields = 44,
 * trailing pad → 48.  anomaly_ev leads with uint64_t timestamp · struct
 * align = 8, no trailing pad needed (24 already a multiple of 8) · 24.
 * Plan-written numbers (32 / 16) ignored alignment · actuals are 48 / 24. */
_Static_assert(sizeof(sotfs_wal_payload_procd_mut_t)      == 48, "procd_mut");
_Static_assert(sizeof(sotfs_wal_payload_anomaly_ev_t)    == 24, "anomaly_ev");
_Static_assert(sizeof(sotfs_wal_payload_sotnet_synth_t) == 16, "sotnet_synth");
_Static_assert(sizeof(sotfs_wal_payload_checkpoint_t)     == 24, "checkpoint");
_Static_assert(sizeof(sotfs_wal_payload_config_t)         == 40, "config");

/* §10 · the epoch marker that decides which half is current. */
typedef struct {
    uint64_t generation;   /* strictly increasing · the higher half wins */
    uint64_t records;      /* how many frames follow it in this half */
    uint64_t graph_inodes; /* diagnostics · what was serialised */
} sotfs_wal_payload_epoch_t;
_Static_assert(sizeof(sotfs_wal_payload_epoch_t) == 24, "epoch");

/* THE FS RECORD SETS THE REGION'S CAPACITY, so pin it like the others.
 *
 * The four asserts above cover the small non-FS payloads and left the biggest
 * record -- the one that actually fills the WAL -- unpinned. A filesystem frame
 * is 24 + 824 = 848 B against a 4 MiB region, so 4946 of them fit; the 72-byte
 * procd_mut frame fits 58254. A 12x spread, and only one of the two numbers is
 * the one a guest can drive.
 *
 * 824 = 52 bytes of scalars + name[128] + name2[128] + blob[512], and `blob` is
 * FILE CONTENT (apply_record's WRITE case feeds it straight to
 * sotfs_file_write), which is why guest writes and not guest metadata are what
 * exhausts the region. Changing SOTFS_WAL_MAX_BLOB or the name sizes changes how
 * much a deployment can hold before journalling stops for good -- this assert is
 * where that shows up. */
_Static_assert(sizeof(sotfs_wal_record_t) == 824, "fs record · sets WAL capacity");

/* BLOCK-MAP ENTRY · what a WRITE record should have carried all along.
 *
 * The WAL journals file CONTENT: blob[] holds the bytes and every emitter
 * truncates at SOTFS_WAL_MAX_BLOB = 512 while reporting the untruncated length.
 * The bytes, meanwhile, are ALREADY durable -- sotfs_file_write puts each 4 KiB
 * page on the block device with sotfs_blk_write. What is not durable is the
 * 20-byte mapping in sotfs_block_t saying which disk block belongs to which
 * file at which offset; that lives only in the RAM-resident graph.
 *
 * So replay had to rebuild files from journalled content, which (a) cannot
 * restore anything past 512 bytes and (b) allocates FRESH blocks, orphaning the
 * ones that already held the data -- 63 blocks leaked per boot with the guest
 * idle, and the WAL itself exhausted in ~159 boots from re-logging the same
 * fixtures. Both measured; see tools/heap-leak-gate.sh and docs/known-gaps.md.
 *
 * This entry inverts that: journal the mapping, leave the bytes where they are.
 * 12 bytes covers a 4 KiB block, so one record's blob carries 42 of them --
 * 172 KiB of file per frame instead of 512 bytes. */
/* The layout lives in sotfs/graph.h so io.c can fill it without depending on
 * the WAL · the assert below is what makes it on-disk format. */
typedef sotfs_blkmap_t sotfs_wal_blkmap_ent_t;
_Static_assert(sizeof(sotfs_wal_blkmap_ent_t) == 12, "blkmap entry");

/* How many entries fit in one record's blob. Not a budget to tune blindly: the
 * emitter splits across records at this boundary, and replay reads blob_len, so
 * the two only agree because both derive from here. */
#define SOTFS_WAL_BLKMAP_PER_REC \
    ((uint32_t)(SOTFS_WAL_MAX_BLOB / sizeof(sotfs_wal_blkmap_ent_t)))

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
/* PR 5 · file-only replay handler (renamed from sotfs_wal_replay).
 * Public so the dispatcher in wal_replay.c can call it.  Returns the
 * count of FS records successfully applied. */
int   sotfs_wal_replay_files(sotfs_graph_t *g);
/* PR 5 · top-level WAL replay dispatcher.  Cold boot calls this.  For
 * PR 5 it only dispatches the file kinds (via sotfs_wal_replay_files);
 * PR 6 will add per-subsystem replays for the non-FS kinds. */
int   sotfs_wal_replay_apply(sotfs_graph_t *g);
void  sotfs_wal_flush(void);

/* Compaction needs the live graph, which lives in the lucas layer
 * (backends_sotfs.c) rather than in this library.  The owner registers an
 * accessor at init; without one the WAL simply keeps its old behaviour and
 * reports ENOSPC when it fills. */
void  sotfs_wal_set_graph_source(sotfs_graph_t *(*fn)(void));
int   sotfs_wal_compact(void);

/*  · v2 write cursor · used by per-subsystem writers (PR 3-4). */
uint64_t sotfs_wal_cursor(void);
/* Base del log vigente (mitad activa) · [sotfs_wal_active_base(), sotfs_wal_cursor()) es lo que hay que leer. */
uint64_t sotfs_wal_active_base(void);
uint64_t sotfs_wal_seq(void);    /* libsot · record seq counter (sotctl wal) */
/* libsot · sotctl replay-export · format up to max_records on-disk WAL records as
 * text into buf (the deception-replay timeline).  Returns bytes written. */
int sotfs_wal_export(char *buf, int cap, int max_records);

/* PR 8 · scan WAL forward and return offset of LAST CHECKPOINT record.
 * Returns SOTFS_WAL_OFFSET if no CHECKPOINT exists yet.  Used for
 * operational inspection · the per-subsystem replays in PR 6 keep
 * their full-scan behaviour for correctness (CHECKPOINT-bounded
 * replay is a future optimisation pending the durability invariant). */
uint64_t sotfs_wal_find_last_checkpoint(void);

/* §10 · compaction. sotfs_wal_set_graph hands the WAL the graph it should
 * re-serialise; without it compaction cannot run and the region behaves exactly
 * as it did before (fills, then stops). Called once at mount by the owner of the
 * graph. sotfs_wal_compact is also callable directly, e.g. at checkpoint. */
struct sotfs_graph;
void sotfs_wal_set_graph(struct sotfs_graph *g);
int  sotfs_wal_compact(void);

/* PR 6 · raw storage read helper · per-subsystem replays (procd,
 * anomaly, sotnet) walk the WAL region using this thin wrapper around
 * the storage vtable's read_block.  Returns 0 on success, negative
 * errno on backend failure or pre-init.  Bytes copied are guaranteed
 * to be exactly `len` when the return is 0.  Used by replay_procd.c /
 * replay_anomaly.c / replay_sotnet.c in src/sotfs/. */
int sotfs_storage_read(uint64_t off, void *buf, uint32_t len);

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
/* Hard link · both paths are absolute, because a replay has to resolve them and
 * inode ids do not survive one. */
void  sotfs_wal_log_link       (uint64_t tx, const char *newpath, const char *oldpath);
void  sotfs_wal_log_write_path (uint64_t tx, const char *path, uint32_t offset,
                                  const void *buf, uint32_t len);
void  sotfs_wal_log_install      (uint64_t tx, const char *path,
                                  const void *content, uint32_t len);

/* Journal WHERE a file's bytes are, not the bytes.  Splits across records at
 * SOTFS_WAL_BLKMAP_PER_REC, so `n` is not capped by the caller.  Keyed by PATH
 * for the same reason KIND_WRITE is: inode ids are not stable across replay. */
void  sotfs_wal_log_blkmap       (uint64_t tx, const char *path,
                                  const sotfs_wal_blkmap_ent_t *ents, uint32_t n);
/* Journal a directory chain by PATH · the parent side of a path-keyed write.
 * `mode` applies to the final component (0 → 0755), like mkdir -p -m. */
void  sotfs_wal_log_mkdirp       (uint64_t tx, const char *path, uint32_t mode);
/* Journal a deletion by PATH · safe under any parent, unlike KIND_UNLINK. */
void  sotfs_wal_log_unlinkp      (uint64_t tx, const char *path);
/* Journal a rename by PATH · safe under any parent, unlike KIND_RENAME, y con
 * el clobber del destino adentro del mismo record. */
void  sotfs_wal_log_renamep      (uint64_t tx, const char *oldpath,
                                  const char *newpath);

/* α · per-subsystem writers.  Each computes the v2 header + CRC, writes
 * to virtio-blk synchronously, returns 0 on commit, -1 on full / IO. */
int sotfs_wal_log_procd_mut    (const sotfs_wal_payload_procd_mut_t    *p);
/* Fase 6 · la configuracion persistente: registrar una vez confirmada una transaccion; leer la ULTIMA al arrancar.  `sotfs_wal_last_config` devuelve 0 si hay una
 * (en *out; *total = cuantas hay en la mitad vigente), -2 si no hay ninguna.  Un registro con el CRC malo (escritura cortada) se ignora: nunca se restaura a medias. */
int sotfs_wal_log_config       (const sotfs_wal_payload_config_t       *p);
int sotfs_wal_last_config      (sotfs_wal_payload_config_t *out, uint32_t *total);
int sotfs_wal_log_anomaly_ev  (const sotfs_wal_payload_anomaly_ev_t  *p);
int sotfs_wal_log_sotnet_synth(const sotfs_wal_payload_sotnet_synth_t *p);
int sotfs_wal_log_checkpoint   (const sotfs_wal_payload_checkpoint_t   *p);

#endif /* SOTFS_WAL_H */
