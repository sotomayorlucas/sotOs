/*
 * sotOs · sotFS- Phase 1 · DPO graph primitives
 *
 * Manages the in-memory DPO graph: Inodes, Edges, and Blocks.
 * Sizes per graph instance:
 *   - SOTFS_MAX_INODES  =  64 inodes
 *   - SOTFS_MAX_EDGES   = 128 edges
 *   - SOTFS_MAX_BLOCKS  =  16 blocks  (16 × 4096 = 64 KiB data)
 *
 * NOTE: sotfs_graph_t contains 64 KiB of block data.  Callers MUST
 * declare sotfs_graph_t as a local variable (NOT static / file-scope)
 * unless they explicitly accept the BSS/stack cost.
 */

#include <sotfs/graph.h>
#include <sotfs/blkdev.h>
#include <sotos/string.h>
#include <stddef.h>
#include <string.h>

/* ── LA GENERACION TOPOLOGICA DEL GRAFO ───────────────────────────────────
 *
 * Sube cada vez que cambia la ESTRUCTURA (un inodo o una arista que nace o
 * muere).  No sube cuando cambia el CONTENIDO de un archivo, porque eso no
 * mueve ninguna arista.
 *
 * Existe porque la curvatura se recalculaba en cada commit, incluido cada
 * write(2).  Medido en la suite gVisor: el 89% del coste de un write de UN
 * byte era ese recalculo —O(E^2) sobre todas las aristas— y los 2049 writes
 * de MMapFileTest.Read imprimian 2049 veces el MISMO numero:
 *
 *     [graph-curvature] op=sotfs:write mean_k=30.153 min_edge=27 min_k=1.000
 *
 * 2049 veces, identico, porque no podia cambiar.  El comentario del
 * recalculo decia «small graph · O(E^2) tolerable»: era cierto cuando se
 * escribio y dejo de serlo cuando el grafo crecio.
 *
 * Se incrementa ACA, en las mutadoras, y no en quien las llama: asi no hay
 * ningun camino nuevo que pueda olvidarse de avisar. */
static unsigned long g_topo_gen;
unsigned long sotfs_graph_topology_gen(void) { return g_topo_gen; }

/* ── helpers ──────────────────────────────────────────────────────────── */

static inline int
_inode_slot(const sotfs_graph_t *g, int id)
{
    (void)g;
    /* id == slot index + 1 (0 is reserved for "free") */
    if (id <= 0 || id > SOTFS_MAX_INODES)
        return -1;
    return id - 1;
}

static inline int
_edge_slot(const sotfs_graph_t *g, int id)
{
    (void)g;
    if (id <= 0 || id > SOTFS_MAX_EDGES)
        return -1;
    return id - 1;
}

static inline int
_block_slot(const sotfs_graph_t *g, int id)
{
    (void)g;   /* bound is a compile-time constant; g is for API symmetry */
    if (id <= 0 || id > SOTFS_MAX_BLOCKS)
        return -1;
    return id - 1;
}

/* ── graph_init ───────────────────────────────────────────────────────── */

void
sotfs_graph_init(sotfs_graph_t *g)
{
    int i;

    memset(g, 0, sizeof(*g));

    /* Mark all inodes free (id == 0 ↔ free) */
    for (i = 0; i < SOTFS_MAX_INODES; i++)
        g->inodes[i].id = 0;

    /* Mark all edges free */
    for (i = 0; i < SOTFS_MAX_EDGES; i++)
        g->edges[i].id = 0;

    /* Mark all blocks free */
    for (i = 0; i < SOTFS_MAX_BLOCKS; i++)
        g->blocks[i].id = 0;

    g->next_inode_hint = 0;
    g->next_edge_hint  = 0;
    g->next_block_hint = 0;

    /* Create the root directory inode (id = 1) */
    g->root_id = sotfs_alloc_inode(g, SOTFS_KIND_DIR, 0755);
}

/* ── sotfs_alloc_inode ───────────────────────────────────────────────── */

int
sotfs_alloc_inode(sotfs_graph_t *g, sotfs_inode_kind_t kind, uint32_t mode)
{
    int i, slot;

    for (i = 0; i < SOTFS_MAX_INODES; i++) {
        slot = (g->next_inode_hint + i) % SOTFS_MAX_INODES;
        if (g->inodes[slot].id == 0) {
            ++g_topo_gen;                    /* nace un inodo */
            g->inodes[slot].id         = slot + 1;  /* 1-based id */
            g->inodes[slot].kind       = kind;
            g->inodes[slot].mode       = mode;
            g->inodes[slot].size       = 0;
            g->inodes[slot].generation = 0;
            g->inodes[slot].nlink      = (kind == SOTFS_KIND_DIR) ? 2 : 1;
            g->next_inode_hint = (slot + 1) % SOTFS_MAX_INODES;
            return g->inodes[slot].id;
        }
    }
    return 0;  /* 0 == no space */
}

/* ── sotfs_alloc_edge ────────────────────────────────────────────────── */

int
sotfs_alloc_edge(sotfs_graph_t *g, int parent_id, int child_id,
                 const char *name)
{
    int i, slot;

    for (i = 0; i < SOTFS_MAX_EDGES; i++) {
        slot = (g->next_edge_hint + i) % SOTFS_MAX_EDGES;
        if (g->edges[slot].id == 0) {
            ++g_topo_gen;                    /* nace una arista */
            g->edges[slot].id        = slot + 1;  /* 1-based id */
            g->edges[slot].parent_id = parent_id;
            g->edges[slot].child_id  = child_id;
            sotos_strlcpy(g->edges[slot].name, name, SOTFS_MAX_NAME);
            g->next_edge_hint = (slot + 1) % SOTFS_MAX_EDGES;
            return g->edges[slot].id;
        }
    }
    return 0;
}

/* ── sotfs_alloc_block ───────────────────────────────────────────────── */

int
sotfs_alloc_block(sotfs_graph_t *g, int file_id, uint32_t offset)
{
    int i, slot;

    for (i = 0; i < SOTFS_MAX_BLOCKS; i++) {
        slot = (g->next_block_hint + i) % SOTFS_MAX_BLOCKS;
        if (g->blocks[slot].id == 0) {
            int disk_blk = 0;

            /* Allocate the backing 4 KiB on the disk-backed store.  The store
             * is the data path now (blocks[].data is gone).  GUARD: if the
             * blkdev is uninitialised (sotfs_blk_total()==0 — a pre-init access
             * or a degraded boot, e.g. the on-stack selftest graph that never
             * inits the store), do NOT call sotfs_blk_alloc() into a dead store.
             * The mapping slot is claimed with disk_blk==0; io.c treats a
             * disk_blk==0 block as a sparse hole (reads zero, writes drop). */
            if (sotfs_blk_total() != 0) {
                disk_blk = sotfs_blk_alloc();   /* 0 on ENOSPC */
                if (disk_blk == 0)
                    return 0;                   /* ENOSPC · roll back: slot left free */
                /* UN BLOQUE RECIEN ASIGNADO SE PONE EN CERO.
                 *
                 * El almacen recicla bloques, asi que el que sale del
                 * asignador trae los bytes del archivo anterior.  Un archivo
                 * nuevo con un AGUJERO —pwrite en el offset 100 sobre un
                 * archivo vacio— leia esos bytes en vez de ceros: no es solo
                 * una diferencia de semantica, es contenido de OTRO archivo
                 * saliendo por un agujero.
                 *
                 * Linux garantiza que un agujero lee ceros, y un sistema que
                 * ademas contiene procesos no puede permitirse menos.
                 * (gVisor: WriteTest.PwriteBeyondEOFCreatesHole.) */
                static const uint8_t zero_blk[SOTFS_BLOCK_SIZE];
                (void)sotfs_blk_write(disk_blk, zero_blk);
            }

            g->blocks[slot].id       = slot + 1;  /* 1-based id */
            g->blocks[slot].file_id  = file_id;
            g->blocks[slot].offset   = offset;
            g->blocks[slot].length   = 0;
            g->blocks[slot].disk_blk = disk_blk;
            g->next_block_hint = (slot + 1) % SOTFS_MAX_BLOCKS;
            return g->blocks[slot].id;
        }
    }
    return 0;
}

/* ── sotfs_attach_block ──────────────────────────────────────────────── */

int sotfs_block_owner(const sotfs_graph_t *g, int disk_blk)
{
    if (g == NULL || disk_blk <= 0) return 0;
    for (int i = 0; i < SOTFS_MAX_BLOCKS; i++)
        if (g->blocks[i].id != 0 && g->blocks[i].disk_blk == disk_blk)
            return g->blocks[i].file_id;
    return 0;
}

const char *sotfs_attach_why_name(sotfs_attach_why_t why)
{
    switch (why) {
    case SOTFS_ATTACH_OK:            return "ok";
    case SOTFS_ATTACH_BADARG:        return "badarg";
    case SOTFS_ATTACH_ALIAS_REPOINT: return "alias-repoint";
    case SOTFS_ATTACH_ALIAS_NEW:     return "alias-new";
    case SOTFS_ATTACH_NOSLOT:        return "sin-ranura";
    case SOTFS_ATTACH_MARK_FAILED:   return "blk_mark";
    default:                         return "?";
    }
}

int
sotfs_attach_block(sotfs_graph_t *g, int file_id, uint32_t offset,
                   uint32_t length, int disk_blk, sotfs_attach_why_t *why)
{
    int i, slot, free_slot = -1;
    /* Cada salida por 0 pone su razon. El llamador traducia las cinco a -28
     * con el comentario "out of mapping slots", que era una de ellas dicha
     * como si fueran todas. */
    sotfs_attach_why_t w = SOTFS_ATTACH_OK;
    #define ATTACH_FAIL(reason) do { w = (reason); goto fail; } while (0)

    if (g == NULL || file_id <= 0 || disk_blk <= 0) ATTACH_FAIL(SOTFS_ATTACH_BADARG);
    if (length > SOTFS_BLOCK_SIZE) length = SOTFS_BLOCK_SIZE;

    /* Idempotent on (file_id, offset).  A replayed block-map may name a range
     * this graph already maps -- from an earlier record in the same replay, or
     * from a re-installed fixture -- and claiming a SECOND slot for it would
     * leak a mapping entry per boot in exactly the way this record exists to
     * stop, only in the graph instead of the bitmap. */
    for (i = 0; i < SOTFS_MAX_BLOCKS; i++) {
        if (g->blocks[i].id != 0) {
            if (g->blocks[i].file_id == file_id && g->blocks[i].offset == offset) {
                /* THE NEVER-ALIAS RULE APPLIES HERE TOO, and it did not.
                 *
                 * This branch re-pointed an existing mapping at whatever
                 * disk_blk the record named, without asking whether anyone
                 * else already named it -- so the guard below could be
                 * walked straight past by any record that happened to hit
                 * an (file_id, offset) pair the graph already had.
                 *
                 * Measured when §10g's compaction landed: aliased went 0 -> 1
                 * on the first boot that replayed a compacted image and
                 * settled at 2, with the colliding pairs both of the shape
                 * `off=0 len=6` against a full-length mapping. A count alone
                 * would not have found this; naming the pair did.
                 *
                 * Re-pointing at the SAME block is the ordinary idempotent
                 * case and stays allowed. */
                if (g->blocks[i].disk_blk != disk_blk) {
                    int k;
                    for (k = 0; k < SOTFS_MAX_BLOCKS; k++)
                        if (k != i && g->blocks[k].id != 0 &&
                            g->blocks[k].disk_blk == disk_blk)
                            ATTACH_FAIL(SOTFS_ATTACH_ALIAS_REPOINT);
                }
                g->blocks[i].length   = length;
                g->blocks[i].disk_blk = disk_blk;
                sotfs_blk_mark(disk_blk);
                if (why) *why = SOTFS_ATTACH_OK;
                return g->blocks[i].id;
            }
        } else if (free_slot < 0) {
            free_slot = i;
        }
    }
    /* NEVER ALIAS · refuse a disk block another mapping already names.
     *
     * Measured after this function landed: aliased=1 from the second boot on.
     * Reattaching makes the WAL's history authoritative, and that history has
     * HOLES -- lazy_init deletes four .enc twins by calling sotfs_rewrite_unlink
     * directly, which journals nothing. So replay resurrects a deleted file and
     * hands it a block that now legitimately belongs to somebody else, and two
     * files end up sharing a 4 KiB page where writing one corrupts the other.
     *
     * Before block maps this could not happen: replay rebuilt files from
     * journalled content into FRESH blocks, so a resurrected file wasted space
     * instead of colliding. Reattaching is right, but it makes an unfaithful log
     * dangerous rather than merely wasteful -- so the aliasing case fails loudly
     * here instead of corrupting quietly, whatever the log says. */
    for (i = 0; i < SOTFS_MAX_BLOCKS; i++)
        if (g->blocks[i].id != 0 && g->blocks[i].disk_blk == disk_blk)
            ATTACH_FAIL(SOTFS_ATTACH_ALIAS_NEW);

    if (free_slot < 0) ATTACH_FAIL(SOTFS_ATTACH_NOSLOT);
    slot = free_slot;

    /* CLAIM the bit rather than allocate one.  Normally it is already set (the
     * bitmap outlived the boot); marking is idempotent so g_used stays honest
     * for statfs.  On a bitmap that was zeroed -- a self-formatted region -- it
     * re-establishes ownership so a later alloc cannot hand the same block to
     * somebody else. */
    if (sotfs_blk_mark(disk_blk) != 0) ATTACH_FAIL(SOTFS_ATTACH_MARK_FAILED);

    g->blocks[slot].id       = slot + 1;      /* 1-based id */
    g->blocks[slot].file_id  = file_id;
    g->blocks[slot].offset   = offset;
    g->blocks[slot].length   = length;
    g->blocks[slot].disk_blk = disk_blk;
    if (slot + 1 > g->next_block_hint)
        g->next_block_hint = (slot + 1) % SOTFS_MAX_BLOCKS;
    if (why) *why = SOTFS_ATTACH_OK;
    return g->blocks[slot].id;

fail:
    if (why) *why = w;
    return 0;
    #undef ATTACH_FAIL
}

/* ── free helpers ────────────────────────────────────────────────────── */

void
sotfs_free_inode(sotfs_graph_t *g, int id)
{
    int slot = _inode_slot(g, id);
    /* S-001 · The clearing belongs under the guard with the count.  It had slipped out of it (a line added between an unbraced `if`
     * and its statement, 6a5773fa): an id that names no inode gives slot -1, and inodes[] is the first thing in the graph, so 72
     * bytes of zeros went in front of the graph itself.  The compiler said so (-Wmisleading-indentation); nobody was reading. */
#ifdef MUT_SOTFS_FREE_INODE_UNGUARDED            /* as it was */
    if (slot >= 0)
        ++g_topo_gen;
    memset(&g->inodes[slot], 0, sizeof(sotfs_inode_t));
#else
    if (slot >= 0) {
        ++g_topo_gen;                        /* muere un inodo */
        memset(&g->inodes[slot], 0, sizeof(sotfs_inode_t));
    }
#endif
}

void
sotfs_free_edge(sotfs_graph_t *g, int id)
{
    int slot = _edge_slot(g, id);
    if (slot >= 0) {
        ++g_topo_gen;                        /* muere una arista */
        memset(&g->edges[slot], 0, sizeof(sotfs_edge_t));
    }
}

void
sotfs_free_block(sotfs_graph_t *g, int id)
{
    int slot = _block_slot(g, id);
    if (slot >= 0) {
        /* Release the backing disk block before clearing the mapping slot.
         * sotfs_blk_free is a no-op on 0/out-of-range, so an unbacked
         * (store-down) block frees cleanly too. */
        sotfs_blk_free(g->blocks[slot].disk_blk);
        memset(&g->blocks[slot], 0, sizeof(sotfs_block_t));
    }
}

/* ── sotfs_find_edge ─────────────────────────────────────────────────── */

int
sotfs_find_edge(const sotfs_graph_t *g, int parent_id, const char *name)
{
    int i;

    for (i = 0; i < SOTFS_MAX_EDGES; i++) {
        const sotfs_edge_t *e = &g->edges[i];
        if (e->id != 0 && e->parent_id == parent_id) {
            /* Compare using sotos_strlcpy semantics: names must match exactly */
            const char *en = e->name;
            const char *n  = name;
            /* simple strcmp-equivalent: compare up to SOTFS_MAX_NAME chars */
            int j = 0;
            while (j < SOTFS_MAX_NAME && en[j] == n[j] && en[j] != '\0')
                j++;
            if (j < SOTFS_MAX_NAME && en[j] == n[j])
                return e->id;
        }
    }
    return 0;  /* not found */
}

/* ── sotfs_resolve_path ──────────────────────────────────────────────── */

/*
 * Walks an absolute path (must start with '/') through the edge graph,
 * starting from an EXPLICIT root inode (install-arc · per-mount roots: one
 * shared graph, distinct top-level subtrees for /tmp, /var, the /usr upper).
 * Returns the inode id of the final component, or 0 on error.
 * Only handles absolute paths.  No symlink resolution.
 */
int
sotfs_resolve_path_from(const sotfs_graph_t *g, int root_id, const char *path)
{
    char component[SOTFS_MAX_NAME];
    int cur_id;
    const char *p;
    int edge_id, slot;

    if (!path || path[0] != '/')
        return 0;

    cur_id = (root_id > 0) ? root_id : g->root_id;
    p      = path + 1;  /* skip leading '/' */

    while (*p) {
        /* Extract next path component */
        int len = 0;
        while (p[len] != '/' && p[len] != '\0' && len < SOTFS_MAX_NAME - 1)
            len++;
        if (len == 0) {
            /* trailing slash or double slash: skip */
            if (*p == '/')
                p++;
            continue;
        }
        memcpy(component, p, (size_t)len);
        component[len] = '\0';
        p += len;
        if (*p == '/')
            p++;

        /* Look up component under cur_id */
        edge_id = sotfs_find_edge(g, cur_id, component);
        if (edge_id == 0)
            return 0;

        slot = _edge_slot(g, edge_id);
        if (slot < 0)
            return 0;
        cur_id = g->edges[slot].child_id;
    }

    return cur_id;
}

/* Resolve from the graph's default root (legacy callers).  Thin wrapper over
 * sotfs_resolve_path_from(g, g->root_id, path). */
int
sotfs_resolve_path(const sotfs_graph_t *g, const char *path)
{
    return sotfs_resolve_path_from(g, g ? g->root_id : 0, path);
}
