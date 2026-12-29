#include <sot/ipc.h>
/*
 * sotOs · LUCAS · sotFS VFS backend · DPO graph mounted at /tmp.
 *
 * Single shared sotfs_graph_t per orch (all sotBoxes see the same /tmp).
 * Each open file occupies a slot in a fixed-size handle pool.
 *
 * Phase 2 wires the 5 DPO rewrites from sotos-sotfs into the existing
 * LUCAS VFS interface.  No persistence (Phase  adds the WAL).
 *
 * Hard constraints (§12.6):
 *   - selftest is NOT called here; it lives in sotos-sotfs-test only.
 *   - -Os is applied only to this NEW file, never to existing orch/lucas
 *     files (constraint 2 from Phase 2 spec).
 *   - The graph is a file-scope static · single shared instance for all
 *     sotBoxes (orch is single-threaded).
 */

#include <lucas/persona_identity.h>   /* SOTOS_PERSONA_HOSTNAME · per-installation decoy name */
#include <sotos/path_matcher.h>       /* SOTOS_BAIT_AWS_CREDS · el mismo literal
                                       * que el clasificador de credenciales
                                       * tiene que reconocer */
#include <sottrace/trace.h>
#include <sotfs/op_log.h>
#include <sotfs/graph.h>
#include "lucas/clock.h"
#include <sotfs/rewrite.h>
#include <sotfs/graph_curvature.h>
#include <sotfs/wal.h>
#include <sotfs/wal_ipc.h>
#include <sotfs/storage_virtio_blk.h>
#include <sotfs/binstore.h>            /* el bundle de CA vive en el binstore */
#include <lucas/ca_hashdir.h>          /* generado · scripts/gen-ca-hashdir.sh */
#include <sotfs/blkdev.h>
#include <sotfs/layout.h>
#include <lucas/linux_abi.h>
#include <lucas/vfs.h>
#include <lucas/operator_fs.h>
#include <lucas/sotfs_mount.h>   /* Install-arc · per-mount root state */
#include <orch/proto.h>
#include <orch/anomaly_log.h>
#include "lucas/cow_overlay.h"   /* Phase C · per-session COW-lite read-merge */
#include "lucas/file_view.h"     /* sesion o grupo caido · de quien es lo que se ve */
#include "lucas/sotfs_session.h" /* apk-fs · per-session sotfs-upper ownership + reap */
/* apk-fs · the per-session owner map (sotfs_session.h, kept sotKernel-dep-free for the
 * host unit test) hand-mirrors SOTFS_MAX_INODES; assert they stay in lockstep so a
 * future graph bump can't silently leave high inodes untaggable (ownership leak). */
_Static_assert(LUCAS_SOTFS_SESS_MAX_INODES == SOTFS_MAX_INODES,
               "owner-map size must equal the sotfs graph inode count — bump LUCAS_SOTFS_SESS_MAX_INODES in include/lucas/sotfs_session.h");
#include <sotguard/event.h>
#include <lucas/simulated_attacker_py.h>   /* xxd-generated · installs /simulated_attacker.py */
#include <lucas/tcc_runmain_o.h>        /* xxd-generated · installs /runmain.o (tcc -run stub) */
#include <lucas/hello_dyn_bin.h>        /* xxd-generated · installs /hello_dyn.bin (=/tmp/hello_dyn.bin · apk-fs P3 T4) */
#include <lucas/spike_dyn_bin.h>        /* xxd-generated · installs /spike_dyn.bin (=/tmp/spike_dyn.bin · slice-2 C4 spike) */
#include <lucas/spikelib_so.h>          /* xxd-generated · installs /libspikelib.so (=/tmp/libspikelib.so · slice-2 C4 spike) */
#include <lucas/dpkg_hello_deb.h>       /* xxd-generated · installs /hello.deb (=/tmp/hello.deb · install arc P0.1) */
#include <lucas/dpkg_sotmark_deb.h>     /* xxd-generated · installs /sotmark.deb (postinst /etc demo · P1b) */
#include <lucas/dpkg_db_seed.h>         /* xxd-generated · seeds /var/lib/dpkg DB (install arc P1.3) */
#include <lucas/apt_tree_seed.h>        /* committed · apt /etc config bytes (apt arc P0 · /var dirs seeded here) */
#include "sto_local.h"
#include "state.h"
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

/* ── LOS POOLS DE HANDLES SON GLOBALES · Y ERAN DIMINUTOS ────────────────
 *
 * Cada backend guarda sus archivos abiertos en un pool que comparten TODAS
 * las cajas.  Eran: sotfs 128, tabla estatica 16, /proc 8, bundles de CA 4,
 * stdlib de python 8.  Un solo proceso que mantenga 16 archivos estaticos
 * abiertos dejaba sin servicio a todo el sistema — /etc, /sys, los stubs de
 * /bin — y Linux no tiene ningun tope global parecido.
 *
 * Lo encontro awk partiendo el bundle de CA en un archivo por autoridad: se
 * quedo sin descriptores en el 129 con la tabla de fds del proceso en 256.
 * No era la tabla: era este pool, que devuelve EMFILE al agotarse.
 *
 * Cuanto se agranda cada uno esta MEDIDO, no elegido por comodidad: cada
 * byte estatico del orch lo respalda un frame fisico al arrancar, y el
 * arranque corre con un margen minimo (ver src/root/bootstrap.c).  La primera
 * version los llevo a 1024/256/64/64/64 (~480 KB) y, junto con los buffers de
 * execve, la caja NO ARRANCO: «Mapping structure allocation failed».
 *
 * Asi que se agranda lo que se vio fallar o lo que no cuesta: sotfs a 384
 * (88 B c/u · awk necesito 145 abiertos), la tabla estatica a 48 (608 B c/u),
 * CA y stdlib a 32 (un bool c/u).  /proc queda en 8: cada handle lleva un
 * buffer de 4 KB y no se lo vio agotarse.
 *
 * La tabla de fds POR PROCESO sigue en 256 (`ulimit -n`): cada fd extra
 * cuesta 1488 B en cada una de las 34 cajas estaticas.  Llevarla a 1024
 * pide tablas dinamicas, no un numero mas grande. */
#define SOTFS_HANDLE_POOL 384   /* GLOBAL · ver la nota de abajo */

/* Per-open-file descriptor in the handle pool. */
typedef struct {
    bool in_use;
    int  inode_id;
    int  flags;
    size_t next_child_edge; /* getdents iterator: index into g_sotfs.edges[] */
    char path[64];          /* sottrace · P3 · VFS path captured at open time */
} sotfs_handle_t;

/* Single shared graph for the whole orch instance. */
static sotfs_graph_t  g_sotfs;
static sotfs_handle_t g_handles[SOTFS_HANDLE_POOL];
static bool           g_initialised = false;

/* Deception-fidelity · per-mount roots (var/usr/etc) are created as children of
 * the graph root, which is ALSO /tmp's resolution root — so without this they
 * would show up in `ls /tmp` (a real Linux host has no /tmp/var → anti-honeypot
 * tell).  Registered names are hidden from the GRAPH-ROOT getdents listing only.
 * The explicit-path alias (cat /tmp/var/x) still resolves — a far subtler
 * residual that requires guessing the internal layout. */
static const char *g_hidden_roots[8];
static int         g_hidden_root_count;

static void sotfs_hidden_root_register(const char *name)
{
    if (!name || !*name) return;
    for (int i = 0; i < g_hidden_root_count; ++i)
        if (strcmp(g_hidden_roots[i], name) == 0) return;   /* dedup */
    if (g_hidden_root_count >= (int)(sizeof(g_hidden_roots)/sizeof(g_hidden_roots[0])))
        return;                                              /* bounded */
    g_hidden_roots[g_hidden_root_count++] = name;
}

static int sotfs_is_hidden_root(const char *name)
{
    for (int i = 0; i < g_hidden_root_count; ++i)
        if (strcmp(g_hidden_roots[i], name) == 0) return 1;
    return 0;
}

/* Forward declaration: lazy_init is defined below lucas_sotfs_install
 * because the two are mutually recursive (lazy_init calls install, install
 * calls lazy_init which returns immediately via g_initialised guard). */
static void lazy_init(void);

/* Install-arc · per-mount root resolution.  A sotfs mount carries a
 * sotfs_mount_t* in backend_state; each mount resolves its mount-relative
 * suffix from its OWN root inode (so /tmp, /var, and the /usr upper are
 * distinct top-level subtrees in the one shared g_sotfs graph).  A NULL
 * backend (or root_id<=0) falls back to the real graph root — keeping every
 * legacy/direct caller (orch honey-install, the public lucas_sotfs_*) working
 * exactly as before. */
/* A PATH KEY IS ONLY STABLE IF IT IS ABSOLUTE IN THE SAME NAMESPACE.
 *
 * There is more than one root. sotfs_mount_make_root("var") creates a /var node
 * under the global root, and every op under that mount resolves its path with
 * sotfs_resolve_path_from(&g_sotfs, mount_root, path) -- so "/lib/dpkg/status"
 * under the var mount means "/var/lib/dpkg/status" in the graph.
 *
 * The WAL stored the mount-relative form, and replay resolves from the GLOBAL
 * root, so those records named a path that does not exist. Measured every boot:
 *   apply FAILED kind=0x2 rc=-3  name=apk
 *   apply FAILED kind=0x1 rc=-2  name=dpkg.list
 *   apply FAILED kind=0x8 rc=-28 name=/lib/apk/db/installed
 * and the blocks those records would have reattached stayed owned by nobody.
 *
 * Qualifying costs no new machinery: the mount node itself is a child of the
 * global root, and its own mkdir is journalled with the ROOT as parent -- the
 * one numeric parent id that does mean the same thing on replay.
 *
 * Reusing g_hidden_roots rather than keeping a second id->name table: two
 * registries of "which mounts exist" is two things to keep in step. Bounded at
 * 8 and only walked for a non-global root, so the cost lands on /var-family
 * mutations and nothing else. */
static const char *mount_name_of(int root_id)
{
    char p[72];
    for (int i = 0; i < g_hidden_root_count; ++i) {
        snprintf(p, sizeof(p), "/%s", g_hidden_roots[i]);
        if (sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id, p) == root_id)
            return g_hidden_roots[i];
    }
    return NULL;
}

/* Returns `path` itself when it is already global-root relative, so callers can
 * pass the result straight to a WAL emitter without a branch. `buf` must
 * outlive that call. An unknown mount falls through unchanged -- wrong, but no
 * more wrong than before, and it does not invent a path that resolves to
 * something else. */
static const char *wal_qualify(int root, const char *path, char *buf, size_t n)
{
    if (path == NULL || path[0] != '/') return path;
    if (root <= 0 || root == g_sotfs.root_id) return path;
    const char *mn = mount_name_of(root);
    if (mn == NULL) return path;
    snprintf(buf, n, "/%s%s", mn, path);
    return buf;
}

static inline int backend_root(void *backend)
{
    if (backend) {
        int r = ((sotfs_mount_t *)backend)->root_id;
        if (r > 0) return r;
    }
    return g_sotfs.root_id;
}

/* LA CLAVE DEL OVERLAY DE SESION ES EL INODO, no la ruta del handle.
 *
 * Era `h->path`, que se corta a 63 bytes y es relativa al montaje: dos archivos
 * de la base con los mismos primeros 63 bytes, o el mismo nombre en dos montajes,
 * compartian entrada, y la sesion leia en uno lo que habia escrito en el otro.
 * El inodo de la base no cambia mientras dura la sesion: ella no lo puede borrar. */
static const char *cow_inode_key(int inode_id, char buf[24])
{
    snprintf(buf, 24, "inode:%d", inode_id);
    return buf;
}

/* DE QUIEN ES LO QUE EL QUE LLAMA VE Y HACE.  Tres preguntas, y se hacen ACA: con condiciones
 * parecidas repartidas por el archivo, una llamada terminaba desmintiendo a la de al lado.
 *
 *   caller_view      con que vista mira (lucas/file_view.h): su sesion, su grupo caido, o 0.
 *   containing_view  donde quedan sus cambios.  La misma, salvo la caja de egress del
 *                    operador, que mira como la sesion y escribe en la verdad.
 *   creating_view    de quien es lo que CREA.  Una caja sin sesion que se instala en una ruta
 *                    de persistencia la crea en la verdad a proposito: tiene que seguir ahi
 *                    despues de un reinicio (F_persistence). */
static int view_tier(const lucas_state_t *c) { return c->cow_session ? 2 : c->tier; }   /* para la traza */
static uint32_t caller_view(void) { return lucas_file_view(lucas_get_current_caller()); }

static uint32_t containing_view(void) { return lucas_file_view_writes(lucas_get_current_caller()); }

static uint32_t creating_view(void)
{
    const lucas_state_t *c = lucas_get_current_caller();
    if (!c || c->cow_session) return c ? c->cow_session : 0;
    return (c->pending_sotfs_hint & SOTFS_HINT_FUNCTOR_PERSISTENCE) ? 0 : c->cow_group;
}

/* Una caja caida SIN vista no existe (lucas_file_view_split se la da a todas).  Si un camino
 * de arranque se la saltara, se niega: ni la verdad ni un exito inventado. */
static bool fallen_without_view(void)
{
    const lucas_state_t *c = lucas_get_current_caller();
    return c && c->functor && (c->functor->is_isolated || c->functor->writes_silenced) &&
           lucas_file_view(c) == 0;
}

/* La vista del que llama si sus cambios sobre `inode_id` van al overlay; 0 si van al
 * grafo, porque el inodo es suyo o porque no tiene vista aparte. */
static uint32_t view_over_base(int inode_id)
{
    const uint32_t view = containing_view();
    return view && lucas_sotfs_session_owner(inode_id) != view ? view : 0;
}

/* El tamaño que la sesion ve de un inodo de la base · el del overlay si lo toco.
 * Sin esto un `stat` desmentia al `read` de al lado, y O_APPEND —que pregunta el
 * tamaño antes de escribir— ponia el segundo `>>` encima del primero. */
static uint64_t cow_visible_size(int inode_id, uint64_t base_size)
{
    char key[24];
    const uint32_t sess = view_over_base(inode_id);
    const int n = sess ? lucas_cow_len(sess, cow_inode_key(inode_id, key)) : -1;
    return n >= 0 ? (uint64_t)n : base_size;
}

/* Los permisos que ve el que llama: los que su vista le puso, o los del inodo. */
static uint32_t visible_mode(const sotfs_inode_t *ino)
{
    const uint32_t view = view_over_base(ino->id);
    const int own = view ? lucas_sotfs_session_mode(ino->id, view) : -1;
    return own >= 0 ? (ino->mode & ~07777u) | (uint32_t)own : ino->mode;
}

/* Clock-fidelity · wall-clock seconds from the real-time clock.  The pure
 * sotfs library stays clock-free; the lucas layer stamps the inode here. */
__attribute__((unused)) static int64_t sotfs_now_sec(void) { int64_t s, n; lucas_now_realtime(&s, &n); (void)n; return s; }

/* …y la misma hora CON los nanosegundos, que es la que se guarda.  Ver el
 * comentario de mtime_nsec en include/sotfs/graph.h: el reloj siempre los
 * tuvo, el inodo los tiraba. */
static void sotfs_now(int64_t *sec, uint32_t *nsec)
{
    int64_t s = 0, n = 0;
    lucas_now_realtime(&s, &n);
    *sec = s; *nsec = (uint32_t)n;
}

/* Stamp ctime+mtime+atime on a freshly-created inode (by 1-based id). */
static void sotfs_stamp_create(int inode_id)
{
    if (inode_id <= 0) return;
    int slot = inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return;
    /* …y el numero, que pudo ser de otro archivo: ni dueño, ni borrado, ni overlay de antes. */
    char key[24];
    lucas_sotfs_session_fresh(inode_id);
    lucas_cow_drop(cow_inode_key(inode_id, key));
    int64_t now; uint32_t nsec; sotfs_now(&now, &nsec);
    g_sotfs.inodes[slot].mtime_sec = now;
    g_sotfs.inodes[slot].ctime_sec = now;
    g_sotfs.inodes[slot].atime_sec = now;
    g_sotfs.inodes[slot].mtime_nsec = nsec;
    g_sotfs.inodes[slot].ctime_nsec = nsec;
    g_sotfs.inodes[slot].atime_nsec = nsec;
}

/* Bump mtime (and ctime · metadata-changing write) on a written inode. */
static void sotfs_stamp_write(int inode_id)
{
    if (inode_id <= 0) return;
    int slot = inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return;
    int64_t now; uint32_t nsec; sotfs_now(&now, &nsec);
    g_sotfs.inodes[slot].mtime_sec = now;
    g_sotfs.inodes[slot].ctime_sec = now;
    g_sotfs.inodes[slot].mtime_nsec = nsec;
    g_sotfs.inodes[slot].ctime_nsec = nsec;
}

/* sotFS- · expose the graph to graph_curvature.c without coupling the header. */
sotfs_graph_t *backends_sotfs_get_graph(void)
{
    if (!g_initialised) return NULL;
    return &g_sotfs;
}

/* Fase 6 · levanta el sotfs (el grafo, el WAL y el replay) SIN esperar al primer acceso al sistema de archivos.  Normalmente se inicializa perezosamente, asi que en un
 * arranque que todavia no toco el FS del senuelo el WAL "no esta inicializado" -- y la configuracion persistente del plano de gestion (src/orch/mgmt_cfg.c) ni se puede
 * restaurar al arrancar ni journalear.  Lo llama orch solo cuando el despliegue habilito la escritura. */
void backends_sotfs_ensure_init(void)
{
    lazy_init();
}

/* apk-fs Phase 1 · free a session's entire sotfs-upper subtree.
 *
 * Order-independent: every inode owned by the session is freed directly (its
 * blocks via sotfs_free_block — which releases the disk bitmap, unlike the raw
 * memset in sotfs_rewrite_unlink — then its parent edge, then the inode).  The
 * whole subtree is session-owned, so no base inode can reference a freed node.
 * Create-site tagging is wired (a Tier-2 create lands in the session upper,
 * tagged: see the `[isolated] ... sotfs create` path below), so this does real
 * work at every disconnect.
 *
 * Precondition: every child of every owned directory is itself session-owned
 * (guaranteed by create-site tagging) — else a freed dir could leave an
 * edge dangling to a live base child.
 * Crash consistency.  The GRAPH needs nothing: a session's creates and writes
 * are not journalled, so after a crash replay rebuilds a graph that never had
 * them, whether the crash fell before, during or after this function.  What a
 * crash does leave behind is their data blocks, set in the on-disk bitmap with
 * no owner; the boot line "post-init ... orphaned=N" counts and names them.
 * TODO(sotfs-session): reclaim those blocks at boot (the decision and its
 * hazard: docs/architecture/05-sotfs-bloques-huerfanos.md). */
void lucas_sotfs_session_reap(uint32_t session)
{
    if (session == 0) return;
    sotfs_graph_t *g = &g_sotfs;
    int id = 0;
    while ((id = lucas_sotfs_session_next_owned(session, id)) != 0) {
        for (int b = 0; b < SOTFS_MAX_BLOCKS; b++)
            if (g->blocks[b].id != 0 && g->blocks[b].file_id == id) {
                int bid = g->blocks[b].id;  /* snapshot: sotfs_free_block zeroes the slot */
                sotfs_free_block(g, bid);
            }
        for (int e = 0; e < SOTFS_MAX_EDGES; e++)
            if (g->edges[e].id != 0 && g->edges[e].child_id == id)
                sotfs_free_edge(g, g->edges[e].id);
        sotfs_free_inode(g, id);
    }
    lucas_sotfs_session_clear(session);
}

/*  · PR 3 · apply caller's pending SOTFS hint to the just-resolved inode.
 * Reads lucas_state_t.pending_sotfs_hint (set by PR 4 right before the op),
 * stamps inode->functor_persistence on SOTFS_HINT_FUNCTOR_PERSISTENCE, and
 * clears the hint so it never bleeds across subsequent ops.  No-op when
 * there is no caller (boot-time install, internal init). */
static void apply_pending_sotfs_hint(int inode_id)
{
    if (inode_id <= 0) return;
    int slot = inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return;

    lucas_state_t *caller = lucas_get_current_caller();
    if (!caller) return;
    uint32_t hint = caller->pending_sotfs_hint;
    if (hint == 0) return;

    if (hint & SOTFS_HINT_FUNCTOR_PERSISTENCE) {
        g_sotfs.inodes[slot].functor_persistence = 1;
    }
    caller->pending_sotfs_hint = 0;
}

/* sotFS- · canary-installing API · atomic create-or-overwrite.
 *
 * Path semantics: full path under /tmp (root of the sotFS mount).
 * Content is copied into the graph as a single transactional rewrite.
 * Returns 0 on success, negative errno-like on failure.
 *
 * Currently this is two underlying ops (create_file + file_write) +
 * one STO transaction.  sotFS--Phase-B will make it a single
 * compound DPO rewrite once the rewrite engine supports composite
 * rules.
 */

int lucas_sotfs_install(const char *path, const void *content, size_t len)
{
    /* Delegate to the NESTED-aware installer.  The old Phase-1 body assumed a flat
     * "/<leaf>" path and created the WHOLE remaining path as one leaf name (e.g.
     * "/tmp/gitrepo/README" → leaf "gitrepo/README") — a malformed slash-name edge
     * that readdir emits as one dirent and stat ENOENTs → `find /` exit-1.
     * lucas_sotfs_install_at strips the /tmp prefix, splits, auto-creates the parent
     * chain (mkdir -p), and creates the leaf under its dir. */
    return lucas_sotfs_install_at(path, content, len);
}

/* WINE-M1 (M2a) · recursive mkdir -p in the writable sotfs graph.  Materializes
 * the Windows prefix directory skeleton that wine's symlink-based drive setup
 * (symlink ../drive_c -> dosdevices/c:) would create on a real FS — but LUCAS's
 * symlink is a no-op, so the literal path dosdevices/c:/... must exist as real
 * dirs or wineboot fails "Cannot set the dir to C:\\windows" (ENOENT). */
/* IT CREATED DIRECTORIES AND JOURNALLED NOTHING.
 *
 * The old body recursed with sotfs_rewrite_mkdir and never touched the WAL, so
 * every directory it made existed only in RAM. After a reboot the chain was
 * gone, and a path-keyed record underneath it -- a block map for
 * /lib/dpkg/status, say -- could not resolve its parent and was dropped:
 * `apply FAILED kind=0x8 rc=-2`, with the file's blocks left owned by nobody.
 * Seven such drops in the second boot, twenty-seven in the third.
 *
 * The walk itself now lives at graph level (sotfs_rewrite_mkdir_p) because the
 * replay needs the same walk to apply a KIND_MKDIRP record, and two copies of
 * "create the missing components of this path" would be two chances to
 * disagree. */
/* JOURNAL WHERE THE BYTES ARE, not the bytes · the one place both journalled
 * write paths go through.
 *
 * sotfs_wal_log_write_path stores at most SOTFS_WAL_MAX_BLOB = 512 bytes of
 * content and reports the untruncated length, so anything larger came back from
 * a reboot as a 512-byte stub; and replay rebuilding the file from that content
 * ALLOCATED FRESH BLOCKS over the ones already holding the data -- 63 blocks
 * leaked per boot with the guest idle (tools/heap-leak-gate.sh). A block map
 * fixes both: the bytes never move, and 42 mappings per record covers 172 KiB
 * of file where a content record covered 512 bytes.
 *
 * The fallback to the old content record is deliberate and is NOT dead code: a
 * write to a sparse/unbacked file (blkdev down, RAM-WAL boot) has no disk block
 * to point at, and there the journalled content is the only durable copy there
 * has ever been. Falling back keeps that boot exactly as good as before rather
 * than trading a truncation bug for a total-loss bug. */
#define LUCAS_BLKMAP_STAGE 1024u   /* 12 KiB · covers a 4 MiB single write */

/* ONE staging buffer for both journalled write paths. Not per-call-site: orch
 * is single-threaded and neither path can be inside the other, so a second
 * 12 KiB array would only cost .bss -- which this tree already watches (see
 * docs/known-gaps.md §3/§4 on the .bss floor). */
static sotfs_blkmap_t g_blkmap_stage[LUCAS_BLKMAP_STAGE];

static void sotfs_journal_write(uint64_t tx, const char *fs_path, uint32_t off,
                                const uint8_t *data, uint32_t len,
                                const sotfs_blkmap_t *map, uint32_t n)
{
    if (n > 0 && n <= LUCAS_BLKMAP_STAGE) {
        sotfs_wal_log_blkmap(tx, fs_path, map, n);
        return;
    }
    /* n == 0  · nothing on the device to name (sparse / store down)
     * n > cap · the write spans more blocks than the staging buffer holds, and
     *           journalling only the ones that fit would restore a file with
     *           HOLES -- worse than the truncation, because a short file is at
     *           least obviously short. Take the old path and say so. */
    if (n > LUCAS_BLKMAP_STAGE)
        printf("[wal] blkmap SKIPPED · %s spans %u blocks > %u staged · "
               "falling back to the 512-byte content record\n",
               fs_path, n, LUCAS_BLKMAP_STAGE);
    sotfs_wal_log_write_path(tx, fs_path, off, data, len);
}

static int sotfs_mkdir_p(const char *abspath, uint32_t mode)
{
    if (sotfs_resolve_path(&g_sotfs, abspath) > 0) return 0;     /* already exists */

    sto_local_tx_t tx = sto_local_begin("sotfs:mkdirp", abspath);
    int id = sotfs_rewrite_mkdir_p(&g_sotfs, abspath, mode);
    if (id <= 0) { sto_local_abort(tx); return -1; }
    sotfs_stamp_create(id);   /* clock-fidelity */
    /* One record for the whole chain, keyed by path · replaying it rebuilds
     * every missing component and descends the ones that are already there. */
    sotfs_wal_log_mkdirp((uint64_t)tx, abspath, mode);
    sto_local_commit(tx);
    return 0;
}

/* WINE-M1 · Track M1 (PE execution) · seed a PRE-BAKED, version-matched wine
 * prefix into the writable sotfs graph at /.wine so wine treats the prefix as
 * already initialized and SKIPS the heavy in-guest wineboot bootstrap.  This is
 * an EXPLICIT mode (driven by ORCH_OP_WINE_BAKED), NOT a default — and it does
 * NOT pretend wineboot is solved: it separates "run a user PE" from "full prefix
 * bootstrap" (the latter is Track correctness · Wine M2a).  The .reg hives were
 * generated by tools/wine-bake-prefix.sh in the same alpine wine the subset is
 * staged from, then staged read-only at /usr/share/wine/baseprefix/.  Returns 0
 * on success (any file seeded), -1 on a hard failure. */
int lucas_seed_baked_wineprefix(void)
{
    lazy_init();
    extern int64_t lucas_sysroot_pread(const char *relpath, void *buf, size_t count, int64_t off);

    /* THROUGH sotfs_mkdir_p, so it is JOURNALLED · this whole function used to
     * emit zero WAL records against five kinds of mutation. Every 4 KiB it wrote
     * claimed a bit in the persistent bitmap that nothing would ever name again,
     * so a reboot lost the hives and kept their blocks. Mode 0700 rather than the
     * 0755 mkdir -p would default to: a prefix directory that comes back from a
     * reboot with different permissions than the thing that made it is a tell. */
    if (sotfs_mkdir_p("/.wine", 0700) != 0) {
        printf("[wine-baked] FAILED to create /.wine\n"); return -1; }
    int dir_id = sotfs_resolve_path(&g_sotfs, "/.wine");
    if (dir_id <= 0) { printf("[wine-baked] FAILED to resolve /.wine\n"); return -1; }

    /* WINE-M1 (M2a) · materialize the Windows prefix directory skeleton at the
     * literal path wine resolves C: to (dosdevices/c:/...), since LUCAS's symlink
     * is a no-op and wineboot's wine.inf dir-creation is skipped by the matched
     * .update-timestamp.  Unblocks `chdir C:\\windows` (run: err:wineboot:main
     * "Cannot set the dir to C:\\windows" (2)=ENOENT).  DLLs/NLS still resolve via
     * the unix /usr/lib/wine + /usr/share/wine paths; this is only the dir shell. */
    static const char *const SKEL[] = {
        "/.wine/drive_c",
        "/.wine/dosdevices",
        "/.wine/dosdevices/c:",
        "/.wine/dosdevices/c:/windows",
        "/.wine/dosdevices/c:/windows/system32",
        "/.wine/dosdevices/c:/windows/fonts",
        "/.wine/dosdevices/c:/windows/temp",
        "/.wine/dosdevices/c:/users",
        "/.wine/dosdevices/c:/users/Public",
        "/.wine/dosdevices/c:/users/root",
        "/.wine/dosdevices/c:/users/root/AppData",
        "/.wine/dosdevices/c:/users/root/AppData/Local",
        "/.wine/dosdevices/c:/users/root/AppData/Roaming",
        "/.wine/dosdevices/c:/users/root/Temp",
    };
    int skel_ok = 0;
    for (size_t s = 0; s < sizeof(SKEL) / sizeof(SKEL[0]); ++s)
        if (sotfs_mkdir_p(SKEL[s], 0755) == 0) ++skel_ok;
    printf("[wine-baked] prefix dir skeleton · %d/%zu dirs created (C:\\windows navigable)\n",
           skel_ok, sizeof(SKEL) / sizeof(SKEL[0]));

    static const struct { const char *rel; const char *name; } F[] = {
        { "share/wine/baseprefix/system.reg",        "system.reg"       },
        { "share/wine/baseprefix/user.reg",          "user.reg"         },
        { "share/wine/baseprefix/userdef.reg",       "userdef.reg"      },
        { "share/wine/baseprefix/.update-timestamp", ".update-timestamp"},
    };
    static uint8_t chunk[65536];
    int seeded = 0;
    sto_local_tx_t tx = sto_local_begin("sotfs:baked-prefix", "path=/.wine");
    for (size_t k = 0; k < sizeof(F) / sizeof(F[0]); ++k) {
        char hpath[SOTFS_MAX_NAME];
        snprintf(hpath, sizeof(hpath), "/.wine/%s", F[k].name);

        /* JOURNALLED overwrite. The unlink used to be invisible to the log, and
         * an invisible deletion replays as a resurrection -- which since replay
         * started REATTACHING blocks means the resurrected file can be handed a
         * block that now belongs to someone else (docs/known-gaps.md §10d).
         * Path-keyed, because /.wine's inode id is not the root's and so is
         * reassigned across replays. */
        if (sotfs_find_edge(&g_sotfs, dir_id, F[k].name) != 0) {
            sotfs_rewrite_unlink(&g_sotfs, dir_id, F[k].name);
            sotfs_wal_log_unlinkp((uint64_t)tx, hpath);
        }
        int fid = sotfs_rewrite_create_file(&g_sotfs, dir_id, F[k].name, 0644);
        if (fid <= 0) { printf("[wine-baked] create /.wine/%s failed (rc=%d)\n", F[k].name, fid); continue; }
        sotfs_stamp_create(fid);   /* clock-fidelity */
        /* No create record: the block map below resolves by path and creates
         * what it does not find, parent chain included. A create_file record
         * here would cost a frame per hive AND carry /.wine's unstable id. */
        int64_t off = 0, total = 0; int bad = 0;
        for (;;) {
            int64_t got = lucas_sysroot_pread(F[k].rel, chunk, sizeof(chunk), off);
            if (got < 0) { printf("[wine-baked] read %s @%ld → %ld\n", F[k].rel, (long)off, (long)got); bad = 1; break; }
            if (got == 0) break;
            /* _mapped, not the plain write · the plain one cannot report which
             * disk blocks it used, so there was nothing to journal even in
             * principle. A 64 KiB chunk is 16 blocks, one frame's worth. */
            uint32_t nmap = 0;
            if (sotfs_file_write_mapped(&g_sotfs, fid, (uint32_t)off, chunk,
                                        (uint32_t)got, g_blkmap_stage,
                                        LUCAS_BLKMAP_STAGE, &nmap) < 0) {
                printf("[wine-baked] write /.wine/%s @%ld failed\n", F[k].name, (long)off); bad = 1; break;
            }
            sotfs_journal_write((uint64_t)tx, hpath, (uint32_t)off,
                                chunk, (uint32_t)got, g_blkmap_stage, nmap);
            off += got; total += got;
            if (got < (int64_t)sizeof(chunk)) break;
        }
        if (!bad) { printf("[wine-baked] seeded /.wine/%s · %ld bytes (inode=%d)\n", F[k].name, (long)total, fid); seeded++; }
    }
    sto_local_commit(tx);

    /* FLUSH HERE, because this is the last moment that can.
     *
     * ~3 MiB of prefix has just been written, and the caller (orch_handle_wine)
     * goes straight from here into orch_fault_loop -- a CAPTIVE loop that does
     * not return until the whole wine process tree dies, which per the notes
     * around it can mean an OOM or not at all. Until something else happens to
     * power the box off, none of this is durable: the block cache holds dirty
     * pages and the allocation bitmap on disk is stale.
     *
     * That is not a testing convenience. A bulk seed followed by an unbounded
     * handover is exactly where a durability boundary belongs, and its absence
     * is why the persistence gate could not get a clean shutdown out of this
     * path at all. */
    sotfs_wal_flush();

    printf("[wine-baked] PRE-BAKED PREFIX seeded · %d/%zu hives into /.wine · "
           "wine should SKIP wineboot (prefix is pre-baked, NOT in-guest booted)\n",
           seeded, sizeof(F) / sizeof(F[0]));
    return seeded > 0 ? 0 : -1;
}

static void lazy_init(void)
{
    if (g_initialised) return;
    sotfs_graph_init(&g_sotfs);
    g_initialised = true;

    /* clock-fidelity · the pure graph lib is clock-free, so the root dir inode
     * (the /tmp mount-root) is born with mtime=0 → `ls -la /` shows "Jan 1 1970
     * tmp".  Stamp it here with the wall clock (children are stamped on create). */
    sotfs_stamp_create(g_sotfs.root_id);

    printf("[sotfs] graph capacity · inodes=%d edges=%d blocks=%d (%d KiB writable)\n",
           SOTFS_MAX_INODES, SOTFS_MAX_EDGES, SOTFS_MAX_BLOCKS,
           (SOTFS_MAX_BLOCKS * SOTFS_BLOCK_SIZE) / 1024);

    /* sotFS- Phase 2d · prefer virtio-blk if the device is ready;
     * fall back to RAM if virtio-blk failed init (keeps boot safe). */
    sotfs_storage_t storage;
    if (sotfs_storage_virtio_blk_ready()) {
        storage = sotfs_storage_virtio_blk();
        printf("[sotfs] WAL backend = virtio-blk · 4 MiB persistent\n");
    } else {
        storage = sotfs_storage_ram();
        printf("[sotfs] WAL backend = RAM · NOT persistent (virtio-blk not ready)\n");
    }
    sotfs_wal_init(&storage);
    /* Give the WAL a way back to the live graph, so a full log can be rewritten
     * from current state instead of being a dead end.  Registered before
     * replay so a compaction triggered during replay still has a source. */
    sotfs_wal_set_graph_source(backends_sotfs_get_graph);

    /* Phase 1b · bring up the disk-backed block store on the same virtio-blk
     * device (data region after the WAL).  Must run BEFORE wal_replay_apply,
     * because replay calls sotfs_file_write which needs the block store live.
     * Falls back gracefully: over RAM storage (RAM-WAL boot) the data region is
     * just RAM-backed and non-persistent that boot.  A freshly-zeroed region
     * (first boot of a new image) self-formats; an existing one re-attaches. */
    if (sotfs_blkdev_init(&storage, SOTFS_DATA_OFFSET, SOTFS_DATA_REGION_BYTES, /*fresh=*/0) == 0) {
        /* `used` is the INHERITED count, printed before replay runs · that is
         * what makes the per-boot heap leak measurable.
         *
         * The bitmap persists (blkdev.c re-attaches it and recomputes g_used
         * with a popcount) but the graph that named those blocks does NOT: it is
         * RAM-only and rebuilt from the WAL, and replay's writes take fresh
         * blocks from sotfs_blk_alloc's lowest-clear-bit scan. So the previous
         * boot's blocks stay marked used with nothing referencing them. Boot the
         * same image twice with identical activity and this number should not
         * move; if it climbs, that is the leak, and it only ever climbs. */
        const unsigned long tot = (unsigned long)sotfs_blk_total();
        const unsigned long usd = (unsigned long)sotfs_blk_used();
        printf("[sotfs] blkdev · data heap up · %lu blocks total · used=%lu (%lu%%) inherited\n",
               tot, usd, tot ? (usd * 100UL) / tot : 0UL);
    } else {
        printf("[sotfs] blkdev · init FAILED · writable fs degraded\n");
    }

    /* PR 5 · top-level WAL replay dispatcher.  Drives the file-only
     * handler today; PR 6 will extend it to dispatch non-FS kinds
     * (procd / anomaly / sotnet) to per-subsystem replays. */
    /* §10 · hand the WAL the graph BEFORE replay, not after.
     *
     * Compaction re-serialises this graph, and the one moment a legacy image can
     * be normalised safely is the instant replay finishes -- the history is
     * fully understood and nothing has been appended on top of it yet. Setting
     * it afterwards would leave the first boot of every legacy image running on
     * a WAL that still cannot compact, which is the state this fixes. */
    sotfs_wal_set_graph(&g_sotfs);
    sotfs_wal_replay_apply(&g_sotfs);   /* replays any records written in a prior boot */

    /* SPLIT THE HEAP ACCOUNTING AT THE REPLAY BOUNDARY.
     *
     * The `inherited` count above and this one bracket exactly the replay, so
     * the difference is what REPLAY allocated -- separately from what the
     * fixture re-install below allocates. Without the split the per-boot leak is
     * one number with two causes mixed in, and the first blkmap landing moved it
     * from 63 to 62, which says nothing about which half moved. */
    printf("[sotfs] blkdev · post-replay · used=%lu\n",
           (unsigned long)sotfs_blk_used());
    /* ── LO QUE SOBREVIVE A UN REINICIO NO PUEDE SER DE 1970 ─────────────
     *
     * El WAL reconstruye el grafo en cada arranque pero NO persiste las
     * fechas, asi que todo inodo que viene de un arranque anterior quedaba
     * con mtime 0:
     *
     *     drwxr-xr-x 5 root root 0 1970-01-01 /var/lib
     *     drwxr-xr-x 3 root root 0 1970-01-01 /var/log
     *     drwxrwxrwt 2 root root 0 1970-01-01 /var/tmp
     *
     * Un `ls -la /var` entero fechado en la epoca Unix es un delator a la
     * vista.  La fecha verdadera se perdio y esto no la inventa: estampa la
     * hora de ESTE arranque, que es coherente con el btime de la caja
     * ("creado al arrancar", como un directorio que se regenera).  El arreglo
     * de fondo es que el WAL guarde las fechas; queda pendiente. */
    {
        int64_t now; uint32_t nsec; sotfs_now(&now, &nsec);
        int sin_fecha = 0;
        for (int i = 0; i < SOTFS_MAX_INODES; ++i) {
            sotfs_inode_t *in = &g_sotfs.inodes[i];
            if (in->id == 0 || in->mtime_sec != 0) continue;
            in->mtime_sec = in->ctime_sec = in->atime_sec = now;
            in->mtime_nsec = in->ctime_nsec = in->atime_nsec = nsec;
            ++sin_fecha;
        }
        if (sin_fecha)
            printf("[sotfs] %d inodo(s) sin fecha tras el replay · estampados con la hora de arranque\n",
                   sin_fecha);
    }

    /* procd-authoritative-GC · now that the WAL backend is up AND replay-apply
     * has finalized the append cursor, durably snapshot procd's authoritative
     * proc table to the WAL (orch-side, in-process · the non-blocking
     * replacement for procd's retired blocking WAL writer).  Must run AFTER
     * replay_apply returns — writing mid-replay corrupts the append cursor. */
    extern int procd_wal_snapshot(void);
    (void)procd_wal_snapshot();

    /* procd-readers · prove the bounded lucas accessor reads procd's live
     * table via g_procd_shm_ro (table is populated by now). One-shot. */
    {
        extern void lucas_proct_selftest(void);
        lucas_proct_selftest();
    }

    /* sotFS- · install welcome + canary bait files via the new API. */
    const char *welcome = "HOLA from sotFS- DPO\n";
    lucas_sotfs_install("/welcome", welcome, strlen(welcome));

    /* sotFS- demonstration · install canary credentials + a note.
     * These are anomaly-placed bait files; a Tier 2 sotBox reading
     * them is signaling attack intent. */
    /* Content reads as GENUINE leaked credentials (real AKIA/secret format, no
     * self-disclosing words) so `cat` reveals nothing about the trap — the old
     * body literally said "SOTOS CANARY · FAKE · tripwire", a 100% honeypot tell.
     * The filename stays (canary detection + boot/operator self-tests key on the
     * path); the honey-* → plausible-home RENAME is a boot-verified follow-up. */
    const char *aws_creds =
        "[default]\n"
        "aws_access_key_id = AKIA5XK7QJ3NVB8TPLM2\n"
        "aws_secret_access_key = wJ8rXuP1fEMI/K7MDleNG+bPxRfiCYz9aQ2RsTvL\n"
        "region = us-east-1\n"
        "[deploy-s3]\n"
        "aws_access_key_id = AKIA5XK7QJ3NVB8TQ9RT\n"
        "aws_secret_access_key = aB3kPq7Xz1nMv5RsT9uWp2YdGf8HjKlN0QcErZxV\n"
        "region = us-east-1\n";
    /* El nombre sale de path_matcher.h a proposito: es el mismo literal que
     * el clasificador de credenciales tiene que reconocer, y la vez que se
     * separaron la senal se apago sin que nadie lo notara. */
    lucas_sotfs_install(SOTOS_BAIT_AWS_CREDS, aws_creds, strlen(aws_creds));

    const char *readme =
        "S3 backup rotation: prod-db snapshots → s3 nightly via cron (see runbook).\n"
        "keys rotated quarterly; last rotation 2026-03-01 by deploy@" SOTOS_PERSONA_HOSTNAME "\n";
    lucas_sotfs_install("/honey-readme.txt", readme, strlen(readme));

    /* SP1 PR 5 · install the `tcc -run` milestone files FIRST (before the
     * ~30-block simulated_attacker.py) so their blocks are reserved while the
     * sotfs graph has the most free space · the boot-driven TCC gates
     * depend on both being present every boot, even after WAL replay has
     * pre-populated the graph from prior boots.
     *
     * runmain.o · `tcc -run` ALWAYS links its _runmain entry (the stub that
     * calls main) from <tccdir>/runmain.o, even for a freestanding source.
     * With -nostdlib (no libc) and a freestanding program (no headers, no
     * compiler-helper symbols) this is the ONLY runtime object TCC needs —
     * libtcc1.a is not pulled in.  Installed at sotfs /runmain.o, it appears
     * to the sotbox VFS as /tmp/runmain.o, so the trusted tcc sotbox finds
     * it via "-B/tmp".  (~3.5 KiB · 7 sotfs blocks.) */
    lucas_sotfs_install("/runmain.o", runmain_o, runmain_o_len);

    /* Install-arc P0.1 · the real Debian `hello_2.10-5_amd64.deb`, installed
     * into the writable sotfs at /hello.deb.  The sotfs mounts at /tmp inside a
     * sotbox, so a guest sees it as /tmp/hello.deb — Phase 0.2's
     * `dpkg-deb -x /tmp/hello.deb /tmp/root` reads it back off the writable fs.
     * The .deb is DATA (an ar archive), so it ships as an embedded blob (xxd),
     * NOT a binstore executable entry. (~52 KiB.) */
    lucas_sotfs_install("/hello.deb", hello_deb, hello_deb_len);

    /* Install-arc P1b · sotmark.deb · a package whose postinst writes /etc.  Same
     * blob-install as hello.deb (guest sees /tmp/sotmark.deb).  `dpkg -i` unpacks
     * + runs its maintainer script (fork+execve /bin/sh → /etc/sotmark.conf via
     * the writable /etc union). (~1 KiB.) */
    lucas_sotfs_install("/sotmark.deb", sotmark_deb, sotmark_deb_len);

    /* apk-fs Phase 3 Task 4 · hello_dyn.bin · the dynamically-linked musl PIE
     * (NEEDED libc.so, interp /lib/ld-musl-x86_64.so.1, ~7.5 KiB).  Installed
     * at sotfs /hello_dyn.bin → guest sees /tmp/hello_dyn.bin.  The apk-upperexec
     * gate does: cat /tmp/hello_dyn.bin > /usr/bin/upbin && /usr/bin/upbin
     * (ld-musl resolves libc from sysroot, prints "[hello-dyn] dynamic musl OK",
     * exits 0 — proves runtime-staged VFS-upper ELF is executable). */
    lucas_sotfs_install("/hello_dyn.bin", hello_dyn_bin, hello_dyn_bin_len);

    /* apk-fs slice-2 C4 spike · a NEEDED .so + its client, staged to /tmp.  The
     * gate copies BOTH into the per-session upper (/usr/lib/libspikelib.so +
     * /usr/bin/spikebin) and execs spikebin: ld-musl must open the .so FROM THE
     * UPPER (the apk-installed libncursesw.so.6 case).  libspikelib.so is NOT in
     * the sysroot, so a successful resolve PROVES the upper read path (not a
     * baked-base fallback).  Blobs ship as C arrays so they ride the VFS upper. */
    lucas_sotfs_install("/spike_dyn.bin", spike_dyn_bin, spike_dyn_bin_len);
    lucas_sotfs_install("/libspikelib.so", libspikelib_so, libspikelib_so_len);

    /* st-hello.c · the freestanding C source for the milestone.  No libc,
     * no headers, raw inline-asm syscalls — so TinyCC needs no runtime lib
     * (libtcc1.a) nor system include path to compile + JIT it.  Installed at
     * sotfs root "/st-hello.c"; the sotfs is mounted at /tmp inside the
     * sotbox, so the trusted tcc sotbox opens it as "/tmp/st-hello.c" (the
     * path cmd_tcc is invoked with at boot). */
    static const char st_hello_c[] =
        "/* st-hello.c · freestanding · raw syscalls, no libc, no headers. */\n"
        "static long sc3(long n,long a,long b,long c){long r;\n"
        "  __asm__ volatile(\"syscall\":\"=a\"(r):\"a\"(n),\"D\"(a),\"S\"(b),\"d\"(c):\"rcx\",\"r11\",\"memory\");\n"
        "  return r;}\n"
        "int main(void){ const char m[]=\"[st-hello] tcc-run OK\\n\";\n"
        "  sc3(1,1,(long)m,sizeof(m)-1);   /* write(1,m,len) */\n"
        "  sc3(60,0,0,0);                  /* exit(0) */\n"
        "  return 0;}\n";
    lucas_sotfs_install("/st-hello.c", st_hello_c, sizeof(st_hello_c) - 1);

    /* SP2 · freestanding source that DEFINES _start (no crt0) so `tcc -o`
     * emits a valid static EXEC with e_entry=_start (no runmain.o needed,
     * that is a `-run`-only stub).  Installed at sotfs /st-hello-emit.c · the
     * sotbox sees it as /tmp/st-hello-emit.c (sotfs mounts at /tmp). */
    static const char st_hello_emit_c[] =
        "/* st-hello-emit.c · freestanding · defines _start · no libc/crt0. */\n"
        "static long sc3(long n,long a,long b,long c){long r;\n"
        "  __asm__ volatile(\"syscall\":\"=a\"(r):\"a\"(n),\"D\"(a),\"S\"(b),\"d\"(c):\"rcx\",\"r11\",\"memory\");\n"
        "  return r;}\n"
        "void _start(void){ const char m[]=\"[sp2-hello] elf-run OK\\n\";\n"
        "  sc3(1,1,(long)m,sizeof(m)-1);   /* write(1,m,len) */\n"
        "  sc3(60,0,0,0);                  /* exit(0) */\n"
        "}\n";
    lucas_sotfs_install("/st-hello-emit.c", st_hello_emit_c, sizeof(st_hello_emit_c) - 1);

    /* tcc-libc · hosted milestone source: a REAL libc program (#include <stdio.h>
     * + printf), linked against the standard x86_64 musl sysroot at /usr.
     * Installed at sotfs /hello-libc.c (sotbox sees /tmp/hello-libc.c). */
    static const char hello_libc_c[] =
        "#include <stdio.h>\n"
        "int main(void){ printf(\"[sp2-libc] hello from musl printf\\n\"); return 0; }\n";
    lucas_sotfs_install("/hello-libc.c", hello_libc_c, sizeof(hello_libc_c) - 1);

    /* STAR demo · install the simulated_attacker.py script (5-stage Python agent
     * that exercises all 7 STAR triggers).  Operator runs it via:
     *   sotos> inject-script /simulated_attacker.py
     * sotShell spawns python3.12-static with the path as argv (NOT -c), so
     * the script size is not bounded by the spawn argv pool. */
    lucas_sotfs_install("/simulated_attacker.py",
                      scripts_demo_simulated_attacker_py,
                      scripts_demo_simulated_attacker_py_len);

    /* sotFS- trigger demo · simulate ransomware behavior.
     *
     * The Forman-Ricci formula _F(xy) = deg(x)+deg(y)-tri-2 always
     * RISES when adding leaf files to a star.  To manufacture a drop
     * ≥ 2.0 we use a two-phase approach that faithfully models the
     * real ransomware pattern (encrypt-and-delete-originals):
     *
     * Phase 1 · "encrypt": install 8 .enc twins, each calling graph_curvature.
     *   Every install raises mean_k by ~1 (graph grows, root degree rises).
     *   After 8 installs, mean_k ≈ 10, g_last_mean_k ≈ 10.
     *
     * Phase 2 · "delete originals": silently unlink 4 originals via
     *   sotfs_rewrite_unlink (no intermediate graph_curvature call) to collapse
     *   root degree from 11 to 7.  mean_k = 6 when we fire the next
     *   graph_curvature commit.  delta = 10 - 6 = 4.0 ≥ 2.0 → RANSOMWARE rule fires.
     *
     * Note: enc content is empty (len=0) to avoid exhausting the tiny
     *   SOTFS_MAX_BLOCKS=4 pool.  The graph topology (inodes + edges) is
     *   what the curvature monitor cares about, not file content. */

    /* Phase 1: install .enc twins — builds up mean_k. */
    static const char *enc_paths[] = {
        "/welcome.enc",
        "/honey-aws-creds.enc",
        "/honey-readme.txt.enc",
        "/passwords.txt.enc",
        "/keys.pem.enc",
        "/financial.csv.enc",
        "/photos.tar.enc",
        "/medical-records.enc",
    };
    for (size_t i = 0; i < sizeof(enc_paths)/sizeof(enc_paths[0]); ++i) {
        lucas_sotfs_install(enc_paths[i], "", 0);
    }

    /* Phase 2: silently delete 4 .enc twins (no graph_curvature between unlinks).
     * This drops the graph curvature WITHOUT updating g_last_mean_k,
     * so the next graph_curvature commit sees a large drop and fires the rule.
     * The 3 baseline canary files are preserved for the L1-L8 smoke tests. */
    /* JOURNALLED · these four deletions used to bypass the WAL entirely.
     *
     * A log that records creations but not deletions is not a history, it is a
     * list of things that were once true. Replay then resurrects these four,
     * and once replay REATTACHES blocks instead of rewriting content that stops
     * being merely wasteful: the resurrected file gets a block that now belongs
     * to somebody else. Measured at aliased=1 before this line existed.
     *
     * Root-level, so the parent_id in the record (the root's id) means the same
     * thing on replay as it did here -- the instability that forced block maps
     * to be path-keyed does not reach this one. */
    {
        static const char *const enc_twins[] = {
            "welcome.enc", "honey-aws-creds.enc",
            "honey-readme.txt.enc", "passwords.txt.enc",
        };
        for (size_t i = 0; i < sizeof(enc_twins)/sizeof(enc_twins[0]); ++i) {
            if (sotfs_find_edge(&g_sotfs, g_sotfs.root_id, enc_twins[i]) == 0)
                continue;
            sto_local_tx_t utx = sto_local_begin("sotfs:unlink", enc_twins[i]);
            sotfs_rewrite_unlink(&g_sotfs, g_sotfs.root_id, enc_twins[i]);
            sotfs_wal_log_unlink((uint64_t)utx, g_sotfs.root_id, enc_twins[i]);
            sto_local_commit(utx);
        }
    }

    /* sotFS-η · primer snapshot de curvatura, ahora que el grafo esta vivo.
     *
     * LO QUE DECIA ESTE COMENTARIO Y ERA IMPOSIBLE: "este commit dispara con
     * mean_k ~ 6 contra g_last_mean_k ~ 10, o sea la regla RANSOMWARE". Es el
     * PRIMER on_commit del arranque: g_have_baseline vale 0 y no hay contra que
     * comparar, asi que ninguna regla podia entrar. Y es pid=0, que ademas
     * esta exento por ser el propio honeypot sembrando la carnada.
     *
     * Lo que hace de verdad es fijar la linea de base y emitir el primer
     * [graph-curvature]. */
    sotfs_graph_curvature_recompute_all(&g_sotfs);
    /* CURVATURE-AUTOPROMOTE · boot-time snapshot · pid=0 (system). */
    sotfs_graph_curvature_on_commit(0, "sotfs:init");  /* emit first [graph-curvature] line */
    /* The third bracket · replay is [inherited → post-replay] and the fixture
     * re-install is [post-replay → here]. Two numbers instead of one is the
     * difference between "the heap leaks 62 blocks a boot" and knowing which
     * half to fix.
     *
     * And `live` is the one that settles it without rebooting at all: it counts
     * the blocks the GRAPH still references, against the blocks the BITMAP says
     * are taken. Anything in the gap is owned by nobody -- unreachable, and
     * unfreeable, because the only thing that could name it is gone. Comparing
     * two boots told us the total moved by 62; this says how much of the heap is
     * already dead at any single instant, which is what a leak actually is. */
    {
        unsigned long live = 0, aliased = 0;
        for (int i = 0; i < SOTFS_MAX_BLOCKS; i++) {
            if (g_sotfs.blocks[i].id == 0 || g_sotfs.blocks[i].disk_blk == 0)
                continue;
            live++;
            /* ALIASED · a disk block named by more than one mapping.
             *
             * live > used is the tell that found this, and it is a worse
             * failure than the leak: two files sharing a 4 KiB page means
             * writing one silently corrupts the other. The suspected cause is
             * that the WAL is a HISTORY with holes in it -- lazy_init unlinks
             * four .enc twins by calling sotfs_rewrite_unlink directly, which
             * journals nothing, so replay resurrects deleted files and can hand
             * their old blocks to a file that legitimately owns them now.
             *
             * O(n²) over live mappings only, and only at boot: this is a
             * diagnostic, not a hot path. */
            for (int j = 0; j < i; j++)
                if (g_sotfs.blocks[j].id != 0 &&
                    g_sotfs.blocks[j].disk_blk == g_sotfs.blocks[i].disk_blk) {
                    aliased++;
                    /* NAME THE COLLIDING PAIR. A count says corruption
                     * happened; it does not say between what, and the two
                     * candidate causes (a history with holes, and a
                     * compaction that mis-attributes a block) are told apart
                     * only by which files are involved. First four only. */
                    if (aliased <= 4)
                        printf("[sotfs] ALIAS disk_blk=%d · fid=%d off=%u len=%u "
                               "AND fid=%d off=%u len=%u\n",
                               g_sotfs.blocks[i].disk_blk,
                               g_sotfs.blocks[j].file_id, g_sotfs.blocks[j].offset,
                               g_sotfs.blocks[j].length,
                               g_sotfs.blocks[i].file_id, g_sotfs.blocks[i].offset,
                               g_sotfs.blocks[i].length);
                    break;
                }
        }
        const unsigned long usd = (unsigned long)sotfs_blk_used();
        /* WHICH blocks, not only how many.  `used - live` is a subtraction of two
         * counts: it cannot name a block, and an aliased pair hides an orphan in
         * it (two mappings, one bit).  The audit asks the bitmap bit by bit, so
         * the count is exact and the first ids are there to be looked at.  The
         * ids are what a reclaim would need; nothing is freed here
         * (docs/architecture/05-sotfs-bloques-huerfanos.md).  The session files
         * a crash leaves behind land in this number: they are never journalled. */
        int muestra[4] = { 0, 0, 0, 0 };
        sotfs_blk_audit_begin();
        for (int i = 0; i < SOTFS_MAX_BLOCKS; i++)
            if (g_sotfs.blocks[i].id != 0 && g_sotfs.blocks[i].disk_blk > 0)
                (void)sotfs_blk_audit_claim(g_sotfs.blocks[i].disk_blk);
        const unsigned long huerfanos = (unsigned long)sotfs_blk_audit_orphans(muestra, 4);
        printf("[sotfs] blkdev · post-init · used=%lu live=%lu orphaned=%lu aliased=%lu · primeros sin dueño: %d %d %d %d\n",
               usd, live, huerfanos, aliased, muestra[0], muestra[1], muestra[2], muestra[3]);
    }
    printf("[sotfs] mounted /tmp · root_id=%d\n", g_sotfs.root_id);
}

/* ── path helpers ─────────────────────────────────────────────────────── */

/*
 * Split a VFS suffix into parent path + leaf name.
 *
 * The VFS layer strips the mount prefix ("/tmp") from the client path
 * before calling us, so `path` here is the suffix portion:
 *   "/foo"     → parent "/", leaf "foo"
 *   "/a/b/c"   → parent "/a/b", leaf "c"
 *   "/"        → root directory (no leaf)
 *
 * `parent_out` must be at least 256 bytes.
 * Returns 0 on success, -1 if the path is malformed or the leaf is empty.
 */
static int split_path(const char *path,
                      char parent_out[256], const char **leaf_out)
{
    if (!path || path[0] != '/') return -1;

    const char *last_slash = strrchr(path, '/');
    if (!last_slash) return -1;

    size_t parent_len = (size_t)(last_slash - path);

    if (parent_len == 0) {
        /* path == "/foo": parent is root "/" */
        parent_out[0] = '/';
        parent_out[1] = '\0';
    } else {
        if (parent_len >= 256) return -1;
        memcpy(parent_out, path, parent_len);
        parent_out[parent_len] = '\0';
    }

    const char *leaf = last_slash + 1;
    if (leaf[0] == '\0') return -1; /* trailing slash or plain "/" */
    *leaf_out = leaf;
    return 0;
}

/* ── sotShell operator-side accessors ────────────────────────────────── */

/*
 * lucas_sotfs_list_dir · enumerate children of the directory at `path`.
 * `out` must point to an array of at least `max` sotfs_dirent structs.
 * Returns number of entries filled, or negative on error.
 *
 * This is a read-only accessor; it does not mutate the graph.
 */
/* NB: name[32] is the OPERATOR-display cap (the `ls` command's IPC reply budget,
 * shared via lucas/operator_fs.h and copied to orch_sotfs_dirent_t), INTENTIONALLY narrower than the
 * 64-byte SOTFS_MAX_NAME graph edges.  A guest's own getdents64 (op_getdents)
 * uses the full edge name, so git's 38-char object names are intact for git;
 * only the operator `ls` of such a dir truncates the display to 31 chars. */

/* Strip the sotfs VFS mount prefix "/tmp" from an operator path.
 * e.g. "/tmp" -> "/", "/tmp/welcome" -> "/welcome". */
static const char *strip_tmp_prefix(const char *path);

/* ── EL PREFIJO /tmp ES DEL MONTAJE DE /tmp, NO DE TODOS ──────────────────
 *
 * sotfs sirve varias raices en el mismo grafo (tmp, var, usr, etc).  Las
 * operaciones por raiz (mkdir/unlink/rmdir) le quitaban «/tmp» a la ruta
 * SIEMPRE — tambien cuando servian /var.  La VFS ya le saca «/var» al
 * prefijo, asi que /var/tmp llegaba como «/tmp» y quedaba como «/»:
 *
 *     root@suse-ci-01:/> cd /var/tmp
 *     bash: cd: /var/tmp: No such file or directory
 *
 * ni sembrandolo se creaba.  Y lo peor no se veia: `rm /var/tmp/x` habria
 * borrado /var/x — el archivo equivocado, en silencio. */
static const char *strip_tmp_prefix_root(int root, const char *path)
{
    extern int lucas_sotfs_tmp_root(void);
    return (root == lucas_sotfs_tmp_root()) ? strip_tmp_prefix(path)
                                           : (path ? path : "/");
}

static const char *strip_tmp_prefix(const char *path)
{
    if (!path) return "/";
    /* Strip "/tmp" ONLY when it is a COMPLETE path component (followed by '/'
     * or end-of-string) — never as a prefix of a longer name.  Python tempfiles
     * are named "tmpXXXXXX", so a mount-relative "/tmpXXXXXX" must NOT be treated
     * as "/tmp" + "XXXXXX": that second (false) strip dropped the leading '/',
     * split_path() then failed (no '/') → -EINVAL on unlink, which pip surfaced
     * as the interactive `pip install` "Connection broken: OSError(22)". */
    if (strncmp(path, "/tmp", 4) == 0 && (path[4] == '/' || path[4] == '\0')) {
        const char *rest = path + 4;
        return (*rest == '\0') ? "/" : rest;
    }
    return path;
}

int lucas_sotfs_list_dir(const char *path, sotfs_dirent_t *out, int max)
{
    lazy_init();
    if (!path || !out || max <= 0) return -22; /* EINVAL */

    const char *fs_path = strip_tmp_prefix(path);
    int dir_id = sotfs_resolve_path(&g_sotfs, fs_path);
    if (dir_id == 0) return -2; /* ENOENT */

    int slot = dir_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -2;
    if (g_sotfs.inodes[slot].kind != SOTFS_KIND_DIR) return -20; /* ENOTDIR */

    int count = 0;
    for (int i = 0; i < SOTFS_MAX_EDGES && count < max; ++i) {
        const sotfs_edge_t *e = &g_sotfs.edges[i];
        if (e->id == 0) continue;
        if (e->parent_id != dir_id) continue;

        int child_slot = e->child_id - 1;
        if (child_slot < 0 || child_slot >= SOTFS_MAX_INODES) continue;

        const sotfs_inode_t *ino = &g_sotfs.inodes[child_slot];
        strncpy(out[count].name, e->name, 31);
        out[count].name[31] = '\0';
        out[count].size = ino->size;
        out[count].kind = (ino->kind == SOTFS_KIND_DIR) ? 2 : 1;
        out[count].pad[0] = out[count].pad[1] = out[count].pad[2] = 0;
        count++;
    }
    return count;
}

/*
 * lucas_sotfs_read_file · read up to `max` bytes from the file at `path`.
 * Returns number of bytes read, or negative on error.
 *
 * This is a read-only accessor; it does not mutate the graph.
 */

int lucas_sotfs_read_file(const char *path, void *buf, size_t max)
{
    lazy_init();
    if (!path || !buf || max == 0) return -22; /* EINVAL */

    const char *fs_path = strip_tmp_prefix(path);
    int file_id = sotfs_resolve_path(&g_sotfs, fs_path);
    if (file_id == 0) return -2; /* ENOENT */

    int slot = file_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -2;
    if (g_sotfs.inodes[slot].kind == SOTFS_KIND_DIR) return -21; /* EISDIR */

    int rc = sotfs_file_read(&g_sotfs, file_id, 0, (uint8_t *)buf, (uint32_t)max);
    return rc;
}

/* sotnano · read up to `max` bytes from `path` starting at `off`.
 * Returns bytes read (0 at/after EOF), or negative errno-style on error. */
int lucas_sotfs_read_at(const char *path, uint32_t off, uint8_t *out, uint32_t max)
{
    lazy_init();
    if (!path || !out || max == 0) return -22; /* EINVAL */
    const char *fs_path = strip_tmp_prefix(path);
    int file_id = sotfs_resolve_path(&g_sotfs, fs_path);
    if (file_id == 0) return -2; /* ENOENT */
    int slot = file_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -2;
    if (g_sotfs.inodes[slot].kind == SOTFS_KIND_DIR) return -21; /* EISDIR */
    int rc = sotfs_file_read(&g_sotfs, file_id, off, out, max);
    return rc; /* sotfs_file_read returns bytes read (clamped at EOF) */
}

/* sotnano · write `len` bytes to `path` at `off`.  If `truncate`, the file
 * is reset to empty first (unlink+recreate) so a shrunk document leaves no
 * stale tail.  Creates the file if missing.  WAL-logged → survives simreboot. */
int lucas_sotfs_write_at(const char *path, uint32_t off, const uint8_t *data,
                         uint32_t len, int truncate)
{
    lazy_init();
    if (!path) return -22;
    const char *fs_path = strip_tmp_prefix(path);

    char parent_path[256];
    const char *leaf;
    if (split_path(fs_path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    if (parent_id == 0) return -2; /* ENOENT · parent dir missing */

    if (truncate) {
        int existing = sotfs_find_edge(&g_sotfs, parent_id, leaf);
        if (existing != 0) {
            /* WAL-log the unlink inside a tx · without this the shrink is
             * not replayed on simreboot and the old (longer) file
             * resurrects, leaving a stale tail past the new content. */
            char ux[sizeof("path=") + 256];   /* full path: this line is operator audit */
            snprintf(ux, sizeof(ux), "path=%s", fs_path);
            sto_local_tx_t utx = sto_local_begin("sotfs:unlink", ux);
            sotfs_rewrite_unlink(&g_sotfs, parent_id, leaf);
            /* POR PATH · ver la nota larga del otro sitio de unlink. Aca no
             * hace falta wal_qualify: lucas_sotfs_write_at resuelve contra la
             * raiz global del grafo, asi que fs_path YA es el path absoluto que
             * el replay va a resolver. */
            sotfs_wal_log_unlinkp((uint64_t)utx, fs_path);
            sto_local_commit(utx);
        }
    }

    int file_id = sotfs_resolve_path(&g_sotfs, fs_path);
    if (file_id == 0) {
        char ex[80];
        snprintf(ex, sizeof(ex), "path=%s", fs_path);
        sto_local_tx_t ctx = sto_local_begin("sotfs:create_file", ex);
        int rc = sotfs_rewrite_create_file(&g_sotfs, parent_id, leaf, 0644);
        if (rc <= 0) { sto_local_abort(ctx); return -28; }
        sotfs_wal_log_create_file((uint64_t)ctx, parent_id, leaf, 0644);
        sto_local_commit(ctx);
        file_id = sotfs_resolve_path(&g_sotfs, fs_path);
        if (file_id == 0) return -5;
        sotfs_stamp_create(file_id);   /* clock-fidelity */
    }

    if (len == 0) return 0; /* truncate-only call (empty file) */

    char ex2[80];
    snprintf(ex2, sizeof(ex2), "off=%u len=%u", off, len);
    sto_local_tx_t tx = sto_local_begin("sotfs:write", ex2);
    uint32_t nmap = 0;
    int w = sotfs_file_write_mapped(&g_sotfs, file_id, off, data, len,
                                    g_blkmap_stage, LUCAS_BLKMAP_STAGE, &nmap);
    if (w < 0) { sto_local_abort(tx); return -28; }
    sotfs_stamp_write(file_id);   /* clock-fidelity · bump mtime on write */
    /* Log keyed on PATH (not inode_id) so the file survives simreboot:
     * inode IDs are not stable across WAL replay (demo installs run after
     * replay and shift allocation), so a target_id-keyed write replays to
     * the wrong inode and the edited file comes back empty. */
    sotfs_journal_write((uint64_t)tx, fs_path, off, data, len, g_blkmap_stage, nmap);
    sto_local_commit(tx);
    return w;
}

/* ── DAC · discretionary access control on an existing inode ──────────── *
 *
 * Added under TDD from gVisor's ChmodTest.ChmodFileSucceeds: the test drops
 * CAP_DAC_OVERRIDE, chmods a file to 0466 (owner r--) and expects
 * open(O_RDWR) to fail with EACCES.  sotOs handed back a descriptor, because
 * chmod was accept-only and open never looked at a mode bit.
 *
 * The check follows Linux's order, and the FIRST rule is what makes this safe
 * to add to a running system: CAP_DAC_OVERRIDE bypasses the mode bits
 * entirely, which is exactly what root does.  Every existing sotOs workload is
 * a uid-0 guest that still holds that capability, so none of them change
 * behaviour — only a caller that has deliberately dropped it, which today
 * means the test suite, starts getting the enforcement it asks for.
 *
 * Owner triad only.  sotfs inodes carry a mode but no uid/gid, so "the caller
 * is the owner" is the assumption; for a single-persona guest creating its own
 * files that is also the truth.  Group/other enforcement needs an owner field
 * first and is deliberately not faked here.
 *
 * Returns 0 to allow, -13 (EACCES) to deny. */
static int sotfs_dac_check(const sotfs_inode_t *ino, int flags, const char *path)
{
    lucas_state_t *caller = lucas_get_current_caller();
    if (!caller) return 0;                       /* internal/bootstrap path */
    if (!caller->caps_init) return 0;            /* never touched caps → root-like */
    if (caller->cap_effective & (1ULL << LX_CAP_DAC_OVERRIDE)) return 0;

    /* O_PATH no pide permiso sobre el objeto porque no va a tocarlo: el
     * descriptor nombra un lugar del arbol y nada mas.  Linux lo abre aunque
     * el modo no permita ni leer.  (gVisor: OpenTest.OpenWithOpath crea un
     * archivo 055 —el dueño no tiene ningun permiso— comprueba que O_RDONLY
     * da EACCES, y despues que O_PATH SI abre.) */
    if (flags & 0x200000 /*O_PATH*/) return 0;

    int acc = flags & 3;                         /* O_ACCMODE */
    int want_read  = (acc == 0 /*O_RDONLY*/ || acc == 2 /*O_RDWR*/);
    /* O_TRUNC MODIFICA EL ARCHIVO, aunque el modo de apertura sea de lectura.
     * Linux pide permiso de escritura para truncar, y por eso
     * open(path, O_RDONLY|O_TRUNC) sobre un archivo sin permiso de escritura
     * es EACCES.  Mirar solo O_ACCMODE dejaba pasar un vaciado que el modo del
     * archivo prohibe — no es un errno equivocado, es una escritura concedida.
     * (gVisor: OpenTest.CanTruncateReadOnlyNoWritePermission.) */
    int want_write = (acc == 1 /*O_WRONLY*/ || acc == 2 /*O_RDWR*/ ||
                      (flags & 0x200 /*O_TRUNC*/) != 0);

    const uint32_t perm = visible_mode(ino);
    if (want_read  && !(perm & 0400)) goto deny;
    if (want_write && !(perm & 0200)) goto deny;
    return 0;
deny:
    printf("[dac] pid=%d DENY open %s mode=0%o kind=%d acc=%d (CAP_DAC_OVERRIDE dropped) → EACCES\n",
           caller->synthetic_pid, path ? path : "?",
           (unsigned)(perm & 07777), (int)ino->kind, acc);
    return -13;
}

static sotfs_inode_t *sotfs_inode_by_id(int id);
static bool inode_hidden_from_caller(int inode_id);

/* Inode IDs are 1-BASED: sotfs_alloc_inode sets id = slot + 1, and graph.c's
 * _inode_slot maps back with id - 1.  Indexing g_sotfs.inodes[] by the id reads
 * the inode AFTER the one meant — which is how a DAC check on "/" reported
 * kind=FREE mode=0, and how a chmod appeared to work while writing the mode
 * onto a neighbouring inode.  One helper, used by both, so the mapping is
 * stated once. */
static sotfs_inode_t *sotfs_inode_by_id(int id)
{
    if (id <= 0 || id > SOTFS_MAX_INODES) return NULL;
    sotfs_inode_t *ino = &g_sotfs.inodes[id - 1];
    return (ino->id == id) ? ino : NULL;
}

/* Search (traverse) permission on the directory that would CONTAIN `path`.
 *
 * Linux checks this BEFORE it reports whether the leaf exists, and the order
 * matters twice over.  It is the documented errno — open() of a missing name
 * inside an unsearchable directory is EACCES, not ENOENT (gVisor:
 * ChmodTest.ChmodDirSucceeds) — and it is also what stops errno from leaking
 * existence.  Answering ENOENT first tells a caller with no right to look that
 * the name is absent, which on a deception host is exactly the kind of oracle
 * the whole design exists to deny.
 *
 * Returns 0 to allow, -13 (EACCES) to deny. */
static int sotfs_dac_search_parent(int root, const char *path)
{
    lucas_state_t *caller = lucas_get_current_caller();
    if (!caller || !caller->caps_init) return 0;
    if (caller->cap_effective & ((1ULL << LX_CAP_DAC_OVERRIDE) |
                                 (1ULL << LX_CAP_DAC_READ_SEARCH))) return 0;

    char parent_path[256];
    const char *leaf = NULL;
    if (split_path(path, parent_path, &leaf) != 0) return 0;
    int pid_ = sotfs_resolve_path_from(&g_sotfs, root, parent_path);
    const sotfs_inode_t *dir = sotfs_inode_by_id(pid_);
    if (!dir || dir->kind != SOTFS_KIND_DIR) return 0;
    const uint32_t perm = visible_mode(dir);
    if (perm & 0100) return 0;                   /* owner execute = search */

    printf("[dac] pid=%d DENY search %s mode=0%o → EACCES\n",
           caller->synthetic_pid, parent_path, (unsigned)(perm & 07777));
    return -13;
}

/* Persist a mode onto an existing inode.  chmod/fchmodat were accept-only
 * (they logged and returned 0), so nothing could ever enforce a permission
 * that had just been set.  The file-type bits are preserved: callers pass
 * permission bits and Linux keeps S_IFMT untouched.
 *
 * On a base file a view changes ITS permissions, not the inode's: that one belongs to
 * everybody, and the next session read the mode the previous one had left (S-017). */
int lucas_sotfs_chmod(const lucas_state_t *st, const char *path, uint32_t mode)
{
    lazy_init();
    const char *fs_path = strip_tmp_prefix(path);
    int id = sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id, fs_path);
    sotfs_inode_t *ino = sotfs_inode_by_id(id);
    if (!ino || inode_hidden_from_caller(id)) return -2;   /* -ENOENT */
    if (fallen_without_view()) return -13;
#ifndef MUT_CHMOD_TRUTH
    const uint32_t view = view_over_base(id);
#else
    const uint32_t view = 0;
#endif
    if (view) {
        const int rc = lucas_sotfs_session_chmod(id, view, mode);
        if (rc != 0) return rc;
    } else {
        ino->mode = (ino->mode & ~07777u) | (mode & 07777u);
    }
    lucas_inotify_attrib(st, path);
    return 0;
}

/* ── op_open ──────────────────────────────────────────────────────────── */

static int op_truncate(void *backend, void *handle, int64_t newlen);   /* fwd · O_TRUNC */
static int op_close(void *backend, void *handle);                      /* fwd · ídem */

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                   void **out_handle)
{
    lazy_init();
    int root = backend_root(backend);

    int inode_id = sotfs_resolve_path_from(&g_sotfs, root, path);

    /* Lo que ESTA sesion borro no existe, y crearlo de nuevo lo trae vacio.  Solo un
     * archivo de la base: lo de otra sesion ya lo tapa inode_hidden_from_caller. */
    if (inode_id > 0) {
        const uint32_t sess = view_over_base(inode_id);
        char key[24];
        if (sess && !lucas_sotfs_session_visible(inode_id, sess) &&
            lucas_sotfs_session_owner(inode_id) == 0) {
            if (!(flags & 0x40 /* O_CREAT */)) return -2;   /* -ENOENT */
            int hrc = lucas_cow_truncate(sess, cow_inode_key(inode_id, key), NULL, 0, 0);
            if (hrc == 0) hrc = lucas_sotfs_session_chmod(inode_id, sess, mode ? mode : 0644);
            if (hrc != 0) return hrc;
            (void)lucas_sotfs_session_unhide(inode_id, sess);
        }
    }

    /* DAC · only for a file that ALREADY exists.  A create has nothing to check
     * against yet (Linux checks the parent directory, which needs owner fields
     * sotfs does not carry).  O_CREAT on an existing file still gets checked —
     * that is what Linux does, and it is the case the suite exercises. */
    if (inode_id > 0) {
        const sotfs_inode_t *ino = sotfs_inode_by_id(inode_id);
        if (ino) {
            int dac = sotfs_dac_check(ino, flags, path);
            if (dac != 0) return dac;
        }
    } else {
        /* Not found · the containing directory's SEARCH bit is checked before
         * ENOENT is reported.  See sotfs_dac_search_parent. */
        int dac = sotfs_dac_search_parent(root, path);
        if (dac != 0) return dac;
    }

    /* O_TRUNC · discard the contents on the way in.  The backend used to ignore
     * the flag entirely, so `open(path, O_WRONLY|O_TRUNC)` kept every byte the
     * file already held and the caller's first write landed on top of it,
     * leaving whatever was longer than the new content still there. */
    if (inode_id > 0 && (flags & 0x200 /* O_TRUNC */)) {
        const sotfs_inode_t *tino = sotfs_inode_by_id(inode_id);
        if (tino && tino->kind == SOTFS_KIND_FILE) {
            if (fallen_without_view()) return -13;
            if (caller_view() == 0) {                    /* con vista aparte: abajo, con su handle */
                (void)sotfs_file_truncate(&g_sotfs, inode_id, 0);
                sotfs_stamp_write(inode_id);
            }
        }
    }

    if (inode_id == 0) {
        /* Linux O_CREAT is 0x40 (64) on x86_64. */
        if (!(flags & 0x40 /* O_CREAT */)) return -2; /* -ENOENT */

        /* sotFS-: Tier 2 isolated-write path · silence create, no graph mutation.
         *
         *  · F_persistence override: persistence-sensitive paths (crontab,
         * unit files, shell rc, freedesktop autostart) MUST be allowed to
         * create even from a Tier-2 sotbox · the whole point of the lie is
         * that the malware reads back its install intact post-simreboot.
         * sotinit/sotcron then refuse to fire on functor_persistence=1
         * inodes · the bytes persist but nothing executes. */
        {
            lucas_state_t *caller = lucas_get_current_caller();
            bool fpersist_override = (caller != NULL) &&
                (caller->pending_sotfs_hint & SOTFS_HINT_FUNCTOR_PERSISTENCE);
            /* apk-fs P2 · a Tier-2 SSH session (cow_session != 0) is allowed to
             * CREATE into the shared graph — the inode is tagged to the session
             * (Step 3) so it is operator-invisible + reaped on disconnect.  This
             * REPLACES the legacy -EACCES "Synth-drop" so apk can really create
             * /usr/bin/<pkg>, /etc/apk/world, /lib/apk/db/installed, etc.  A
             * Tier-2 caller WITHOUT a session (cow_session == 0, e.g. a Tier-0
             * fork child) keeps the legacy drop: EACCES, y es una negativa honesta. */
            const bool session_create = (caller != NULL) && (caller->cow_session != 0);
            const uint32_t owner = creating_view();
            if (caller && caller->functor && caller->functor->is_isolated &&
                !fpersist_override && !session_create) {
                printf("[isolated] pid=%d tier=2 · sotfs create_file %s silently dropped (Synth branch)\n",
                       caller->synthetic_pid, path);
                if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                                   (uint32_t)caller->synthetic_pid, path);
                return -13; /* -EACCES · shell will report "Permission denied" */
            }
            if (owner) {
                /* The backend receives mount-relative paths. Keep the mount
                 * prefix in operator evidence so /etc and /tmp cannot alias. */
                char evidence_path[SOTFS_MAX_NAME * 2];
                const char *display_path = wal_qualify(root, path, evidence_path, sizeof(evidence_path));
                printf("[isolated] pid=%d tier=%d sess=%u · sotfs create %s → session upper (tagged, base intact)\n",
                       caller->synthetic_pid, view_tier(caller), owner, display_path);
                orch_anomaly_log_append_path((uint32_t)caller->synthetic_pid,
                                             ANOMALY_EV_CONTAINED_WRITE, display_path);
                /* TODO(apk-fs P4/C5): trace_emit_isolated_write_drop renders as
                 * "write denied" on the operator dashboard, but this path is a
                 * SUCCESSFUL contained create, not a drop.  Re-emit as the proper
                 * PACKAGE_INSTALL/contained-create IOC when C5 lands; for now we
                 * keep this so the create stays observable in the trace. */
                trace_emit_isolated_write_drop(caller->slot_index,
                                               (uint32_t)caller->synthetic_pid, display_path);
            }
            if (fpersist_override) {
                printf("[mirror+fpersist] pid=%d tier=2 · %s · F_persistence override · proceeding with create\n",
                       caller ? caller->synthetic_pid : -1, path);
            }
        }

        char parent_path[256];
        const char *leaf;
        if (split_path(path, parent_path, &leaf) != 0) return -22; /* -EINVAL */

        int parent_id = sotfs_resolve_path_from(&g_sotfs, root, parent_path);
        if (parent_id == 0) {
            /*  · F_persistence mkdir -p · for persistence-install paths
             * (/etc/systemd/system/foo.service, /etc/cron.d/bar, etc.) the
             * intermediate directories likely don't exist in the sotfs
             * graph yet · auto-create them so the malware's open(O_CREAT)
             * succeeds the same way it would on a real Linux system. */
            lucas_state_t *caller_for_mkdir = lucas_get_current_caller();
            bool needs_auto_mkdir = (caller_for_mkdir != NULL) &&
                (caller_for_mkdir->pending_sotfs_hint & SOTFS_HINT_FUNCTOR_PERSISTENCE);
            if (!needs_auto_mkdir) return -2; /* -ENOENT · non-persistence path */

            /* Walk components left-to-right under the root, creating each
             * missing directory.  parent_path looks like "/etc/systemd/system"
             * · we mkdir "/etc", "/etc/systemd", "/etc/systemd/system" as
             * needed. */
            char cur[256];
            cur[0] = '\0';
            int cur_parent = (root > 0) ? root : g_sotfs.root_id;
            if (cur_parent == 0) return -2;
            const char *p = parent_path;
            if (*p == '/') p++;          /* skip leading slash */
            while (*p) {
                const char *seg_start = p;
                while (*p && *p != '/') p++;
                size_t seg_len = (size_t)(p - seg_start);
                if (seg_len == 0 || seg_len >= 64) return -22;
                char seg[64];
                memcpy(seg, seg_start, seg_len);
                seg[seg_len] = '\0';

                /* extend cur for path lookup */
                size_t cur_len = strlen(cur);
                if (cur_len + 1 + seg_len + 1 >= sizeof(cur)) return -22;
                cur[cur_len] = '/';
                memcpy(cur + cur_len + 1, seg, seg_len + 1);

                int existing = sotfs_resolve_path_from(&g_sotfs, root, cur);
                if (existing == 0) {
                    /* auto-mkdir this component */
                    char mk_extra[sizeof("path=") + sizeof(cur)];
                    snprintf(mk_extra, sizeof(mk_extra), "path=%s", cur);
                    sto_local_tx_t mtx = sto_local_begin("sotfs:mkdir", mk_extra);
                    int mrc = sotfs_rewrite_mkdir(&g_sotfs, cur_parent, seg, 0755);
                    if (mrc <= 0) { sto_local_abort(mtx); return -28; }
                    /* apk-fs · a Tier-2 SSH session (cow_session!=0) auto-mkdir is
                     * SESSION-LIFETIME like every other session create: do NOT
                     * WAL-log it (durability would resurrect it UNTAGGED →
                     * operator-visible on reboot · concern-3 variant) and TAG it
                     * to the session (else the intermediate dir is an untagged
                     * base dir the operator sees immediately).  A sessionless
                     * fpersist caller (cow_session==0 · captured-malware
                     * persistence) keeps the durable, observable behavior. */
                    if (creating_view() == 0) {
                        /* Qualified mkdirp · same reason as op_mkdir. `cur` is
                         * the path so far, mount-relative, which is exactly what
                         * mkdirp wants once it names the right namespace. */
                        char qbuf[SOTFS_MAX_NAME * 2];
                        sotfs_wal_log_mkdirp((uint64_t)mtx,
                                             wal_qualify(root, cur, qbuf, sizeof(qbuf)), 0755);
                    }
                    sto_local_commit(mtx);
                    existing = sotfs_resolve_path_from(&g_sotfs, root, cur);
                    if (existing == 0) return -5;
                    sotfs_stamp_create(existing);   /* clock-fidelity */
                    if (creating_view() != 0)
                        lucas_sotfs_session_tag(existing, creating_view());
                    printf("[fpersist] auto-mkdir %s · inode=%d\n", cur, existing);
                }
                cur_parent = existing;
                if (*p == '/') p++;
            }
            parent_id = cur_parent;
        }

        char op_extra[64];
        snprintf(op_extra, sizeof(op_extra), "path=%s", path);
        sto_local_tx_t tx = sto_local_begin("sotfs:create_file", op_extra);
        int rc = sotfs_rewrite_create_file(&g_sotfs, parent_id, leaf,
                                            mode ? mode : 0644);
        /* sotfs_rewrite_create_file returns positive inode_id on success,
         * negative error code (SOTFS_ERR_*) on failure.  Checking
         * `!= SOTFS_OK` (== 0) would incorrectly abort on success. */
        if (rc <= 0) {
            sto_local_abort(tx);
            /* Map the sotfs error to the right errno · a blanket -ENOSPC
             * mislabeled a NAMETOOLONG (-7) on apt's long list filenames as
             * "No space left on device". */
            switch (rc) {
                case SOTFS_ERR_NAMETOOLONG: return -36; /* -ENAMETOOLONG */
                case SOTFS_ERR_EXISTS:      return -17; /* -EEXIST */
                case SOTFS_ERR_NOTDIR:      return -20; /* -ENOTDIR */
                case SOTFS_ERR_INVAL:       return -22; /* -EINVAL */
                default:                    return -28; /* -ENOSPC */
            }
        }
        /* apk-fs · a Tier-2 session-tagged create is SESSION-LIFETIME (reaped on
         * disconnect, base pristine).  Do NOT WAL-log it: durability would resurrect
         * it on reboot as an empty, UNTAGGED (g_owner is BSS) operator-visible base
         * inode (containment leak "concern-3") AND break a later session's write→read
         * of the same path.  The live graph + on-disk data blocks serve the session;
         * on reboot it is correctly gone.  (Tier-0/boot creates stay WAL-logged.) */
        if (creating_view() == 0)
            sotfs_wal_log_create_file((uint64_t)tx, parent_id, leaf, mode ? mode : 0644);
        sto_local_commit(tx);
        /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
        {
            lucas_state_t *caller = lucas_get_current_caller();
            uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
            sotfs_graph_curvature_on_commit(cpid, "sotfs:create_file"); /* sotFS- */
        }

        inode_id = sotfs_resolve_path_from(&g_sotfs, root, path);
        if (inode_id == 0) return -5; /* -EIO: shouldn't happen */
        sotfs_stamp_create(inode_id);   /* clock-fidelity · real mtime/atime/ctime */

        /* apk-fs P2 · tag this new inode to the creating SSH session so it is
         * operator-invisible (op_read/op_stat/op_getdents gate · added in Task 3)
         * and reaped on disconnect (lucas_sotfs_session_reap already walks
         * g_sotfs).  Gated on cow_session != 0 → Tier-0/boot creates stay untagged
         * (= base, visible). */
        {
            lucas_state_t *tag_caller = lucas_get_current_caller();
            const uint32_t owner = creating_view();
            if (owner) {
                lucas_sotfs_session_tag(inode_id, owner);
                /* COPY-UP · si el nombre EXISTE en la base estatica (el /etc, el /root de la persona) y no se pidio
                 * O_TRUNC, el archivo de la sesion arranca con ese contenido: es el MISMO archivo, ahora escribible.
                 * Antes nacia vacio y `echo x >> /etc/passwd` dejaba un passwd de una sola linea, precedida por los
                 * ceros del offset de O_APPEND (que se calcula sobre el tamaño de la base) -- medido en la sesion
                 * de pentest.  La escritura mas comun de un atacante borraba el archivo que queria extender. */
                if (!(flags & 0x200 /* O_TRUNC */)) {
                    char qbuf[SOTFS_MAX_NAME * 2];
                    const char *qpath = wal_qualify(root, path, qbuf, sizeof(qbuf));
                    extern const vfs_ops_t vfs_static_ops;
                    extern void *vfs_static_state(void);
                    void *bh = NULL;
                    if (qpath && vfs_static_ops.open && vfs_static_ops.read &&
                        vfs_static_ops.open(vfs_static_state(), qpath, 0 /*O_RDONLY*/, 0, &bh) == 0 && bh) {
                        static uint8_t seed[16384];
                        int64_t got = vfs_static_ops.read(vfs_static_state(), bh, seed, sizeof(seed), 0);
                        if (vfs_static_ops.close) vfs_static_ops.close(vfs_static_state(), bh);
                        if (got > 0 && lucas_sotfs_session_charge(owner, (uint32_t)got) == 0 &&
                            sotfs_file_write(&g_sotfs, inode_id, 0, seed, (uint32_t)got) >= 0)
                            printf("[isolated] pid=%d sess=%u · copy-up %s · %lld bytes de la base\n",
                                   tag_caller->synthetic_pid, owner, qpath, (long long)got);
                    }
                }
            }
        }

        /*  · PR 3 · stamp F_persistence at create time so an
         * open(O_CREAT|O_WRONLY, ...) install gets flagged on the very
         * first byte (write follows on the same handle). */
        apply_pending_sotfs_hint(inode_id);
    }

    /* Allocate a handle slot. */
    for (int i = 0; i < SOTFS_HANDLE_POOL; ++i) {
        if (!g_handles[i].in_use) {
            g_handles[i].in_use          = true;
            g_handles[i].inode_id        = inode_id;
            sotfs_inode_open(&g_sotfs, inode_id);   /* POSIX delete-on-last-close ref */
            g_handles[i].flags           = flags;
            g_handles[i].next_child_edge = 0;
            g_handles[i].path[0]         = '\0';
            if (path) {
                strncpy(g_handles[i].path, path, sizeof(g_handles[i].path) - 1);
                g_handles[i].path[sizeof(g_handles[i].path) - 1] = '\0';
            }
            /* O_TRUNC de una SESION · va por op_truncate, que distingue lo suyo (grafo
             * y cuota) de la base (overlay).  No se hacia: `echo corto > x` sobre un
             * archivo mas largo devolvia exito y dejaba la cola de lo anterior. */
            if ((flags & 0x200 /* O_TRUNC */) && caller_view() != 0 &&
                g_sotfs.inodes[inode_id - 1].kind == SOTFS_KIND_FILE) {
                int trc = op_truncate(backend, &g_handles[i], 0);
                if (trc != 0) { op_close(backend, &g_handles[i]); return trc; }
            }
            *out_handle = &g_handles[i];
            /* sottrace · P3 · FS_OPEN with the resolved VFS path. */
            {
                /* h->path queda relativo al montaje (es la clave del COW);
                 * la traza lleva la ruta que ve el invitado, /etc/passwd y
                 * no /passwd. */
                char tq[SOTFS_MAX_NAME * 2];
                lucas_state_t *caller = lucas_get_current_caller();
                trace_emit_fs(caller ? caller->slot_index : -1,
                              caller ? (uint32_t)caller->synthetic_pid : 0u,
                              SG_EV_FS_OPEN, 0,
                              wal_qualify(root, g_handles[i].path, tq, sizeof(tq)));
            }
            return 0;
        }
    }
    return -24; /* -EMFILE */
}

static int sotfs_err_to_errno(int rc);   /* fwd · defined below */

/* ── op_close ─────────────────────────────────────────────────────────── */

static int op_close(void *backend, void *handle)
{
    (void)backend;
    sotfs_handle_t *h = handle;
    if (h && h->in_use) {
        /* POSIX delete-on-last-close: drop the inode ref · frees an orphaned
         * (unlinked-while-open) inode when this is the last handle. */
        sotfs_inode_close(&g_sotfs, h->inode_id);
        h->in_use = false;
    }
    return 0;
}

/* ── op_dup_handle ────────────────────────────────────────────────────────
 * Allocate a fresh, independent handle for the same open file as `src` (same
 * inode/path/flags).  Used by SCM_RIGHTS fd-passing so the receiving sotbox owns
 * a handle whose lifetime is decoupled from the sender's pooled handle (which it
 * close()s right after the send, and which the pool recycles).  Returns NULL on
 * pool exhaustion or a bad source handle. */
static void *op_dup_handle(void *backend, void *src)
{
    (void)backend;
    sotfs_handle_t *s = src;
    /* Accept a closed-but-not-yet-recycled handle too: op_close only clears
     * in_use, leaving inode_id/path intact, and wine close()s the section fd
     * before SCM-sending it.  inode_id>0 means the identity is still valid. */
    if (!s || s->inode_id <= 0) return NULL;
    for (int i = 0; i < SOTFS_HANDLE_POOL; ++i) {
        if (!g_handles[i].in_use) {
            g_handles[i] = *s;            /* copy inode_id/flags/path/iterator */
            g_handles[i].in_use = true;
            sotfs_inode_open(&g_sotfs, g_handles[i].inode_id);  /* ref the dup */
            return &g_handles[i];
        }
    }
    return NULL; /* pool full */
}

/* apk-fs P2 · a session-owned (tagged) inode is hidden from non-owners: the
 * operator (no caller / cow_session 0) and any OTHER session.  Wraps the
 * Phase-1 visibility predicate (owner 0 = base → visible to everyone). */
static bool inode_hidden_from_caller(int inode_id)
{
    return !lucas_sotfs_session_visible(inode_id, caller_view());
}

/* Por un DESCRIPTOR la pregunta es otra: un archivo borrado que sigue abierto se lee
 * igual que antes, como en Linux.  Lo ajeno es solo lo que creo otra sesion. */
static bool inode_foreign_to_caller(int inode_id)
{
    const uint32_t owner = lucas_sotfs_session_owner(inode_id);
    return owner != 0 && owner != caller_view();
}

/* ── op_read ──────────────────────────────────────────────────────────── */

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor)
{
    (void)backend;
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) {
        printf("[sotfs] op_read EBADF · handle=%p in_use=%d inode=%d\n",
               h, h ? h->in_use : -1, h ? h->inode_id : -1);
        return -9; /* -EBADF */
    }

    int slot = h->inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -9;
    if (g_sotfs.inodes[slot].kind == SOTFS_KIND_DIR) return -21; /* -EISDIR */

    /* apk-fs P2 · a tagged (session-owned) inode is served ONLY to its owner;
     * the operator (cow_session==0) and other sessions get EBADF (they should
     * never hold a handle to a hidden inode, but guard the read path too).
     * Untagged base inodes (owner 0) pass for everyone. */
    if (inode_foreign_to_caller(h->inode_id))
        return -9; /* -EBADF · not visible to this caller */

    /* Phase C · per-session COW-lite read-merge.  A Tier-2 write to a BASE file
     * never mutates the graph (op_write), so the re-read is served from the
     * session overlay.  cow_session==0 (Tier-0) and a file the session never
     * touched fall through to the unchanged base read. */
    {
        char key[24];
        const uint32_t sess = view_over_base(h->inode_id);
        if (sess && lucas_cow_has(sess, cow_inode_key(h->inode_id, key))) {
            static uint8_t cow_scratch[LUCAS_COW_MAX_BYTES];
            int total = lucas_cow_read(sess, key, cow_scratch, sizeof(cow_scratch));
            if (total < 0) total = 0;
            if (cursor >= (int64_t)total) return 0;
            size_t avail   = (size_t)total - (size_t)cursor;
            size_t to_copy = count < avail ? count : avail;
            memcpy(buf, cow_scratch + (size_t)cursor, to_copy);
            return (int64_t)to_copy;
        }
    }

    int rc = sotfs_file_read(&g_sotfs, h->inode_id,
                              (uint32_t)cursor,
                              (uint8_t *)buf, (uint32_t)count);
    if (rc < 0) return (int64_t)rc;
    /* sottrace · P3 · FS_READ once per open (cursor==0), path from the handle. */
    if (cursor == 0) {
        char tq[SOTFS_MAX_NAME * 2];
        lucas_state_t *rc_caller = lucas_get_current_caller();
        trace_emit_fs(rc_caller ? rc_caller->slot_index : -1,
                      rc_caller ? (uint32_t)rc_caller->synthetic_pid : 0u,
                      SG_EV_FS_READ, (uint64_t)rc,
                      wal_qualify(backend_root(backend), h->path, tq, sizeof(tq)));
    }
    return (int64_t)rc;
}

/* ── op_write ─────────────────────────────────────────────────────────── */

/* El archivo de la base ENTERO, como lo ve la sesion antes de tocarlo (ver
 * lucas_cow_splice).  Es el inodo sotfs si tiene contenido; si esta vacio, la capa
 * honey estatica (el /etc de la persona vive ahi, y en el grafo hay un /passwd
 * vacio).  Lo deja en g_cow_base y devuelve el largo; si no entra, un largo mayor. */
static uint8_t g_cow_base[LUCAS_COW_MAX_BYTES];   /* un solo hilo: op_write y op_truncate lo comparten */

static uint64_t cow_base_of(void *backend, const sotfs_handle_t *h)
{
    uint8_t *const out = g_cow_base;
    const uint32_t cap = sizeof(g_cow_base);
    const uint64_t size = (uint64_t)g_sotfs.inodes[h->inode_id - 1].size;
    if (size > cap) return size;
    int64_t got = size ? sotfs_file_read(&g_sotfs, h->inode_id, 0, out, cap) : 0;
    if (got > 0) return (uint64_t)got;

    char qbuf[SOTFS_MAX_NAME * 2];
    const char *qpath = wal_qualify(backend_root(backend), h->path, qbuf, sizeof(qbuf));
    extern const vfs_ops_t vfs_static_ops;
    extern void *vfs_static_state(void);
    void *bh = NULL;
    if (!qpath || vfs_static_ops.open(vfs_static_state(), qpath, 0, 0, &bh) != 0 || !bh)
        return 0;
    uint8_t more;
    got = vfs_static_ops.read(vfs_static_state(), bh, out, cap, 0);
    if (got == (int64_t)cap &&
        vfs_static_ops.read(vfs_static_state(), bh, &more, 1, (int64_t)cap) > 0)
        got = (int64_t)cap + 1;
    if (vfs_static_ops.close) vfs_static_ops.close(vfs_static_state(), bh);
    return got > 0 ? (uint64_t)got : 0;
}

static int64_t op_write(void *backend, void *handle, const void *buf,
                         size_t count, int64_t cursor)
{
    /* `backend` used to be discarded here. It is the mount, and without it the
     * journalled path was mount-relative while the replay resolved it from the
     * global root -- see wal_qualify. */
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) return -9; /* -EBADF */

    int slot = h->inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -9;
    if (g_sotfs.inodes[slot].kind == SOTFS_KIND_DIR) return -21; /* -EISDIR */

    /* sotFS- / Phase C3: Tier 2 isolated-write path.  The base sotfs graph is
     * NEVER mutated by a Tier-2 write.  Pre-C3 the bytes were silently dropped —
     * but an attacker who `vim :w`-edits a /tmp file then re-reads it would see
     * the OLD content (a honeypot tell).  C3 redirects the write into the
     * per-session COW overlay instead: the attacker reads its edit back within
     * the session (op_read's C2 read-merge serves the overlay), while the base
     * graph stays pristine and the operator still observes the containment via
     * the same [isolated] trace event.
     *
     * The overlay entry is keyed by the inode (cow_inode_key) and starts from the
     * whole base file; a positional write lands inside it (lucas_cow_splice). */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        const uint32_t view = containing_view();
        if (fallen_without_view()) return -28;
        if (view) {
            /* Throttle · a 50 MiB cache write is 12800 of these; the per-write
             * UART printf dominated runtime.  Log first 4 + every 512th. */
            static unsigned long s_iso_w = 0;
            if (++s_iso_w <= 4 || (s_iso_w & 0x1FFUL) == 0)
                printf("[isolated] pid=%d tier=%d · sotfs write inode=%d len=%zu → session overlay (base intact) (#%lu)\n",
                       caller->synthetic_pid, view_tier(caller), h->inode_id, count, s_iso_w);
            {
                char tq[SOTFS_MAX_NAME * 2];
                trace_emit_isolated_write_drop(caller->slot_index,
                    (uint32_t)caller->synthetic_pid,
                    wal_qualify(backend_root(backend), h->path, tq, sizeof(tq)));
            }

            /* apk-fs P2 · if THIS inode is owned by the caller's session (created
             * via Task-2's tagged create), the write lands in the shared graph —
             * charged against the 32 MiB cap — so bulk apk payload + the apk DB
             * read back at full size and execve/ld can map them.  The base graph
             * is untouched because a session-owned inode is, by construction, one
             * the session itself created (never a base inode). */
            if (lucas_sotfs_session_owner(h->inode_id) == view) {
                uint32_t old_size  = (uint32_t)g_sotfs.inodes[h->inode_id - 1].size;
                uint64_t off64     = (cursor > 0) ? (uint64_t)cursor : 0;
                uint64_t new_end64 = off64 + (uint64_t)count;
                if (new_end64 > UINT32_MAX) return -28; /* -ENOSPC · pathological write */
                uint32_t off     = (uint32_t)off64;
                uint32_t new_end = (uint32_t)new_end64;
                if (new_end > old_size) {
                    int crc = lucas_sotfs_session_charge(view,
                                                         new_end - old_size);
                    if (crc != 0) return (int64_t)crc;   /* -ENOSPC over 32 MiB */
                }
                int wr = sotfs_file_write(&g_sotfs, h->inode_id, off,
                                          (const uint8_t *)buf, (uint32_t)count);
                if (wr < 0)
                    return sotfs_err_to_errno(wr);   /* the REAL errno (was a blanket
                                                      * -28 that mislabeled NOENT as
                                                      * ENOSPC · cost a deep mis-debug) */
                sotfs_stamp_write(h->inode_id);
                return (int64_t)count;
            }
            /* else: a Tier-2 write to a BASE inode (e.g. vim :w /etc/passwd) keeps
             * the existing cow-overlay containment below — base never mutated. */

            /* Splice [buf,count) at `cursor` into the session overlay. */
            char key[24];
            const uint64_t blen =
                lucas_cow_has(view, cow_inode_key(h->inode_id, key))
                ? 0 : cow_base_of(backend, h);
            int wrc = lucas_cow_splice(view, key, g_cow_base, blen,
                                       (cursor > 0) ? (uint64_t)cursor : 0,
                                       (const uint8_t *)buf,
                                       count > UINT32_MAX ? UINT32_MAX : (uint32_t)count);
            if (wrc < 0)
                return (int64_t)wrc; /* propagate -ENOSPC etc. */
            return (int64_t)count;   /* synthetic success · base graph untouched */
        }
    }

    /* ── DONDE SE VAN LOS MILISEGUNDOS DE UN write(2) ─────────────────────
     *
     * Medido: un write de UN byte cuesta ~15 ms, y seis casos de MMapFileTest
     * —que llenan una pagina de a un byte, 2049 write(2) cada uno— se llevan
     * 4.3 de los 7 minutos que dura la suite gVisor.  Ese es el techo que deja
     * 73 casos sin llegar a correr.
     *
     * Ya me equivoque una vez atribuyendo el coste a la consola serie (bajar
     * las lineas 3x solo bajo el tiempo un 20%).  Asi que aqui no se supone:
     * se reparte el reloj entre las cuatro partes y se imprime cada tanto.
     * Cuesta dos rdtsc por parte y se ve una linea cada 512 escrituras. */
    extern uint64_t lucas_clock_now_tsc(void);
    static uint64_t acc_tx, acc_data, acc_wal, acc_curv; static unsigned acc_n;
    uint64_t t0 = lucas_clock_now_tsc();

    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "inode=%d offset=%ld len=%zu",
             h->inode_id, (long)cursor, count);
    sto_local_tx_t tx = sto_local_begin("sotfs:write", op_extra);
    uint64_t t1 = lucas_clock_now_tsc();
    uint32_t nmap = 0;
    int rc = sotfs_file_write_mapped(&g_sotfs, h->inode_id, (uint32_t)cursor,
                               (const uint8_t *)buf, (uint32_t)count,
                               g_blkmap_stage, LUCAS_BLKMAP_STAGE, &nmap);
    uint64_t t2 = lucas_clock_now_tsc();
    if (rc < 0) {
        sto_local_abort(tx);
        return (int64_t)rc;
    }
    /* A block map is keyed by PATH, like write_path and for the same reason
     * (inode ids move across replay). h->path is the open-time VFS path with
     * the /tmp mount already stripped -- the same key write_path uses. If it is
     * empty there is nothing to key on, so keep the legacy inode-keyed content
     * record: worse, but not worse than today. */
    if (h->path[0] != '\0') {
        /* QUALIFIED · h->path is relative to the mount this handle was opened
         * on, and the replay resolves from the global root. Unqualified, a
         * /var-mount write journalled "/lib/dpkg/status" and replayed as
         * `apply FAILED kind=0x8 rc=-28`, leaving its blocks orphaned. The
         * backend was already being passed in and discarded. */
        char qbuf[SOTFS_MAX_NAME * 2];
        sotfs_journal_write((uint64_t)tx,
                            wal_qualify(backend_root(backend), h->path,
                                        qbuf, sizeof(qbuf)),
                            (uint32_t)cursor,
                            (const uint8_t *)buf, (uint32_t)rc,
                            g_blkmap_stage, nmap);
    }
    else
        sotfs_wal_log_write((uint64_t)tx, h->inode_id, (uint32_t)cursor,
                            buf, (uint32_t)rc);
    uint64_t t3 = lucas_clock_now_tsc();
    sto_local_commit(tx);
    uint64_t t4 = lucas_clock_now_tsc();
    acc_tx += (t1 - t0) + (t4 - t3); acc_data += t2 - t1; acc_wal += t3 - t2;
    if (++acc_n % 512 == 0) {
        uint64_t tot = acc_tx + acc_data + acc_wal + acc_curv;
        if (tot == 0) tot = 1;
        printf("[write-perf] n=%u · tx(IPC)=%u%% datos=%u%% wal=%u%% curvatura=%u%%"
               " · %lu kciclos/escritura\n", acc_n,
               (unsigned)(acc_tx*100/tot), (unsigned)(acc_data*100/tot),
               (unsigned)(acc_wal*100/tot), (unsigned)(acc_curv*100/tot),
               (unsigned long)(tot/acc_n/1000));
    }
    sotfs_stamp_write(h->inode_id);   /* clock-fidelity · bump mtime/ctime on write */
    /*  · PR 3 · stamp F_persistence at write time too · covers the
     * truncate-then-write install pattern where O_CREAT was never used. */
    apply_pending_sotfs_hint(h->inode_id);
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        uint64_t c0 = lucas_clock_now_tsc();
        sotfs_graph_curvature_on_commit(cpid, "sotfs:write"); /* sotFS- */
        acc_curv += lucas_clock_now_tsc() - c0;
    }

    if (sot_burst_ok(SOT_BURST_SOTFS_WR, (uint64_t)h->inode_id))
        printf("[sotfs] write inode=%d offset=%ld len=%zu · %d bytes%s\n",
               h->inode_id, (long)cursor, count, rc,
               sot_burst_muted(SOT_BURST_SOTFS_WR) ? " · racha en curso" : "");
    /* sottrace · P3 · FS_WRITE once per open (cursor==0), path from the handle. */
    if (cursor == 0) {
        char tq[SOTFS_MAX_NAME * 2];
        lucas_state_t *fs_caller = lucas_get_current_caller();
        trace_emit_fs(fs_caller ? fs_caller->slot_index : -1,
                      fs_caller ? (uint32_t)fs_caller->synthetic_pid : 0u,
                      SG_EV_FS_WRITE, (uint64_t)rc,
                      wal_qualify(backend_root(backend), h->path, tq, sizeof(tq)));
    }
    return (int64_t)rc;
}

/* ── op_stat ──────────────────────────────────────────────────────────── */

static int op_stat(void *backend, const char *path, struct lx_stat *out)
{
    lazy_init();

    int inode_id = sotfs_resolve_path_from(&g_sotfs, backend_root(backend), path);
    if (inode_id == 0) return -2; /* -ENOENT */

    int slot = inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -2;

    /* apk-fs P2 · hide a session-owned inode from non-owners (operator/2nd sess). */
    if (inode_hidden_from_caller(inode_id))
        return -2; /* -ENOENT · pristine base view */

    sotfs_inode_t *ino = &g_sotfs.inodes[slot];
    const uint32_t perm = visible_mode(ino);
    memset(out, 0, sizeof(*out));

    if (ino->kind == SOTFS_KIND_DIR)
        /* 07777 y no 0777: chmod ya GUARDA setuid/setgid/sticky (ver
         * op_chmod), pero stat los ESCONDIA al reportar.  /tmp y /var/tmp
         * salian `drwxrwxrwx` en vez de `drwxrwxrwt` — el sticky bit es de
         * lo que `ls -ld /tmp` muestra en cualquier Linux. */
        out->st_mode = LX_S_IFDIR | (perm & 07777);
    else if ((ino->mode & LX_S_IFMT) == LX_S_IFSOCK)   /* WINE-M1 · AF_UNIX socket node */
        out->st_mode = LX_S_IFSOCK | (perm & 07777);
    else
        out->st_mode = LX_S_IFREG | (perm & 07777);

    const uint64_t vsize = cow_visible_size(inode_id, (uint64_t)ino->size);
    out->st_size    = (int64_t)vsize;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)vsize + 511) / 512;
    out->st_nlink   = ino->nlink > 0 ? (uint64_t)ino->nlink : 1;
    out->st_ino     = (uint64_t)inode_id;
    out->st_dev     = 2; /* distinct from static backend's dev=1 */
    /* clock-fidelity · real wall-clock mtime/atime/ctime (no more Jan 1 1970). */
    out->st_mtime   = (uint64_t)ino->mtime_sec;
    out->st_atime   = (uint64_t)(ino->atime_sec ? ino->atime_sec : ino->mtime_sec);
    out->st_ctime   = (uint64_t)ino->ctime_sec;
    out->st_mtime_nsec = ino->mtime_nsec;
    out->st_atime_nsec = ino->atime_sec ? ino->atime_nsec : ino->mtime_nsec;
    out->st_ctime_nsec = ino->ctime_nsec;
    return 0;
}

/* ── op_fstat ─────────────────────────────────────────────────────────── */

static int op_fstat(void *backend, void *handle, struct lx_stat *out)
{
    (void)backend;
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) return -9; /* -EBADF */

    int slot = h->inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -9;

    /* apk-fs P2 · a dup'd handle (SCM_RIGHTS) can cross session contexts; gate
     * fstat too so a non-owner can't read a session-owned inode's size/mtime. */
    if (inode_foreign_to_caller(h->inode_id))
        return -9; /* -EBADF · not visible to this caller */

    sotfs_inode_t *ino = &g_sotfs.inodes[slot];
    const uint32_t perm = visible_mode(ino);
    memset(out, 0, sizeof(*out));

    if (ino->kind == SOTFS_KIND_DIR)
        out->st_mode = LX_S_IFDIR | (perm & 07777);
    else if ((ino->mode & LX_S_IFMT) == LX_S_IFSOCK)   /* WINE-M1 · AF_UNIX socket node */
        out->st_mode = LX_S_IFSOCK | (perm & 07777);
    else
        out->st_mode = LX_S_IFREG | (perm & 07777);

    const uint64_t vsize = cow_visible_size(h->inode_id, (uint64_t)ino->size);
    out->st_size    = (int64_t)vsize;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)vsize + 511) / 512;
    out->st_nlink   = ino->nlink > 0 ? (uint64_t)ino->nlink : 1;
    out->st_ino     = (uint64_t)h->inode_id;
    out->st_dev     = 2;
    /* clock-fidelity · real wall-clock mtime/atime/ctime (no more Jan 1 1970). */
    out->st_mtime   = (uint64_t)ino->mtime_sec;
    out->st_atime   = (uint64_t)(ino->atime_sec ? ino->atime_sec : ino->mtime_sec);
    out->st_ctime   = (uint64_t)ino->ctime_sec;
    out->st_mtime_nsec = ino->mtime_nsec;
    out->st_atime_nsec = ino->atime_sec ? ino->atime_nsec : ino->mtime_nsec;
    out->st_ctime_nsec = ino->ctime_nsec;
    return 0;
}

/* ── op_getdents ──────────────────────────────────────────────────────── */

/*
 * Iterate child edges of the directory whose inode_id == handle->inode_id.
 * Advances h->next_child_edge as a cursor so repeated calls drain the
 * directory.  Returns total bytes written into dirp (0 == end of dir).
 */
static int64_t op_getdents(void *backend, void *handle, void *dirp,
                            size_t count, int64_t *cursor)
{
    (void)backend;
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) return -9; /* -EBADF */

    int slot = h->inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -9;
    if (g_sotfs.inodes[slot].kind != SOTFS_KIND_DIR) return -20; /* -ENOTDIR */

    uint8_t *out   = dirp;
    size_t  written = 0;

    /* The directory position lives in the FD CURSOR, not in the handle.  That is
     * what makes lseek(fd, 0, SEEK_SET) restart the listing — the one thing a
     * caller can do to a directory fd besides read it, and the reason
     * GetdentsTest.SeekResetsCursor exists.  The handle-private iterator this
     * replaces ignored the seek entirely and kept draining forward.
     *
     * Positions 0 and 1 are "." and ".."; position 2+i is edge i.  Every real
     * directory has those two entries, and their absence is not cosmetic:
     * counting entries is how a caller decides a directory is empty, and every
     * readdir loop in existence skips them by name — a listing without them is
     * short by two everywhere and matches no filesystem. */
    size_t pos = (cursor && *cursor > 0) ? (size_t)*cursor : 0;
    int    short_buf = 0;

    /* "." is this directory; ".." is its parent (the root is its own parent). */
    while (pos < 2) {
        int target = h->inode_id;
        if (pos == 1) {
            for (int i = 0; i < SOTFS_MAX_EDGES; ++i)
                if (g_sotfs.edges[i].id != 0 &&
                    g_sotfs.edges[i].child_id == h->inode_id) {
                    target = g_sotfs.edges[i].parent_id;
                    break;
                }
        }
        const char *dname  = (pos == 0) ? "." : "..";
        size_t   dname_len = (pos == 0) ? 2u : 3u;   /* including the NUL */
        size_t   dreclen   = (offsetof(struct lx_dirent64, d_name)
                              + dname_len + 7) & ~(size_t)7;
        if (written + dreclen > count) { short_buf = 1; goto done; }
        struct lx_dirent64 *dd = (struct lx_dirent64 *)(out + written);
        dd->d_ino    = (uint64_t)target;
        dd->d_off    = (int64_t)(pos + 1);
        dd->d_reclen = (uint16_t)dreclen;
        dd->d_type   = LX_DT_DIR;
        memcpy(dd->d_name, dname, dname_len);
        written += dreclen;
        pos++;
    }

    while (pos - 2 < (size_t)SOTFS_MAX_EDGES) {
        const sotfs_edge_t *e = &g_sotfs.edges[pos - 2];
        pos++;

        if (e->id == 0) continue;                     /* free slot */
        if (e->parent_id != h->inode_id) continue;    /* not a child */

        /* Deception-fidelity · when serving `ls /tmp` (the GRAPH ROOT), hide the
         * mount-root names (var/usr/etc) — a real host has no /tmp/var.  Scoped
         * by inode: /var's own listing (root == the `var` inode) is unaffected. */
        if (h->inode_id == g_sotfs.root_id && sotfs_is_hidden_root(e->name))
            continue;

        int child_slot = e->child_id - 1;
        if (child_slot < 0 || child_slot >= SOTFS_MAX_INODES) continue;

        /* Skip a DANGLING edge to a freed inode (a delete/rename that reaped the
         * inode but left this edge · e.g. git's index.lock→index churn under
         * /tmp/gitrepo).  Such an edge is a PHANTOM: readdir would list the name
         * but op_stat ENOENTs it → `find /` errors (exit-1).  Skipping freed
         * children keeps readdir consistent with stat. */
        if (g_sotfs.inodes[child_slot].kind == SOTFS_KIND_FREE) continue;

        /* apk-fs P2 · do not emit a session-owned child to a non-owner.  The
         * operator (cow_session==0) lists the pristine base; a session lists base
         * + its OWN children; another session never sees this session's installs.
         * h->next_child_edge was already incremented above, so a bare continue
         * does not re-process this entry (the loop form is pre-increment). */
        if (inode_hidden_from_caller(e->child_id))
            continue;

        const char *name     = e->name;
        /* A dirent name can NEVER contain '/'.  A slash in an edge name is a
         * malformed create (a non-split nested path · see lucas_sotfs_install) —
         * readdir would emit it as one dirent that find treats as a 2-level path
         * and then stat ENOENTs (the `find /` exit-1 phantom).  Skip it. */
        { int has_slash = 0; for (const char *c = name; *c; ++c) if (*c == '/') { has_slash = 1; break; }
          if (has_slash) continue; }
        /* LO QUE LA PERSONA OCULTA TAMPOCO SE LISTA · open/stat ya contestan ENOENT para una ruta de otra persona
         * del catalogo (lucas_persona_hides); el listado de sotfs no preguntaba, y `ls /var/log` en Alpine
         * mostraba el `apt` de la persona Debian para despues decir "No such file or directory" (medido en la
         * sesion de pentest).  La tabla estatica ya filtraba asi. */
        {
            extern bool lucas_persona_hides(const struct lucas_state *, const char *);
            char dq[SOTFS_MAX_NAME * 2], full[SOTFS_MAX_NAME * 3];
            const char *dpath = wal_qualify(backend_root(backend), h->path[0] ? h->path : "/", dq, sizeof(dq));
            size_t dl = strlen(dpath);
            if (snprintf(full, sizeof full, "%s%s%s", dpath, (dl && dpath[dl - 1] == '/') ? "" : "/", name) < (int)sizeof full &&
                lucas_persona_hides(lucas_get_current_caller(), full))
                continue;
        }
        size_t      name_len = strlen(name) + 1; /* include NUL */
        size_t      reclen   = (offsetof(struct lx_dirent64, d_name)
                                + name_len + 7) & ~(size_t)7;

        if (written + reclen > count) {                  /* re-read this one next time */
            pos--;
            short_buf = 1;
            break;
        }

        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = (uint64_t)e->child_id;
        de->d_off    = (int64_t)pos;
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = (g_sotfs.inodes[child_slot].kind == SOTFS_KIND_DIR)
                       ? LX_DT_DIR : LX_DT_REG;
        memcpy(de->d_name, name, name_len);
        written += reclen;
    }

done:
    if (cursor) *cursor = (int64_t)pos;
    h->next_child_edge = (pos > 2) ? pos - 2 : 0;   /* kept for the trace output */
    /* Nothing written because nothing was left is end-of-directory (0).  Nothing
     * written because the buffer could not hold even one entry is EINVAL —
     * returning 0 there would tell the caller the directory had ended, and it
     * would stop reading a directory it has not seen. */
    if (written == 0 && short_buf) return -22;      /* -EINVAL */
    return (int64_t)written;
}

/* ── op_readlink ──────────────────────────────────────────────────────── */

static int op_readlink(void *backend, const char *path, char *buf, size_t size)
{
    (void)backend; (void)path; (void)buf; (void)size;
    return -22; /* -EINVAL · no symlinks in sotFS Phase 2 */
}

/* ── mkdir / unlink ───────────────────────────────────────────────────── */

/*
 * These operations are not in vfs_ops_t in the current header (L2 VFS
 * is read+write-file only).  They are provided here as static helpers
 * and are exported via the public mount-installation call so that future
 * VFS extension (mkdir/unlink syscall handlers) can reference them.
 * No-op stubs ensure the ops table compiles cleanly today.
 */
/* Install-arc · per-mount-root core.  `root` is the inode the mount-relative
 * path resolves from (g_sotfs.root_id for /tmp + the legacy public wrapper). */
static int edge_child_inode(int edge_id);   /* fwd · defined with op_unlink */
static int lucas_sotfs_mkdir_root(int root, const char *path, uint32_t mode)
{
    lazy_init();

    /* WINE-M1 · map the guest /tmp mount prefix to the sotfs root, exactly like
     * every other op in this file (open/read/write/create/stat/unlink all call
     * strip_tmp_prefix first).  mkdir was the lone exception: it resolved the
     * literal parent "/tmp" (no such graph node) → -ENOENT, so `mkdir /tmp/.wine`
     * silently failed and wine's chdir into its prefix died "No such file or
     * directory" (same bug starved gtk's /tmp/fontconfig cache).  Idempotent vs
     * the orch caller's orch_strip_tmp pre-strip (an already-stripped path no
     * longer begins with /tmp). */
    path = strip_tmp_prefix_root(root, path);

    /* apk-fs G1 · a Tier-2 SSH session (cow_session != 0) is allowed to mkdir
     * into the shared graph — the new dir inode is tagged to the session (Step 2)
     * so it is operator-invisible + reaped on disconnect.  This mirrors the
     * op_open create bypass (Phase-2 Task 2) so apk can `mkdir /lib/apk/db`,
     * /usr/lib, etc.  A Tier-2 caller WITHOUT a session (cow_session == 0, e.g. a
     * Tier-0 fork child) keeps the legacy drop · no per-session owner to tag. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        const bool session_create = (caller != NULL) && (caller->cow_session != 0);
        const uint32_t owner = creating_view();
        if (caller && caller->functor && caller->functor->is_isolated &&
            !session_create) {
            printf("[isolated] pid=%d tier=2 · sotfs mkdir %s silently dropped (Synth branch)\n",
                   caller->synthetic_pid, path);
            if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                               (uint32_t)caller->synthetic_pid, path);
            return -13; /* -EACCES */
        }
        if (owner) {
            printf("[isolated] pid=%d tier=%d sess=%u · sotfs mkdir %s → session upper (tagged, base intact)\n",
                   caller->synthetic_pid, view_tier(caller), owner, path);
            trace_emit_isolated_write_drop(caller->slot_index,
                                           (uint32_t)caller->synthetic_pid, path);
        }
    }

    char parent_path[256];
    const char *leaf;
    if (split_path(path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path_from(&g_sotfs, root, parent_path);
    if (parent_id == 0) return -2;
    /* WINE-M1 (M2a) · idempotent mkdir.  If the leaf already exists, return
     * -EEXIST (which wine + `mkdir -p` callers tolerate) instead of collapsing
     * to -ENOSPC below.  Without this, wine's own `mkdir dosdevices/drive_c`
     * over a pre-seeded prefix skeleton hit "No space left on device" and aborted
     * ("wine: cannot create /tmp/.wine/dosdevices : No space left on device"). */
    {
        const int have = edge_child_inode(sotfs_find_edge(&g_sotfs, parent_id, leaf));
        /* un directorio de la base que ESTA sesion borro (vacio, ver op_rmdir) vuelve a existir */
        if (have > 0 && g_sotfs.inodes[have - 1].kind == SOTFS_KIND_DIR &&
            lucas_sotfs_session_unhide(have, caller_view())) return 0;
        if (sotfs_find_edge(&g_sotfs, parent_id, leaf) != 0) return -17;  /* -EEXIST */
    }
    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "path=%s", path);
    sto_local_tx_t tx = sto_local_begin("sotfs:mkdir", op_extra);
    int rc = sotfs_rewrite_mkdir(&g_sotfs, parent_id, leaf, mode ? mode : 0755);
    /* sotfs_rewrite_mkdir returns positive inode_id on success, negative
     * SOTFS_ERR_* on failure.  `!= SOTFS_OK` (== 0) aborts on success. */
    if (rc <= 0) {
        sto_local_abort(tx);
        return -28;
    }
    /* apk-fs · a Tier-2 session-tagged mkdir is SESSION-LIFETIME (reaped on
     * disconnect, base pristine).  Do NOT WAL-log it: durability would resurrect
     * it on reboot as an empty, UNTAGGED (g_owner is BSS) operator-visible base
     * inode (containment leak "concern-3") AND break a later session's write→read
     * of the same path.  The live graph + on-disk data blocks serve the session;
     * on reboot it is correctly gone.  (Tier-0/boot mkdirs stay WAL-logged.) */
    {
        if (creating_view() == 0) {
            /* KIND_MKDIRP, qualified · not KIND_MKDIR with a numeric parent_id.
             * That record replayed as `apply FAILED kind=0x2 rc=-3 name=apk`
             * every boot: the id was reassigned once the graph had holes, and
             * even a correct id named a path in the wrong namespace when the
             * mount was not the global root. A qualified absolute path has
             * neither problem, and mkdirp is idempotent so replaying it over a
             * chain that already exists descends instead of duplicating. */
            char qbuf[SOTFS_MAX_NAME * 2];
            sotfs_wal_log_mkdirp((uint64_t)tx,
                                 wal_qualify(root, path, qbuf, sizeof(qbuf)), mode ? mode : 0755);
        }
    }
    sto_local_commit(tx);
    sotfs_stamp_create(rc);   /* clock-fidelity · rc == created inode_id */
    /* apk-fs G1 · tag the new dir to the creating SSH session (operator-invisible
     * + reaped on disconnect).  Gated on cow_session != 0 → Tier-0/boot mkdirs
     * stay untagged (= base, visible). */
    if (creating_view() != 0)
        lucas_sotfs_session_tag(rc, creating_view());
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:mkdir"); /* sotFS- */
    }
    printf("[mkdir] %s · inode created\n", path);
    return 0;
}

/* Public/legacy entry · resolves from the real graph root. */
int lucas_sotfs_mkdir(const char *path, uint32_t mode)
{
    return lucas_sotfs_mkdir_root(g_sotfs.root_id, path, mode);
}

/* Map a sotfs_rewrite_* result (SOTFS_ERR_* · graph-internal codes) to a Linux
 * -errno.  The raw codes (NOTDIR=-3, NOTEMPTY=-5, …) used to leak straight out
 * as errnos: -3 surfaced as ESRCH "No such process", -5 as EIO "Input/output
 * error" — which broke `dpkg -i`'s cleanup (it rmdir's each tmp.ci entry and
 * treats -ENOTDIR as "it's a file, unlink instead", but got ESRCH → fatal
 * "rmdir of 'control' didn't say not a dir: No such process"). */
static int sotfs_err_to_errno(int rc)
{
    switch (rc) {
        case SOTFS_OK:              return 0;
        case SOTFS_ERR_EXISTS:      return -17; /* -EEXIST */
        case SOTFS_ERR_NOENT:       return -2;  /* -ENOENT */
        case SOTFS_ERR_NOTDIR:      return -20; /* -ENOTDIR */
        case SOTFS_ERR_ISDIR:       return -21; /* -EISDIR */
        case SOTFS_ERR_NOTEMPTY:    return -39; /* -ENOTEMPTY */
        case SOTFS_ERR_NOSPACE:     return -28; /* -ENOSPC */
        case SOTFS_ERR_NAMETOOLONG: return -36; /* -ENAMETOOLONG */
        case SOTFS_ERR_INVAL:       return -22; /* -EINVAL */
        default:                    return -5;  /* -EIO */
    }
}

/* Spec A · unlink a file by path.  WAL-logged by parent_id+name (stable
 * across replay like create_file) so the deletion survives simreboot.
 * Accepts either a raw VFS path (/tmp/...) from the lucas_sys_unlink
 * handler or an already-root-relative path from orch (orch_strip_tmp) ·
 * strip_tmp_prefix is idempotent on a path with no /tmp prefix. */
/* sotfs_find_edge devuelve el id de la ARISTA; la etiqueta de sesion y el tamaño
 * son del inodo HIJO.  Comparar el dueño contra el id de la arista hacia que un
 * archivo que la sesion acababa de crear contara como «de la base»: el unlink era
 * un no-op que decia exito, el config.lock de git seguia ahi y `git clone` moria
 * en el siguiente O_EXCL con «could not lock config file: File exists». */
static int edge_child_inode(int edge_id)
{
    if (edge_id <= 0) return 0;
    for (int i = 0; i < SOTFS_MAX_EDGES; i++)
        if (g_sotfs.edges[i].id == edge_id) return g_sotfs.edges[i].child_id;
    return 0;
}

static int lucas_sotfs_unlink_root(int root, const char *path)
{
    lazy_init();

    /* sotFS-: Tier 2 isolated-write path.  A Tier-2 SSH session (cow_session != 0)
     * is allowed a REAL unlink in its per-session upper (mirrors the op_mkdir /
     * op_open(create) / rename cow_session bypass): apt's index download is
     * write-to-partial → rename-to-final, and apt unlink's the partial along the
     * way — without this it Synth-drops and the rename can't finalize the lists.
     * A Tier-2 caller WITHOUT a session (cow_session == 0, e.g. a Tier-0 fork
     * child) keeps the legacy deception drop.  CONTAINMENT: a session only really
     * unlinks a SESSION-OWNED inode (its own partial); a base inode is a no-op
     * (return success · base pristine), so an attacker can never delete a base
     * file through this path. */
    lucas_state_t *ul_caller = lucas_get_current_caller();
    bool ul_session = (ul_caller != NULL) && (ul_caller->cow_session != 0);
    if (ul_caller && ul_caller->functor && ul_caller->functor->is_isolated &&
        !ul_session) {
        printf("[isolated] pid=%d tier=2 · sotfs unlink %s silently dropped (Synth branch · sessionless)\n",
               ul_caller->synthetic_pid, path);
        trace_emit_isolated_write_drop(ul_caller->slot_index,
                                       (uint32_t)ul_caller->synthetic_pid, path);
        return -13; /* -EACCES */
    }

    if (!path) return -22; /* EINVAL */
    const char *fs_path = strip_tmp_prefix_root(root, path);
    char parent_path[256];
    const char *leaf;
    if (split_path(fs_path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path_from(&g_sotfs, root, parent_path);
    if (parent_id == 0) return -2;

    /* CONTAINMENT guard · a session unlink only removes a SESSION-OWNED inode.
     * If the target is a base inode (owner != this session), drop it to a no-op
     * success so the base stays pristine (the attacker sees "deleted", we don't
     * touch the base graph). */
    uint32_t ul_credit_bytes = 0, ul_credit_session = 0;
    const uint32_t ul_view = containing_view();
    if (ul_view) {
        int tgt = edge_child_inode(sotfs_find_edge(&g_sotfs, parent_id, leaf));
        if (tgt == 0) return -2;   /* -ENOENT */
        if (lucas_sotfs_session_owner(tgt) != ul_view) {
            if (inode_hidden_from_caller(tgt)) return -2;   /* ya lo borro, o es de otra sesion */
            if (g_sotfs.inodes[tgt - 1].kind == SOTFS_KIND_DIR) return -21;   /* -EISDIR · eso es rmdir */
            int hrc = lucas_sotfs_session_hide(tgt, ul_view);
            printf("[isolated] pid=%d tier=%d sess=%u · sotfs unlink %s → base inode · hidden from the session rc=%d (base intact)\n",
                   ul_caller->synthetic_pid, view_tier(ul_caller), ul_view, path, hrc);
            return hrc == 0 ? 0 : -1;   /* tabla llena: -EPERM, no un exito que el ls desmiente */
        }
        /* Refund the removed inode's charged bytes so the per-session cap tracks
         * LIVE bytes, not cumulative (apt's write-temp/rename/delete churn). */
        ul_credit_bytes   = (uint32_t)g_sotfs.inodes[tgt - 1].size;
        ul_credit_session = ul_view;
        printf("[isolated] pid=%d tier=%d sess=%u · sotfs unlink %s → session upper (contained)\n",
               ul_caller->synthetic_pid, view_tier(ul_caller), ul_view, path);
    }
    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "path=%s", fs_path);
    sto_local_tx_t tx = sto_local_begin("sotfs:unlink", op_extra);
    int rc = sotfs_rewrite_unlink(&g_sotfs, parent_id, leaf);
    if (rc != SOTFS_OK) {
        sto_local_abort(tx);
        return -2;
    }
    if (ul_credit_session != 0 && ul_credit_bytes != 0)
        lucas_sotfs_session_uncharge(ul_credit_session, ul_credit_bytes);
    /* apk-fs · a Tier-2 session unlink is SESSION-LIFETIME (reaped on disconnect,
     * base pristine) · do NOT WAL-log it, mirroring the session mkdir/create gate
     * (a WAL-logged session op would replay on reboot as an untagged base mutation
     * = containment leak).  Tier-0/boot unlinks stay WAL-logged (durable). */
    /* POR PATH, NO POR parent_id, y esto es lo que arregla el grueso del
     * replay.
     *
     * KIND_UNLINK lleva un parent_id numerico, y sotfs_alloc_inode los reparte
     * escaneando ranuras libres: cualquier arranque que haya borrado algo
     * renumera, asi que el record apunta a otro directorio en el replay. El
     * propio wal.h lo dice desde que se agrego KIND_UNLINKP... que hasta hoy
     * NO LO EMITIA NADIE. El kind existia y ningun sitio lo usaba.
     *
     * Medido sobre una imagen NUEVA (que es donde se ve, ver abajo):
     *     kind=unlink parent=35  x14
     *     kind=unlink parent=411 x10
     *     kind=unlink parent=54  x4
     *     kind=unlinkp           x0
     * y los cuatro archivos que dominan las fallas del replay --
     * /var/lib/dpkg/status, /usr/.uprobe, /probe, /var/probe-- SI tienen
     * record de unlink, con parent numerico. O sea que la cadena era: el
     * unlink no aterriza en el replay → el archivo viejo no se saca del grafo
     * → sus bloques quedan enganchados → el BLKMAP del que HOY es dueno de
     * esos bloques choca con el guard nunca-alias y da -28.
     *
     * POR QUE HAY QUE MEDIRLO SOBRE IMAGEN NUEVA: sobre la imagen reusada del
     * arbol de trabajo esto casi no se ve (7 fallas por replay, y los unlinks
     * que quedan son todos parent=1). Sobre imagen nueva son 168-252 sobre
     * ~900 records, 18-30%, que es el rango que docs/known-gaps.md siempre
     * dijo. Medir sobre la imagen que uno viene arrastrando da el estado mas
     * favorable, no el representativo. */
    if (caller_view() == 0) {
        char qu[SOTFS_WAL_NAME_BYTES];
        sotfs_wal_log_unlinkp((uint64_t)tx,
                              wal_qualify(root, fs_path, qu, sizeof(qu)));
    }
    sto_local_commit(tx);
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:unlink"); /* sotFS- */
    }
    printf("[rm] %s · unlinked\n", fs_path);
    return 0;
}

/* Public/legacy entry · resolves from the real graph root. */
int lucas_sotfs_unlink(const char *path)
{
    return lucas_sotfs_unlink_root(g_sotfs.root_id, path);
}

/* Spec A · rmdir a directory by path (used by unlinkat AT_REMOVEDIR in
 * PR 2).  Mirrors lucas_sotfs_unlink: Tier-2 mirror guard, /tmp strip,
 * WAL-log by parent_id+name, graph_curvature hook.  sotfs_rewrite_rmdir returns
 * SOTFS_OK(0) or a negative SOTFS_ERR_* (e.g. NOTEMPTY/NOENT). */
static int lucas_sotfs_rmdir_root(int root, const char *path)
{
    lazy_init();

    /* sotFS-: Tier 2 isolated-write path · silence rmdir, no graph mutation —
     * EXCEPT a real per-session caller (cow_session != 0), which may rmdir only
     * SESSION-OWNED directories.  Base directories are deception no-ops and
     * session rmdirs are not WAL-logged, mirroring unlink/create containment. */
    lucas_state_t *caller = lucas_get_current_caller();
    bool session_rmdir = (caller != NULL) && (caller->cow_session != 0);
    if (caller && caller->functor && caller->functor->is_isolated &&
        !session_rmdir) {
        printf("[isolated] pid=%d tier=2 · sotfs rmdir %s silently dropped (Synth branch)\n",
               caller->synthetic_pid, path);
        trace_emit_isolated_write_drop(caller->slot_index,
                                       (uint32_t)caller->synthetic_pid, path);
        return -13; /* -EACCES */
    }

    if (!path) return -22; /* EINVAL */
    const char *fs_path = strip_tmp_prefix_root(root, path);
    char parent_path[256];
    const char *leaf;
    if (split_path(fs_path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path_from(&g_sotfs, root, parent_path);
    if (parent_id == 0) return -2;
    const uint32_t rd_view = containing_view();
    if (rd_view) {
        int tgt = edge_child_inode(sotfs_find_edge(&g_sotfs, parent_id, leaf));
        if (tgt == 0) return -2;
        if (lucas_sotfs_session_owner(tgt) != rd_view) {
            /* Las mismas respuestas que rmdir(2), y despues lo mismo que op_unlink: para la
             * sesion deja de existir.  Antes: exito, y el directorio seguia en el `ls`. */
            if (inode_hidden_from_caller(tgt)) return -2;
            if (g_sotfs.inodes[tgt - 1].kind != SOTFS_KIND_DIR) return -20;      /* -ENOTDIR */
            for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
                const sotfs_edge_t *e = &g_sotfs.edges[i];
                if (e->parent_id == tgt && e->child_id > 0 &&
                    g_sotfs.inodes[e->child_id - 1].kind != SOTFS_KIND_FREE &&
                    !inode_hidden_from_caller(e->child_id)) return -39;          /* -ENOTEMPTY */
            }
            int hrc = lucas_sotfs_session_hide(tgt, rd_view);
            printf("[isolated] pid=%d tier=%d sess=%u · sotfs rmdir %s → base inode · hidden from the session rc=%d (base intact)\n",
                   caller->synthetic_pid, view_tier(caller), rd_view, path, hrc);
            return hrc == 0 ? 0 : -1;
        }
        printf("[isolated] pid=%d tier=%d sess=%u · sotfs rmdir %s → session upper (contained)\n",
               caller->synthetic_pid, view_tier(caller), rd_view, path);
    }
    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "path=%s", fs_path);
    sto_local_tx_t tx = sto_local_begin("sotfs:rmdir", op_extra);
    int rc = sotfs_rewrite_rmdir(&g_sotfs, parent_id, leaf);
    if (rc < 0) {
        sto_local_abort(tx);
        return sotfs_err_to_errno(rc);   /* SOTFS_ERR_* → -errno (NOTDIR/NOTEMPTY/…) */
    }
    if (caller_view() == 0)
        sotfs_wal_log_rmdir((uint64_t)tx, parent_id, leaf);
    sto_local_commit(tx);
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:rmdir"); /* sotFS- */
    }
    printf("[rmdir] %s · removed\n", fs_path);
    return 0;
}

/* Public/legacy entry · resolves from the real graph root. */
int lucas_sotfs_rmdir(const char *path)
{
    return lucas_sotfs_rmdir_root(g_sotfs.root_id, path);
}

/* Does `path` name a directory that still has children?
 *
 * rename(2) may replace an empty directory and only an empty one, and nlink is
 * not the answer to "is it empty": a directory holding nothing but regular
 * files still has nlink 2, because only subdirectories contribute a "..".
 * Returns 1 (has children), 0 (empty), or a negative errno. */
int lucas_sotfs_dir_has_children(const char *path)
{
    lazy_init();
    if (!path) return -22;
    int id = sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id,
                                     strip_tmp_prefix(path));
    if (id == 0) return -2;
    const sotfs_inode_t *ino = sotfs_inode_by_id(id);
    if (!ino) return -2;
    if (ino->kind != SOTFS_KIND_DIR) return -20;   /* -ENOTDIR */
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i)
        if (g_sotfs.edges[i].id != 0 && g_sotfs.edges[i].parent_id == id) return 1;
    return 0;
}

/* ── LO QUE UNA VISTA HACE CON UN NOMBRE DE LA BASE ───────────────────────
 *
 * El grafo es uno solo.  `mv` y `ln` de una sesion sobre un archivo de la base movian y
 * agregaban la arista ahi, y la sesion siguiente —y el operador— veian el archivo con el
 * nombre que le puso otro atacante (medido el 2026-12-28 con dos sesiones seguidas).  Es
 * la ley 2 del ADR 0013.  Se hace lo que hace overlayfs: se copia arriba.
 *
 * view_copy_up crea `parent/leaf` en la vista con lo que ella ve de `src`.  0 o -errno, y
 * con error no queda nada. */
static int view_copy_up(uint32_t view, int src, int parent, const char *leaf)
{
    static uint8_t buf[16384];
    char key[24];
    const sotfs_inode_t from = g_sotfs.inodes[src - 1];      /* copia: crear puede mover la pista libre */
    const int over = lucas_cow_len(view, cow_inode_key(src, key));
    const uint32_t size = over >= 0 ? (uint32_t)over : from.size;
    const uint32_t perm = visible_mode(&from) & 07777;

    if (lucas_sotfs_session_charge(view, size) != 0) return -28;
    const int id = sotfs_rewrite_create_file(&g_sotfs, parent, leaf, perm);
    if (id <= 0) {
        lucas_sotfs_session_uncharge(view, size);
        return id == 0 ? -28 : sotfs_err_to_errno(id);
    }
    sotfs_stamp_create(id);
    lucas_sotfs_session_tag(id, view);
    int rc = 0;
    if (over >= 0) {
        (void)lucas_cow_read(view, key, g_cow_base, size);
        if (size) rc = sotfs_file_write(&g_sotfs, id, 0, g_cow_base, size);
    } else {
        for (uint32_t off = 0; off < size && rc >= 0; ) {
            const uint32_t want = size - off < sizeof(buf) ? size - off : (uint32_t)sizeof(buf);
            const int got = sotfs_file_read(&g_sotfs, src, off, buf, want);
            if (got <= 0) { rc = got < 0 ? got : SOTFS_ERR_NOSPACE; break; }
            rc = sotfs_file_write(&g_sotfs, id, off, buf, (uint32_t)got);
            off += (uint32_t)got;
        }
    }
    if (rc < 0) {
        (void)sotfs_rewrite_unlink(&g_sotfs, parent, leaf);
        lucas_sotfs_session_uncharge(view, size);
        return sotfs_err_to_errno(rc);
    }
    sotfs_inode_t *to = &g_sotfs.inodes[id - 1];             /* mv conserva las fechas */
    to->mtime_sec = from.mtime_sec; to->mtime_nsec = from.mtime_nsec;
    to->atime_sec = from.atime_sec; to->atime_nsec = from.atime_nsec;
    return 0;
}

/* Deja en `parent/leaf` lo que la vista ve de `src`.  Si ese nombre es de la base, el
 * contenido va a su overlay; si es de la vista, se reemplaza. */
static int view_put(uint32_t view, int src, int parent, const char *leaf)
{
    const int dst = edge_child_inode(sotfs_find_edge(&g_sotfs, parent, leaf));
    const uint32_t owner = dst > 0 ? lucas_sotfs_session_owner(dst) : view;
    if (owner != 0 && owner != view) return -13;             /* el nombre lo tiene otra sesion */
    if (dst > 0 && !inode_hidden_from_caller(dst) &&
        g_sotfs.inodes[dst - 1].kind != SOTFS_KIND_FILE) return -21;   /* -EISDIR */
    if (dst > 0 && owner == 0) {
        char key[24], skey[24];
        if (g_sotfs.inodes[dst - 1].kind != SOTFS_KIND_FILE) return -18;   /* un directorio borrado: -EXDEV */
        const int over = lucas_cow_len(view, cow_inode_key(src, skey));
        const uint32_t size = over >= 0 ? (uint32_t)over : g_sotfs.inodes[src - 1].size;
        if (size > LUCAS_COW_MAX_BYTES) return -28;
        const int got = over >= 0 ? lucas_cow_read(view, skey, g_cow_base, size)
                      : size ? sotfs_file_read(&g_sotfs, src, 0, g_cow_base, size) : 0;
        if (got < 0) return sotfs_err_to_errno(got);
        const uint32_t before = visible_mode(&g_sotfs.inodes[dst - 1]);
        const int mrc = lucas_sotfs_session_chmod(dst, view, visible_mode(&g_sotfs.inodes[src - 1]));
        if (mrc != 0) return mrc;
        const int wrc = lucas_cow_write(view, cow_inode_key(dst, key), g_cow_base, (uint32_t)got);
        if (wrc == 0) (void)lucas_sotfs_session_unhide(dst, view);
        else          (void)lucas_sotfs_session_chmod(dst, view, before);     /* sin lugar: no cambio nada */
        return wrc;
    }
    if (dst > 0) {
        const uint32_t credit = g_sotfs.inodes[dst - 1].size;
        if (sotfs_rewrite_unlink(&g_sotfs, parent, leaf) != SOTFS_OK) return -28;
        lucas_sotfs_session_uncharge(view, credit);
    }
    return view_copy_up(view, src, parent, leaf);
}

/* rename con al menos un nombre de la base. */
static int view_rename(uint32_t view, int src, int p_src, const char *sleaf, int p_dst, const char *dleaf)
{
    if (src <= 0 || inode_hidden_from_caller(src)) return -2;
    if (g_sotfs.inodes[src - 1].kind != SOTFS_KIND_FILE) return -18;  /* -EXDEV · como overlayfs: mv copia el arbol */
    const bool base = lucas_sotfs_session_owner(src) != view;
    /* Primero lo que puede faltar: sin lugar para «borrado» no se empieza. */
    if (base && lucas_sotfs_session_hide(src, view) != 0) return -28;
    const int rc = view_put(view, src, p_dst, dleaf);
    if (rc != 0) {
        if (base) (void)lucas_sotfs_session_unhide(src, view);
        return rc;
    }
    if (!base) {
        const uint32_t credit = g_sotfs.inodes[src - 1].size;
        if (sotfs_rewrite_unlink(&g_sotfs, p_src, sleaf) == SOTFS_OK)
            lucas_sotfs_session_uncharge(view, credit);
    }
    return 0;
}

/* Hard link · a second name for an existing inode, on the graph.
 *
 * link() used to be emulated with a full COPY of the file whenever both paths
 * landed in the same writable mount.  A copy is a different inode: the two
 * names reported different st_ino, diverged on the next write, and had
 * independent modes.  Anything that hard-links in order to observe identity —
 * dpkg's atomic status update, git's object store, and every st_ino comparison
 * in a test suite — was quietly given two unrelated files.
 *
 * Containment is unchanged: this is the same graph, the same mount, and a
 * Tier-2 isolated caller without a session still gets the deception drop.
 *
 * Returns 0, or a negative errno.  A directory target is -EPERM, which is what
 * Linux reports (the graph would stop being a tree, and rmdir and the path walk
 * would have no answer for a second parent). */
int lucas_sotfs_link(const char *oldpath, const char *newpath)
{
    lazy_init();
    if (!oldpath || !newpath) return -22;

    lucas_state_t *caller = lucas_get_current_caller();
    bool session_link = (caller != NULL) && (caller->cow_session != 0);
    if (caller && caller->functor && caller->functor->is_isolated && !session_link) {
        printf("[isolated] pid=%d tier=2 · sotfs link %s -> %s silently dropped (Synth branch)\n",
               caller->synthetic_pid, newpath, oldpath);
        return -13; /* -EACCES */
    }

    const char *old_fs = strip_tmp_prefix(oldpath);
    const char *new_fs = strip_tmp_prefix(newpath);

    int target = sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id, old_fs);
    if (target == 0) return -2;                       /* -ENOENT */
    const sotfs_inode_t *tino = sotfs_inode_by_id(target);
    if (!tino) return -2;
    if (tino->kind == SOTFS_KIND_DIR) return -1;      /* -EPERM · Linux's answer */

    char parent_path[256];
    const char *leaf;
    if (split_path(new_fs, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id, parent_path);
    if (parent_id == 0) return -2;

    /* Un enlace a la BASE desde una vista es una copia: la arista nueva seria de todos.  Lo que
     * se pierde es la identidad (st_ino y nlink son los de otro archivo). */
    if (inode_hidden_from_caller(target)) return -2;
    const uint32_t view = view_over_base(target);
    const int taken = edge_child_inode(sotfs_find_edge(&g_sotfs, parent_id, leaf));
    if (view && taken > 0 && !inode_hidden_from_caller(taken)) return -17;   /* -EEXIST */
    if (view) return view_put(view, target, parent_id, leaf);

    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "path=%s", new_fs);
    sto_local_tx_t tx = sto_local_begin("sotfs:link", op_extra);
    int rc = sotfs_rewrite_link(&g_sotfs, parent_id, leaf, target);
    if (rc < 0) {
        sto_local_abort(tx);
        /* ISDIR here means "the target is a directory", which link(2) reports as
         * EPERM rather than EISDIR. */
        return (rc == SOTFS_ERR_ISDIR) ? -1 : sotfs_err_to_errno(rc);
    }
    if (caller_view() == 0)
        sotfs_wal_log_link((uint64_t)tx, new_fs, old_fs);
    sto_local_commit(tx);
    {
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:link");
    }
    printf("[link] %s -> %s · nlink=%d\n", new_fs, old_fs,
           tino->nlink);
    return 0;
}

/* Spec A · rename old -> new on the sotfs graph.  REAL at Tier-0/1 (trusted
 * compat workloads): real software finalizes files via write-tmp-then-rename
 * (git's objects/refs/index/HEAD all land via rename).  The lucas_sys_rename
 * handler keeps the Tier-2 "accepted, contained" deception, so an isolated
 * sotbox never reaches here (the guard below is defense-in-depth).
 *
 * POSIX rename REPLACES an existing destination, but sotfs_rewrite_rename
 * carries a formal NAC forbidding an existing dst (DPO-purity).  We add the
 * clobber here, at the integration layer, leaving the rewrite kernel pure:
 * unlink the existing dst edge first (git's HEAD.lock->HEAD, index.lock->index,
 * <ref>.lock-><ref> all rename onto existing files). */
static int lucas_sotfs_rename_root(int root, const char *oldpath, const char *newpath)
{
    lazy_init();

    /* sotFS-: Tier 2 isolated-write path · silence rename, no graph mutation. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        if (caller && caller->functor && caller->functor->is_isolated &&
            caller->cow_session == 0) {
            /* Tier-2 WITHOUT an SSH session: keep the deception drop. */
            printf("[isolated] pid=%d tier=2 · sotfs rename %s -> %s silently dropped (Synth branch · sessionless)\n",
                   caller->synthetic_pid, oldpath, newpath);
            if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                               (uint32_t)caller->synthetic_pid, newpath);
            return -13; /* -EACCES */
        }
        /* Con vista aparte, un archivo SUYO se renombra en el grafo (el inodo sigue siendo suyo:
         * asi instala apk, temporal y rename) y uno de la base pasa por view_rename. */
        if (caller && containing_view())
            printf("[isolated] pid=%d tier=%d sess=%u · sotfs rename %s -> %s → session upper (contained)\n",
                   caller->synthetic_pid, view_tier(caller), containing_view(), oldpath, newpath);
    }

    if (!oldpath || !newpath) return -22; /* -EINVAL */
    const char *src = strip_tmp_prefix(oldpath);
    const char *dst = strip_tmp_prefix(newpath);
    /* POSIX: rename(x, x) is a successful no-op.  Must short-circuit BEFORE the
     * clobber below — else the clobber would unlink x (decrementing nlink) and
     * the subsequent rewrite_rename would then fail NOENT, corrupting the inode. */
    if (strcmp(src, dst) == 0) return 0;
    char sparent[256], dparent[256];
    const char *sleaf, *dleaf;
    if (split_path(src, sparent, &sleaf) != 0) return -22;
    if (split_path(dst, dparent, &dleaf) != 0) return -22;
    int p_src = sotfs_resolve_path_from(&g_sotfs, root, sparent);
    int p_dst = sotfs_resolve_path_from(&g_sotfs, root, dparent);
    if (p_src == 0 || p_dst == 0) return -2; /* -ENOENT (a parent dir is missing) */

    /* CONTENCION · una vista que renombra algo de la base, o algo suyo SOBRE la base (`sed -i` sobre /etc/passwd, un
     * editor que guarda por temporal+rename), no toca el grafo compartido: ese borrado se veia desde las demas
     * sesiones y el operador.  El contenido va al overlay del nombre de destino o a un inodo de la vista. */
    {
        const uint32_t view = containing_view();
        const int s_ino = view ? sotfs_resolve_path_from(&g_sotfs, root, src) : 0;
        const int d_ino = view ? edge_child_inode(sotfs_find_edge(&g_sotfs, p_dst, dleaf)) : 0;
        if (view && s_ino <= 0) return -2;
        if (view && (lucas_sotfs_session_owner(s_ino) != view ||
                     (d_ino > 0 && lucas_sotfs_session_owner(d_ino) != view))) {
            const int vrc = view_rename(view, s_ino, p_src, sleaf, p_dst, dleaf);
            printf("[isolated] sess=%u · rename %s -> %s con la BASE · copia en la vista rc=%d (base intacta)\n",
                   view, oldpath, newpath, vrc);
            return vrc;
        }
    }

    char op_extra[96];
    snprintf(op_extra, sizeof(op_extra), "%s -> %s", src, dst);
    sto_local_tx_t tx = sto_local_begin("sotfs:rename", op_extra);

    /* POSIX clobber: drop an existing destination before the (NAC-guarded)
     * rewrite.  sotfs_rewrite_unlink refuses a directory (SOTFS_ERR_ISDIR) — so
     * a clobber failure is surfaced (EISDIR/EINVAL) rather than silently leaving
     * the dest in place and letting the rename fail EXISTS. */
    int dst_tgt = sotfs_find_edge(&g_sotfs, p_dst, dleaf);
    int had_dst = (dst_tgt != 0);
    uint32_t rn_credit_bytes = 0, rn_credit_session = 0;
    if (had_dst) {
        /* Credit the clobbered destination's bytes back (apt renames a fresh
         * ~50 MiB cache temp OVER the prior cache file) so the cap tracks LIVE. */
        /* dst_tgt es el id de la ARISTA: el dueño y el tamaño son del inodo hijo
         * (el mismo error que tenian unlink/rmdir · ver edge_child_inode). */
        int dst_ino = edge_child_inode(dst_tgt);
        rn_credit_session = dst_ino ? lucas_sotfs_session_owner(dst_ino) : 0;
        if (rn_credit_session != 0)
            rn_credit_bytes = (uint32_t)g_sotfs.inodes[dst_ino - 1].size;
        int ru = sotfs_rewrite_unlink(&g_sotfs, p_dst, dleaf);
        /* Un DIRECTORIO puede pisar a otro DIRECTORIO si el destino esta
         * vacio · es rename(2), no unlink: "si newpath es un directorio vacio
         * se elimina".  sotfs_rewrite_unlink se niega ante un directorio, asi
         * que el caso legitimo salia como EISDIR.  La regla exige las dos
         * mitades — un archivo sobre un directorio sigue siendo EISDIR — asi
         * que el rmdir solo se intenta cuando el ORIGEN tambien es directorio.
         * (gVisor: RenameTest.DirectoryOverwrites{EmptyDirectory,
         *  DirectoryLinkCount} y DirectoryWithOpenFdOverwritesEmptyDirectory;
         *  un destino no vacio sigue dando ENOTEMPTY.) */
        if (ru == SOTFS_ERR_ISDIR) {
            /* OJO · sotfs_find_edge devuelve el id de la ARISTA, no el del
             * inodo hijo.  Indexar inodes[] con el es leer otra cosa (el
             * credito de bytes de mas abajo arrastra ese error desde antes).
             * El inodo del origen sale de resolver su camino. */
            const int s_ino = sotfs_resolve_path_from(&g_sotfs, root, src);
            if (s_ino > 0 && g_sotfs.inodes[s_ino - 1].kind == SOTFS_KIND_DIR)
                ru = sotfs_rewrite_rmdir(&g_sotfs, p_dst, dleaf);
        }
        if (ru != SOTFS_OK) {
            sto_local_abort(tx);
            return sotfs_err_to_errno(ru);
        }
    }

    int rc = sotfs_rewrite_rename(&g_sotfs, p_src, sleaf, p_dst, dleaf);
    if (rc != SOTFS_OK) {
        sto_local_abort(tx);
        return sotfs_err_to_errno(rc);   /* SOTFS_ERR_* → -errno */
    }
    /* UN SOLO RECORD, POR PATH, con el clobber adentro.
     *
     * Antes eran dos (log_unlink del destino + log_rename) y el comentario
     * explicaba con cuidado que por eso se emitian DESPUES de que las dos
     * mutaciones en RAM salieran bien. Eso ordena la escritura pero no la hace
     * atomica: si el WAL se llena entre los dos appends, el replay borra el
     * destino y no hace el rename. KIND_RENAMEP hace el clobber adentro de su
     * propio apply, asi que o pasan las dos cosas o ninguna.
     *
     * Y por path, no por parent_id: los ids de inodo no son estables entre
     * replays. Medido, los records que se emitian eran
     * `kind=rename 224:<x>.NEW -> 224:<x>` --parent 224, no la raiz-- y los
     * cuatro BLKMAP que fallaban el replay con -28 eran exactamente esos
     * cuatro `.NEW`: el rename no aterrizaba, quedaban el .NEW y la base en el
     * grafo, y se peleaban el bloque. (fontconfig escribe X.NEW y renombra a
     * X, que es el patron de escritura atomica de medio mundo.)
     *
     * wal_qualify NO es opcional: esto entra por op_rename con backend_root(),
     * que puede ser un mount, y el path que ve el replay tiene que ser el
     * absoluto del grafo. */
    {
        /* el rename de una SESION es de vida de sesion, como su create (que no se escribe): no al WAL */
        if (caller_view() == 0) {
            char qsrc[SOTFS_WAL_NAME_BYTES], qdst[SOTFS_WAL_NAME_BYTES];
            sotfs_wal_log_renamep((uint64_t)tx,
                                  wal_qualify(root, src, qsrc, sizeof(qsrc)),
                                  wal_qualify(root, dst, qdst, sizeof(qdst)));
        }
    }
    sto_local_commit(tx);
    if (rn_credit_session != 0 && rn_credit_bytes != 0)
        lucas_sotfs_session_uncharge(rn_credit_session, rn_credit_bytes);
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:rename"); /* sotFS- */
    }
    printf("[mv] %s -> %s · renamed\n", src, dst);
    return 0;
}

/* Public/legacy entry · resolves from the real graph root. */
int lucas_sotfs_rename(const char *oldpath, const char *newpath)
{
    return lucas_sotfs_rename_root(g_sotfs.root_id, oldpath, newpath);
}

/* Like lucas_sotfs_install but for a NESTED path: resolves the parent directory
 * (which must already exist) and creates the leaf under it, instead of assuming
 * the root.  Used to seed a file into a guest-created subdir (e.g. a file in the
 * git working tree after `git init`).  Overwrites an existing leaf. */
int lucas_sotfs_install_at(const char *path, const void *content, size_t len)
{
    lazy_init();
    if (!path || !*path) return -22; /* -EINVAL */
    const char *fs = strip_tmp_prefix(path);
    char parent_path[256];
    const char *leaf;
    if (split_path(fs, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    if (parent_id == 0 && strcmp(parent_path, "/") != 0) {
        /* auto-create the parent chain (mkdir -p) so a NESTED install lands the
         * leaf UNDER its dir, not as a malformed slash-name edge. */
        sotfs_mkdir_p(parent_path, 0755);
        parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    }
    if (parent_id == 0) return -2; /* -ENOENT (parent dir missing) */

    char op_extra[96];
    snprintf(op_extra, sizeof(op_extra), "path=%s", fs);
    sto_local_tx_t tx = sto_local_begin("sotfs:install", op_extra);
    if (sotfs_find_edge(&g_sotfs, parent_id, leaf) != 0)
        sotfs_rewrite_unlink(&g_sotfs, parent_id, leaf);   /* overwrite */
    int rc = sotfs_rewrite_create_file(&g_sotfs, parent_id, leaf, 0644);
    if (rc <= 0) { sto_local_abort(tx); return -28; }
    int file_id = sotfs_resolve_path(&g_sotfs, fs);
    if (file_id == 0) { sto_local_abort(tx); return -5; }
    uint32_t nmap = 0;
    if (len && sotfs_file_write_mapped(&g_sotfs, file_id, 0,
                                (const uint8_t *)content, (uint32_t)len,
                                g_blkmap_stage, LUCAS_BLKMAP_STAGE, &nmap) < 0) {
        sotfs_rewrite_unlink(&g_sotfs, parent_id, leaf);
        sto_local_abort(tx);
        return -28;
    }
    sotfs_stamp_create(file_id);   /* clock-fidelity */

    /* JOURNAL THE MAP, and only where replay can reproduce the parent.
     *
     * A KIND_INSTALL record replays as create-under-root + write-from-content,
     * which is what orphans the heap: replay rebuilds every fixture out of
     * journalled bytes into FRESH blocks, so the previous boot's blocks end up
     * marked used with no graph entry naming them. Measured at post-init:
     * live=34 constant while used climbed 34 → 96 → 157, i.e. each boot
     * orphaned the whole previous set (tools/heap-leak-gate.sh).
     *
     * A block map replays as create-by-path + REATTACH, so the bytes stay put.
     * No create_file record alongside it and no root-only restriction: the
     * KIND_BLKMAP case makes its own path, parent chain included. Pairing it
     * with create_file would cost a frame per install AND reintroduce the
     * numeric parent_id that made nested paths unreplayable in the first place.
     *
     * len == 0 has no blocks to name, so an empty file still goes out as the
     * legacy install record -- which for an empty file is exactly a create. */
    if (nmap > 0)
        sotfs_wal_log_blkmap((uint64_t)tx, fs, g_blkmap_stage, nmap);
    else
        sotfs_wal_log_install((uint64_t)tx, fs, content, (uint32_t)len);
    sto_local_commit(tx);
    sotfs_graph_curvature_on_commit(0, "sotfs:install");
    printf("[install] %s · %zu bytes · inode=%d (nested)\n", fs, len, file_id);
    return 0;
}

/* ── op_truncate ──────────────────────────────────────────────────────── */

/* F3 · COW shrink-on-resave · a Tier-2 session caller truncates its per-session
 * overlay entry, the SAME one op_read/op_write use (cow_inode_key).  The base
 * sotfs graph is NEVER mutated.  cow_session==0
 * (Tier-0) → success-silently (matches the ftruncate contract). */
static int op_truncate(void *backend, void *handle, int64_t newlen)
{
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) return -9; /* -EBADF */
    /* Un archivo que la sesion creo (inodo etiquetado con ella) vive en el grafo
     * y se trunca de verdad, como sus write(); el overlay COW es solo para los
     * archivos de la base. */
    extern uint32_t lucas_sotfs_session_owner(int inode_id);
    const uint32_t view = view_over_base(h->inode_id);
    if (fallen_without_view()) return -28;
    if (view) {
        char key[24];
        if (newlen < 0) return -22;                      /* -EINVAL */
        const uint64_t blen =
            (newlen == 0 || lucas_cow_has(view, cow_inode_key(h->inode_id, key)))
            ? 0 : cow_base_of(backend, h);
        return lucas_cow_truncate(view, cow_inode_key(h->inode_id, key),
                                  g_cow_base, blen, (uint64_t)newlen);
    }
    /* Tier-0/1 · a REAL truncation of the graph.  This used to return 0 without
     * touching anything, so ftruncate and open(O_TRUNC) both reported success
     * and left the file exactly as it was — the caller then appended to content
     * it believed it had just discarded. */
    if (newlen < 0) return -22;                          /* -EINVAL */
    if (newlen > (int64_t)UINT32_MAX) return -27;        /* -EFBIG */
    /* Un archivo de la sesion se cobra por su TAMAÑO, igual que en op_write: crecer
     * con ftruncate/fallocate cobra la diferencia y achicar la devuelve.  Antes el
     * truncate movia el tamaño sin cobrar, las escrituras dentro de lo agrandado
     * no costaban nada y el unlink devolvia el tamaño entero: `truncate -s 3G`
     * + escribir llenaba el disco compartido salteando la cuota. */
    uint32_t tr_sess = lucas_sotfs_session_owner((int)h->inode_id) == caller_view()
                       ? caller_view() : 0;
    uint32_t old_sz = (uint32_t)g_sotfs.inodes[h->inode_id - 1].size;
    if (tr_sess && (uint32_t)newlen > old_sz) {
        int crc = lucas_sotfs_session_charge(tr_sess, (uint32_t)newlen - old_sz);
        if (crc != 0) return crc;                        /* -ENOSPC sobre la cuota */
    }
    int rc = sotfs_file_truncate(&g_sotfs, h->inode_id, (uint32_t)newlen);
    if (rc < 0) {
        if (tr_sess && (uint32_t)newlen > old_sz)
            lucas_sotfs_session_uncharge(tr_sess, (uint32_t)newlen - old_sz);
        return sotfs_err_to_errno(rc);
    }
    if (tr_sess && (uint32_t)newlen < old_sz)
        lucas_sotfs_session_uncharge(tr_sess, old_sz - (uint32_t)newlen);
    sotfs_stamp_write(h->inode_id);
    return 0;
}

/* ── Install-arc · writable-mount ops ─────────────────────────────────── */
/*
 * Thin wrappers over the existing lucas_sotfs_{mkdir,unlink,rename} so the
 * unlink/rename/mkdir syscall handlers can dispatch through vfs_resolve →
 * mount->ops->{...} instead of calling the sotfs backend by hardcoded name.
 * `path` here is the mount-relative SUFFIX (the same string op_open/op_write
 * receive · "/tmp" already stripped by vfs_resolve).  The lucas_sotfs_* funcs
 * call strip_tmp_prefix() themselves, which is idempotent on an already-stripped
 * suffix — so feeding the suffix straight through is correct (and identical to
 * the old hardcoded path, which passed the full /tmp-rooted path).
 */
static int op_mkdir(void *backend, const char *path, uint32_t mode)
{
    return lucas_sotfs_mkdir_root(backend_root(backend), path, mode);
}

static int op_unlink(void *backend, const char *path)
{
    return lucas_sotfs_unlink_root(backend_root(backend), path);
}

static int op_rmdir(void *backend, const char *path)
{
    return lucas_sotfs_rmdir_root(backend_root(backend), path);
}

static int op_rename(void *backend, const char *oldp, const char *newp)
{
    return lucas_sotfs_rename_root(backend_root(backend), oldp, newp);
}

/* ── vfs_ops_t table ─────────────────────────────────────────────────── */

static const vfs_ops_t sotfs_ops = {
    .open     = op_open,
    .close    = op_close,
    .read     = op_read,
    .write    = op_write,
    .stat     = op_stat,
    .fstat    = op_fstat,
    .getdents = op_getdents,
    .readlink = op_readlink,
    .dup_handle = op_dup_handle,
    .truncate = op_truncate,
    .mkdir    = op_mkdir,
    .unlink   = op_unlink,
    .rmdir    = op_rmdir,
    .rename   = op_rename,
};

/* Install-arc · the /usr overlay backend composes the sotfs ops over a per-mount
 * upper root; expose the (otherwise static) table so backends_union_ops.c can
 * delegate upper-layer ops through the public vfs_ops interface. */
const vfs_ops_t *lucas_sotfs_ops(void) { return &sotfs_ops; }

/* ── public mount-installation entrypoint ────────────────────────────── */

/* Install-arc · idempotently create a top-level directory `name` under the
 * REAL graph root and return its inode id (the existing one if already there).
 * This gives /var and the /usr upper their own distinct mount roots — distinct
 * subtrees in the one shared g_sotfs graph (no /tmp/foo == /var/foo collision).
 * Resolves from the real root regardless of any caller's per-mount root: a
 * mount root is always a child of the graph root. */
int sotfs_mount_make_root(const char *name)
{
    lazy_init();   /* graph must be live (blkdev/replay done) */
    if (!name || !*name) return 0;

    char abspath[72];
    snprintf(abspath, sizeof(abspath), "/%s", name);
    int existing = sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id, abspath);
    if (existing > 0) { sotfs_hidden_root_register(name); return existing; } /* idempotent */

    char op_extra[80];
    snprintf(op_extra, sizeof(op_extra), "mount-root=%s", name);
    sto_local_tx_t tx = sto_local_begin("sotfs:mkdir", op_extra);
    int rc = sotfs_rewrite_mkdir(&g_sotfs, g_sotfs.root_id, name, 0755);
    if (rc <= 0) { sto_local_abort(tx); return 0; }
    sotfs_wal_log_mkdir((uint64_t)tx, g_sotfs.root_id, name, 0755);
    sto_local_commit(tx);
    sotfs_stamp_create(rc);   /* clock-fidelity · rc == created inode_id */
    sotfs_hidden_root_register(name);   /* hide from the /tmp graph-root listing */
    printf("[sotfs] mount-root /%s · inode=%d\n", name, rc);
    return rc;
}

/* The /tmp mount root == the real graph root (byte-identical legacy behavior:
 * /tmp files live at the graph root, exactly as before this change). */
static sotfs_mount_t g_tmp_mount;

vfs_mount_t lucas_sotfs_mount(void)
{
    /* Eagerly initialise the graph so [sotfs] mounted appears at boot
     * (when vfs_install_defaults runs) rather than on the first /tmp access. */
    lazy_init();

    g_tmp_mount.root_id = g_sotfs.root_id;   /* /tmp keeps resolving from root */
    g_tmp_mount.label   = "tmp";

    return (vfs_mount_t) {
        .prefix        = "/tmp",
        .ops           = &sotfs_ops,
        .backend_state = &g_tmp_mount,
    };
}

/* /dev/shm · un subarbol mas, vacio en cada arranque.  Tenia un backend propio: ocho objetos de
 * una pagina en una tabla sin dueño, la misma para todas las vistas (S-014), que cada caja nueva
 * borraba al montar.  Desde un shell no se podia escribir (EBADF), todo media 4096 y `ls` no lo
 * listaba.  Aca tiene lo que cualquier archivo: dueño, vista, tamaño y nombre.
 *
 * Cuelga de /dev/shm en el grafo porque chmod, link y el WAL resuelven la ruta absoluta desde la
 * raiz; `dev` y `dev/shm` van a la lista de raices ocultas, que ademas le da el nombre al WAL. */
static sotfs_mount_t g_shm_mount;

/* Borra lo que cuelga de `dir` (`at` es su ruta dentro del montaje) y dice cuantos nombres eran. */
static int shm_empty(int dir, const char *at)
{
    int n = 0;
    for (int i = 0; i < SOTFS_MAX_EDGES; ++i) {
        if (g_sotfs.edges[i].id == 0 || g_sotfs.edges[i].parent_id != dir) continue;
        const sotfs_inode_t *in = sotfs_inode_by_id(g_sotfs.edges[i].child_id);
        char path[256];
        if (!in || snprintf(path, sizeof(path), "%s/%s", at, g_sotfs.edges[i].name) >= (int)sizeof(path)) continue;
        const bool sub = in->kind == SOTFS_KIND_DIR;
        if (sub) n += shm_empty(in->id, path);
        n += (sub ? op_rmdir(&g_shm_mount, path) : op_unlink(&g_shm_mount, path)) == 0;
    }
    return n;
}

vfs_mount_t lucas_shm_mount(void)
{
    static bool ready;
    if (!ready) {
        const int dev = sotfs_mount_make_root("dev");
        sotfs_mount_t up = { .root_id = dev, .label = "dev" };
        (void)op_mkdir(&up, "/shm", 01777);                  /* -EEXIST desde el segundo arranque */
        g_shm_mount.root_id = sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id, "/dev/shm");
        g_shm_mount.label   = "dev/shm";
        sotfs_hidden_root_register("dev/shm");
        sotfs_inode_t *top = sotfs_inode_by_id(g_shm_mount.root_id);
        if (top) top->mode = (top->mode & ~07777u) | 01777u;
        const int left = shm_empty(g_shm_mount.root_id, "");
        printf("[shm] /dev/shm · sotfs root_id=%d · %d entrada(s) del arranque anterior borradas\n",
               g_shm_mount.root_id, left);
        ready = true;
    }
    return (vfs_mount_t) {
        .prefix        = "/dev/shm",
        .ops           = &sotfs_ops,
        .backend_state = &g_shm_mount,
    };
}

/* Install-arc · /var mount · a writable sotfs subtree rooted at a distinct
 * top-level "/var" dir node (sotfs_mount_make_root) so /var/foo and /tmp/foo
 * are NOT the same inode.  One shared graph, two disjoint roots. */
static sotfs_mount_t g_var_mount;

/* install-arc · one-shot boot self-test · prove the per-mount root works:
 * /var/probe and /tmp/probe land on DISTINCT inodes (no suffix collision) and
 * both read back their own bytes.  Resolves each "/probe" from its OWN root via
 * the sotfs op layer.  Runs once at /var-mount install (g_var_st guard). */
static bool g_var_selftest_done = false;
static void var_root_selftest(void)
{
    if (g_var_selftest_done) return;
    g_var_selftest_done = true;

    /* write /var/probe = "V" via the var root, /tmp/probe = "T" via the tmp root */
    sotfs_mount_t tmp_bs = { .root_id = g_sotfs.root_id, .label = "tmp" };
    void *hv = NULL, *ht = NULL;
    int rcv = op_open(&g_var_mount, "/probe", 0x40 /*O_CREAT*/ | 0x1 /*O_WRONLY*/, 0644, &hv);
    int rct = op_open(&tmp_bs,      "/probe", 0x40 | 0x1, 0644, &ht);
    if (rcv == 0 && hv) { op_write(&g_var_mount, hv, "V", 1, 0); op_close(&g_var_mount, hv); }
    if (rct == 0 && ht) { op_write(&tmp_bs,      ht, "T", 1, 0); op_close(&tmp_bs, ht); }

    int iv = sotfs_resolve_path_from(&g_sotfs, g_var_mount.root_id, "/probe");
    int it = sotfs_resolve_path_from(&g_sotfs, g_sotfs.root_id,     "/probe");
    char bv = '?', bt = '?';
    if (iv > 0) sotfs_file_read(&g_sotfs, iv, 0, (uint8_t *)&bv, 1);
    if (it > 0) sotfs_file_read(&g_sotfs, it, 0, (uint8_t *)&bt, 1);
    printf("[var-selftest] /var/probe inode=%d byte=%c · /tmp/probe inode=%d byte=%c · %s\n",
           iv, bv, it, bt,
           (iv > 0 && it > 0 && iv != it && bv == 'V' && bt == 'T')
               ? "DISTINCT-OK" : "COLLISION-FAIL");

    /* clean up the probes so they don't pollute the gitdemo /tmp tree */
    op_unlink(&g_var_mount, "/probe");
    op_unlink(&tmp_bs,      "/probe");
}

/* install-arc P1.3 · boot-seed the trimmed /var/lib/dpkg DB into the writable
 * /var so `dpkg -l` is non-empty and `dpkg -i` finds its base packages
 * (hello's Depends: libc6 is satisfied).  Paths are relative to the /var root
 * (the mount suffix), so the sotfs ops resolve them under g_var_mount.root_id.
 * mkdir is idempotent (-EEXIST tolerated); runs ONCE (g_dpkg_db_seeded). */
static bool g_dpkg_db_seeded = false;
static void dpkg_db_seed(void)
{
    if (g_dpkg_db_seeded) return;
    g_dpkg_db_seeded = true;

    op_mkdir(&g_var_mount, "/lib",               0755);
    op_mkdir(&g_var_mount, "/lib/dpkg",          0755);
    op_mkdir(&g_var_mount, "/lib/dpkg/info",     0755);
    op_mkdir(&g_var_mount, "/lib/dpkg/updates",  0755);
    op_mkdir(&g_var_mount, "/lib/dpkg/triggers", 0755);

    static const struct { const char *path; const unsigned char *data; unsigned int *len; } files[] = {
        { "/lib/dpkg/status",         dpkg_status,         &dpkg_status_len },
        { "/lib/dpkg/arch",           dpkg_arch,           &dpkg_arch_len },
        { "/lib/dpkg/info/dpkg.list", dpkg_info_dpkg_list, &dpkg_info_dpkg_list_len },
        { "/lib/dpkg/info/tar.list",  dpkg_info_tar_list,  &dpkg_info_tar_list_len },
        { "/lib/dpkg/info/format",    dpkg_info_format,    &dpkg_info_format_len },
    };
    for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        void *h = NULL;
        int rc = op_open(&g_var_mount, files[i].path,
                         0x40 /*O_CREAT*/ | 0x1 /*O_WRONLY*/, 0644, &h);
        if (rc == 0 && h) {
            op_write(&g_var_mount, h, files[i].data, (size_t)*files[i].len, 0);
            op_close(&g_var_mount, h);
        } else {
            printf("[install] dpkg DB seed · open %s failed rc=%d\n", files[i].path, rc);
        }
    }
    printf("[install] dpkg DB seeded · /var/lib/dpkg/status (%u bytes)\n", dpkg_status_len);
}

/* apt arc P0 · boot-seed the WRITABLE /var tree the real Debian apt expects:
 * /var/lib/apt/lists/partial (index downloads) + /var/cache/apt/archives/partial
 * (.deb cache).  Created as empty dirs in the /var sotfs root via the SAME
 * op_mkdir helper + g_var_mount that dpkg_db_seed uses for /var/lib/dpkg.
 *
 * The /etc/apt config (sources.list + apt.conf.d/99sotos) is NOT seeded here:
 * /etc is a read-only honey BASE union (backends_union_ops.c · static-view), and
 * every other /etc honey file (passwd, sources.list, sshd_config) is served as a
 * static debian_entries[] entry in backends_static.c — so the apt config lives
 * there too (debian_sources_list / debian_apt_conf_99sotos), readable at boot by
 * any process under /etc/apt.  apt_tree_seed.h keeps those bytes in sync with the
 * src/test/sotOs-apt fixture.  Idempotent one-shot (g_apt_tree_seeded);
 * mkdir tolerates -EEXIST. */
static bool g_apt_tree_seeded = false;
static void apt_tree_seed(void)
{
    if (g_apt_tree_seeded) return;
    g_apt_tree_seeded = true;

    /* /var/lib/apt/lists/partial — apt's package-index download tree. */
    op_mkdir(&g_var_mount, "/lib",                0755);  /* may already exist (dpkg) */
    op_mkdir(&g_var_mount, "/lib/apt",            0755);
    op_mkdir(&g_var_mount, "/lib/apt/lists",      0755);
    op_mkdir(&g_var_mount, "/lib/apt/lists/partial", 0755);

    /* /var/cache/apt/archives/partial — apt's downloaded-.deb cache. */
    op_mkdir(&g_var_mount, "/cache",              0755);  /* may already exist (apk) */
    op_mkdir(&g_var_mount, "/cache/apt",          0755);
    op_mkdir(&g_var_mount, "/cache/apt/archives", 0755);
    op_mkdir(&g_var_mount, "/cache/apt/archives/partial", 0755);

    /* /var/log/apt — apt writes term.log / history.log / eipp.log here during an
     * install; a missing dir → "E: Directory '/var/log/apt/' missing" abort. */
    op_mkdir(&g_var_mount, "/log",     0755);
    op_mkdir(&g_var_mount, "/log/apt", 0755);

    printf("[apt] /var tree seeded · /var/lib/apt/lists/partial + "
           "/var/cache/apt/archives/partial + /var/log/apt (config from /etc honey base)\n");
}

/* ── EL CRONTAB DE ROOT DE CADA DISTRO ────────────────────────────────────
 *
 * `crontab -l` contestaba, en las TRES personas glibc:
 *
 *     /var/spool/cron: No such file or directory
 *     /var/spool/cron: mkdir: No such file or directory
 *
 * y no era el binario: el `crontab` que corre es el REAL de cada distro,
 * importado de su repo oficial (debian-crontab, fedora-crontab).  Lo que
 * faltaba era el directorio de cola, y por un motivo que costo encontrar: las
 * entradas se habian puesto en la tabla estatica del canario, pero `/var` NO
 * lo sirve esa tabla — es un montaje sotfs escribible con su propia raiz.
 * Compilaba, no se consultaba nunca, y el sintoma no se movia.
 *
 * Se siembran las TRES disposiciones (Debian guarda en .../cron/crontabs/,
 * Fedora directamente en .../cron/, openSUSE en .../cron/tabs/) y cada sesion
 * ve solo la suya: lucas_persona_hides oculta lo que es de otra persona del
 * catalogo, por el campo `layout`.
 *
 * El cebo de los backups va en las tres · antes solo existia en la ruta de
 * Alpine, asi que `crontab -l` no lo encontraba salvo entrando por Alpine.
 *
 * Rutas relativas a la raiz de /var, igual que dpkg_db_seed y apt_tree_seed. */
extern const char canary_crontab_debian[];
extern const char canary_crontab_fedora[];
extern const char canary_crontab_suse[];
/* ── LOS DIRECTORIOS DEL BUNDLE DE openSUSE ───────────────────────────────
 *
 * Su libcrypto trae compilados DOS defaults:
 *
 *     CAfile  /var/lib/ca-certificates/ca-bundle.pem
 *     CApath  /var/lib/ca-certificates/openssl
 *
 * El archivo se sirve como montaje (backends_cacert.c), pero sin los
 * directorios padre la ruta no se puede caminar: `statx` se cae en el
 * componente intermedio y OpenSSL no carga nada.  Medido en la caja: el bundle
 * se leia entero (217769 bytes) y con SSL_CERT_FILE apuntandole daba 200,
 * mientras la carga por defecto fallaba con «unable to get local issuer».
 *
 * No pueden ir en la tabla estatica: `/var` lo sirve ESTE montaje sotfs, con
 * su propia raiz.  Es el mismo error que ya cometi con los crontabs — compila,
 * no se consulta nunca, y el sintoma no se mueve.
 *
 * El directorio del CApath se crea VACIO a proposito: OpenSSL ignora si no
 * encuentra nada ahi, pero necesita poder mirarlo. */
static bool g_ca_dirs_seeded = false;
static void ca_dirs_seed(void)
{
    if (g_ca_dirs_seeded) return;
    g_ca_dirs_seeded = true;
    op_mkdir(&g_var_mount, "/lib",                     0755);  /* puede existir */
    op_mkdir(&g_var_mount, "/lib/ca-certificates",     0755);
    /* ── EL CApath DE openSUSE, POBLADO COMO EN UNA MAQUINA REAL ──────────
     *
     * Este comentario decia: «Aca va VACIO: OpenSSL tolera no encontrar nada,
     * y probado que quitarlo no cambia nada», y listaba «no es este CApath ·
     * sin crearlo el sintoma no se mueve».  Era falso, y la prueba no podia
     * haberlo mostrado: comparaba AUSENTE contra VACIO, que son dos estados
     * rotos de la misma manera.  Un control calibrado contra un estado roto
     * no distingue nada.
     *
     * La libcrypto de openSUSE trae compilado este directorio como CApath por
     * defecto (`strings libcrypto.so.3` → /var/lib/ca-certificates/openssl) y
     * encuentra las autoridades SOLO por aca: un archivo por CA, nombrado por
     * el hash del sujeto, que en una maquina real genera
     * update-ca-certificates.  Vacio, toda verificacion por defecto fallaba:
     *
     *     curl: (60) SSL certificate problem: unable to get local issuer certificate
     *
     * Poblado a mano adentro de la caja, `curl https://example.com` pelado dio
     * 200.  Eso es lo que se hace aca, con los hashes calculados en build por
     * el openssl del host (scripts/gen-ca-hashdir.sh): el arranque solo copia
     * rangos del bundle que ya esta en el binstore — ni un parser X.509 en el
     * orch ni 217 KB mas de datos estaticos. */
    op_mkdir(&g_var_mount, "/lib/ca-certificates/openssl", 0755);
    {
        uint64_t base = 0;
        long bsz = binstore_lookup("ca-certificates.crt", &base);
        int escritos = 0;
        static uint8_t cert[4096], sec[512];
        for (int i = 0; bsz > 0 && i < CA_HASHDIR_N; ++i) {
            uint32_t off = ca_hashdir[i].off, len = ca_hashdir[i].len;
            if (len > sizeof(cert) || (long)(off + len) > bsz) continue;
            /* leer [base+off, base+off+len) del disco, sector por sector */
            uint64_t d = base + off; uint32_t got = 0; int ok = 1;
            while (got < len) {
                uint64_t sn = d / 512u; uint32_t in = (uint32_t)(d % 512u);
                if (virtio_blk_read_sector(sn, sec) != 0) { ok = 0; break; }
                uint32_t ch = 512u - in;
                if (ch > len - got) ch = len - got;
                memcpy(cert + got, sec + in, ch);
                got += ch; d += ch;
            }
            if (!ok) continue;
            char path[64];
            snprintf(path, sizeof(path), "/lib/ca-certificates/openssl/%s", ca_hashdir[i].name);
            void *h = NULL;
            if (op_open(&g_var_mount, path, 0x40 /*O_CREAT*/ | 0x1 /*O_WRONLY*/, 0644, &h) == 0 && h) {
                op_write(&g_var_mount, h, cert, len, 0);
                op_close(&g_var_mount, h);
                ++escritos;
            }
        }
        printf("[ca] /var/lib/ca-certificates/openssl · %d de %d autoridades por hash "
               "(CApath por defecto de openSUSE)\n", escritos, CA_HASHDIR_N);
    }
}

static bool g_cron_spool_seeded = false;
static void cron_spool_seed(void)
{
    if (g_cron_spool_seeded) return;
    g_cron_spool_seeded = true;

    op_mkdir(&g_var_mount, "/spool",               0755);
    op_mkdir(&g_var_mount, "/spool/cron",          0755);
    op_mkdir(&g_var_mount, "/spool/cron/crontabs", 01730);  /* Debian  */
    op_mkdir(&g_var_mount, "/spool/cron/tabs",     01730);  /* openSUSE */

    static const struct { const char *path; const char *data; } files[] = {
        { "/spool/cron/crontabs/root", canary_crontab_debian },
        { "/spool/cron/root",          canary_crontab_fedora },
        { "/spool/cron/tabs/root",     canary_crontab_suse   },
    };
    int ok = 0;
    for (unsigned i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
        void *h = NULL;
        int rc = op_open(&g_var_mount, files[i].path,
                         0x40 /*O_CREAT*/ | 0x1 /*O_WRONLY*/, 0600, &h);
        if (rc == 0 && h) {
            op_write(&g_var_mount, h, files[i].data,
                     strlen(files[i].data), 0);
            op_close(&g_var_mount, h);
            ok++;
        } else {
            printf("[cron] siembra · open %s fallo rc=%d\n", files[i].path, rc);
        }
    }
    printf("[cron] cola de crontabs sembrada · %d de 3 (debian/fedora/suse · "
           "cada sesion ve la suya)\n", ok);
}

vfs_mount_t lucas_sotfs_var_mount(void)
{
    lazy_init();
    g_var_mount.root_id = sotfs_mount_make_root("var");
    g_var_mount.label   = "var";
    printf("[sotfs] mounted /var · root_id=%d\n", g_var_mount.root_id);
    var_root_selftest();
    dpkg_db_seed();
    apt_tree_seed();
    cron_spool_seed();
    ca_dirs_seed();
    /* ── LOS DIRECTORIOS QUE TODO /var TIENE ──────────────────────────────
     * /var/tmp no existia:
     *     root@suse-ci-01:/> cd /var/tmp
     *     bash: cd: /var/tmp: No such file or directory
     * Esta en toda distro (FHS) y es de los primeros lugares donde alguien
     * deja algo, porque sobrevive al reinicio y /tmp no.  op_mkdir tolera que
     * ya exista. */
    op_mkdir(&g_var_mount, "/tmp",   01777);
    op_mkdir(&g_var_mount, "/log",   0755);
    op_mkdir(&g_var_mount, "/cache", 0755);
    op_mkdir(&g_var_mount, "/opt",   0755);
    op_mkdir(&g_var_mount, "/local", 0755);
    op_mkdir(&g_var_mount, "/mail",  01777);

    /* apk-local-install · pre-create /var/cache/apk so apk does not have to
     * mkdir it at runtime (safer than relying on per-session upper mkdir).
     * Paths are relative to the /var root — mirrors the dpkg_db_seed pattern. */
    op_mkdir(&g_var_mount, "/cache",     0755);
    op_mkdir(&g_var_mount, "/cache/apk", 0755);
    printf("[sotfs] /var/cache/apk seeded\n");

    return (vfs_mount_t) {
        .prefix        = "/var",
        .ops           = &sotfs_ops,
        .backend_state = &g_var_mount,
    };
}

/* ── sotFS- → anomaly-ext correlation ─────────────────────────────── */

/* Strong override of the weak stub in graph_curvature.c.
 * Called when a RANSOMWARE (rule_kind=1) or LATERAL (rule_kind=2) rule fires.
 * Sends ANOMALY_EV_CURVATURE to anomaly-ext for audit + correlation.
 * This function lives here (not in graph_curvature.c) so it can use sotKernel IPC headers
 * without polluting sotos-sotfs with autoconf/sotKernel include requirements.
 *
 * CURVATURE-AUTOPROMOTE · pid attributes the alert to the calling sotbox so
 * anomaly-ext can auto-promote it to Tier-2.  pid=0 = "system" (operator
 * / bootstrap commit · no per-sotbox context). */
void sotfs_graph_curvature_anomaly_notify(uint32_t pid, int rule_kind, int severity)
{
    sot_msg_t _m = {0};
    uint64_t _len_cr = 0;
    extern sot_cap_t orch_get_anomaly_ep(void);
    sot_cap_t ep = orch_get_anomaly_ep();
    if (ep == 0) return;

    /* CURVATURE-AUTOPROMOTE · bump the per-sotbox curvature-alert counter when
     * the event is attributed.  Uses the current caller (set by the dispatch
     * layer before each VFS op) and matches the cap_revoke_count pattern. */
    if (pid != 0) {
        lucas_state_t *caller = lucas_get_current_caller();
        if (caller && (uint32_t)caller->synthetic_pid == pid) {
            caller->curvature_alerts++;
        }
    }

    sot_msg_init(&_m, 0);

    sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)pid));          /* pid · 0 = system, >0 = sotbox synthetic_pid */
    sot_msg_set(&_m, 1, (uint64_t)(ANOMALY_EV_CURVATURE));
    sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)rule_kind));
    sot_msg_set(&_m, 3, (uint64_t)((sot_word_t)severity));
    /* REPLY-DRIVEN promote · anomaly returns the tier in MR(0) (no re-entrant
     * sot_Call(orch_ep) · that deadlocks from a captive-orch context). */
    _m.label = ORCH_OP_ANOMALY_EVENT;
    _m.len = 4;
    sot_msg_call(ep, &_m); _len_cr = _m.len;
    {
        int pt = (_len_cr > 0) ? (int)sot_msg_get(&_m, 0) : 0;
        if (pt > 0 && pid >= 1) {
            extern void orch_anomaly_apply_promote(uint32_t pid, int tier);
            orch_anomaly_apply_promote(pid, pt);
        }
    }

    /* SG-FS Phase 2 · additive sotGuard event emit (anomaly-ext IPC above
     * stays as-is).  rule_kind==1 → RANSOMWARE, otherwise → LATERAL.
     * Best-effort: ignore the sotguard_emit return value. */
    {
        static uint64_t sg_graph_curvature_monotonic = 0;
        sotguard_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = pid;
        ev.type = (rule_kind == 1) ? SG_EV_GRAPH_CURVATURE_RANSOM : SG_EV_GRAPH_CURVATURE_LATERAL;
        ev.timestamp = ++sg_graph_curvature_monotonic;
        ev.detail.graph_curvature.rule_kind = (uint32_t)rule_kind;
        ev.detail.graph_curvature.severity = (uint32_t)severity;
        (void)sotguard_emit(&ev);
    }
}

/* ver strip_tmp_prefix_root · la raiz del montaje de /tmp */
int lucas_sotfs_tmp_root(void) { return g_sotfs.root_id; }
