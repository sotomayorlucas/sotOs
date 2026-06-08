/*
 * sotOs · LUCAS · sotFS VFS backend · DPO graph mounted at /tmp.
 *
 * Single shared sotfs_graph_t per orch (all sotBoxes see the same /tmp).
 * Each open file occupies a slot in a fixed-size handle pool.
 *
 * Phase 2 wires the 5 DPO rewrites from sotos-sotfs into the existing
 * LUCAS VFS interface.  No persistence (Phase γ adds the WAL).
 *
 * Hard constraints (§12.6):
 *   - selftest is NOT called here; it lives in sotos-sotfs-test only.
 *   - -Os is applied only to this NEW file, never to existing orch/lucas
 *     files (constraint 2 from Phase 2 spec).
 *   - The graph is a file-scope static · single shared instance for all
 *     sotBoxes (orch is single-threaded).
 */

#include <sottrace/trace.h>
#include <sotfs/graph.h>
#include <sotfs/rewrite.h>
#include <sotfs/graph_curvature.h>
#include <sotfs/wal.h>
#include <sotfs/wal_ipc.h>
#include <sotfs/storage_virtio_blk.h>
#include <lucas/vfs.h>
#include <orch/proto.h>
#include <sotguard/event.h>
#include <lucas/simulated_attacker_py.h>   /* xxd-generated · installs /simulated_attacker.py */
#include <lucas/tcc_runmain_o.h>        /* xxd-generated · installs /runmain.o (tcc -run stub) */
#include "sto_local.h"
#include "state.h"
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>

#define SOTFS_HANDLE_POOL 16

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

/* Forward declaration: lazy_init is defined below lucas_sotfs_install
 * because the two are mutually recursive (lazy_init calls install, install
 * calls lazy_init which returns immediately via g_initialised guard). */
static void lazy_init(void);

/* sotFS-η · expose the graph to graph_curvature.c without coupling the header. */
sotfs_graph_t *backends_sotfs_get_graph(void)
{
    if (!g_initialised) return NULL;
    return &g_sotfs;
}

/* γ · PR 3 · apply caller's pending SOTFS hint to the just-resolved inode.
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

/* sotFS-ζ · canary-installing API · atomic create-or-overwrite.
 *
 * Path semantics: full path under /tmp (root of the sotFS mount).
 * Content is copied into the graph as a single transactional rewrite.
 * Returns 0 on success, negative errno-like on failure.
 *
 * Currently this is two underlying ops (create_file + file_write) +
 * one STO transaction.  sotFS-ζ-Phase-B will make it a single
 * compound DPO rewrite once the rewrite engine supports composite
 * rules.
 */
int lucas_sotfs_install(const char *path, const void *content, size_t len)
{
    lazy_init();   /* ensure g_sotfs.root_id is set */
    if (!path || !*path) return -22; /* EINVAL */

    /* For Phase 1 we assume path is just /<leaf> (no nested dirs).
     * Strip the leading '/'. */
    const char *leaf = (path[0] == '/') ? path + 1 : path;

    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "path=%s", path);
    sto_local_tx_t tx = sto_local_begin("sotfs:install", op_extra);

    /* If a file with this name already exists, unlink first (overwrite). */
    int existing = sotfs_find_edge(&g_sotfs, g_sotfs.root_id, leaf);
    if (existing != 0) {
        sotfs_rewrite_unlink(&g_sotfs, g_sotfs.root_id, leaf);
    }

    int rc = sotfs_rewrite_create_file(&g_sotfs, g_sotfs.root_id, leaf, 0644);
    if (rc <= 0) {
        sto_local_abort(tx);
        return -28; /* ENOSPC */
    }
    int file_id = sotfs_resolve_path(&g_sotfs, path);
    if (file_id == 0) {
        sto_local_abort(tx);
        return -5; /* EIO · should not happen */
    }

    int w = sotfs_file_write(&g_sotfs, file_id, 0,
                              (const uint8_t *)content, (uint32_t)len);
    if (w < 0) {
        sotfs_rewrite_unlink(&g_sotfs, g_sotfs.root_id, leaf);
        sto_local_abort(tx);
        return -28;
    }

    sotfs_wal_log_install((uint64_t)tx, path, content, (uint32_t)len);
    sto_local_commit(tx);
    /* CURVATURE-AUTOPROMOTE · install runs from bootstrap (lazy_init) with no
     * sotbox caller; pass pid=0 for system/operator attribution. */
    sotfs_graph_curvature_on_commit(0, "sotfs:install"); /* sotFS-η hook */
    printf("[install] %s · %zu bytes · inode=%d\n", path, len, file_id);
    return 0;
}

static void lazy_init(void)
{
    if (g_initialised) return;
    sotfs_graph_init(&g_sotfs);
    g_initialised = true;

    printf("[sotfs] graph capacity · inodes=%d edges=%d blocks=%d (%d KiB writable)\n",
           SOTFS_MAX_INODES, SOTFS_MAX_EDGES, SOTFS_MAX_BLOCKS,
           (SOTFS_MAX_BLOCKS * SOTFS_BLOCK_SIZE) / 1024);

    /* sotFS-γ Phase 2d · prefer virtio-blk if the device is ready;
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
    /* PR 5 · top-level WAL replay dispatcher.  Drives the file-only
     * handler today; PR 6 will extend it to dispatch non-FS kinds
     * (procd / anomaly / sotnet) to per-subsystem replays. */
    sotfs_wal_replay_apply(&g_sotfs);   /* replays any records written in a prior boot */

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

    /* sotFS-ζ · install welcome + canary bait files via the new API. */
    const char *welcome = "HOLA from sotFS-α DPO\n";
    lucas_sotfs_install("/welcome", welcome, strlen(welcome));

    /* sotFS-ζ demonstration · install canary credentials + a note.
     * These are anomaly-placed bait files; a Tier 2 sotBox reading
     * them is signaling attack intent. */
    const char *aws_creds =
        "# SOTOS CANARY · FAKE tripwire credentials · NOT real secrets\n"
        "[default]\n"
        "aws_access_key_id = AKIAFAKECANARY0SOTOS\n"
        "aws_secret_access_key = FAKEcanary/sotOsTripwire/notARealSecret00\n"
        "region = us-east-1\n";
    lucas_sotfs_install("/honey-aws-creds", aws_creds, strlen(aws_creds));

    const char *readme =
        "note: SOTOS CANARY · this file + the creds beside it are FAKE bait\n"
        "owner: canary@sotos.invalid\n";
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

    /* sotFS-θ trigger demo · simulate ransomware behavior.
     *
     * The Forman-Ricci formula κ_F(xy) = deg(x)+deg(y)-tri-2 always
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
    sotfs_rewrite_unlink(&g_sotfs, g_sotfs.root_id, "welcome.enc");
    sotfs_rewrite_unlink(&g_sotfs, g_sotfs.root_id, "honey-aws-creds.enc");
    sotfs_rewrite_unlink(&g_sotfs, g_sotfs.root_id, "honey-readme.txt.enc");
    sotfs_rewrite_unlink(&g_sotfs, g_sotfs.root_id, "passwords.txt.enc");

    /* sotFS-η · run initial curvature snapshot now that graph is live.
     * This commit fires with mean_k ≈ 6 while g_last_mean_k ≈ 10,
     * triggering the RANSOMWARE candidate rule (delta ≥ 2.0). */
    sotfs_graph_curvature_recompute_all(&g_sotfs);
    /* CURVATURE-AUTOPROMOTE · boot-time snapshot · pid=0 (system). */
    sotfs_graph_curvature_on_commit(0, "sotfs:init");  /* emit first [graph-curvature] line */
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
typedef struct sotfs_dirent {
    char     name[32];
    uint32_t size;
    uint8_t  kind;   /* 1=file, 2=dir */
    uint8_t  pad[3];
} sotfs_dirent_t;

/* Strip the sotfs VFS mount prefix "/tmp" from an operator path.
 * e.g. "/tmp" -> "/", "/tmp/welcome" -> "/welcome". */
static const char *strip_tmp_prefix(const char *path)
{
    if (!path) return "/";
    if (strncmp(path, "/tmp", 4) == 0) {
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
            char ux[80];
            snprintf(ux, sizeof(ux), "path=%s", fs_path);
            sto_local_tx_t utx = sto_local_begin("sotfs:unlink", ux);
            sotfs_rewrite_unlink(&g_sotfs, parent_id, leaf);
            sotfs_wal_log_unlink((uint64_t)utx, parent_id, leaf);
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
    }

    if (len == 0) return 0; /* truncate-only call (empty file) */

    char ex2[80];
    snprintf(ex2, sizeof(ex2), "off=%u len=%u", off, len);
    sto_local_tx_t tx = sto_local_begin("sotfs:write", ex2);
    int w = sotfs_file_write(&g_sotfs, file_id, off, data, len);
    if (w < 0) { sto_local_abort(tx); return -28; }
    /* Log keyed on PATH (not inode_id) so the file survives simreboot:
     * inode IDs are not stable across WAL replay (demo installs run after
     * replay and shift allocation), so a target_id-keyed write replays to
     * the wrong inode and the edited file comes back empty. */
    sotfs_wal_log_write_path((uint64_t)tx, fs_path, off, data, len);
    sto_local_commit(tx);
    return w;
}

/* ── op_open ──────────────────────────────────────────────────────────── */

static int op_open(void *backend, const char *path, int flags, uint32_t mode,
                   void **out_handle)
{
    (void)backend; (void)mode;
    lazy_init();

    int inode_id = sotfs_resolve_path(&g_sotfs, path);

    if (inode_id == 0) {
        /* Linux O_CREAT is 0x40 (64) on x86_64. */
        if (!(flags & 0x40 /* O_CREAT */)) return -2; /* -ENOENT */

        /* sotFS-ε: Tier 2 isolated-write path · silence create, no graph mutation.
         *
         * γ · F_persistence override: persistence-sensitive paths (crontab,
         * unit files, shell rc, freedesktop autostart) MUST be allowed to
         * create even from a Tier-2 sotbox · the whole point of the lie is
         * that the malware reads back its install intact post-simreboot.
         * sotinit/sotcron then refuse to fire on functor_persistence=1
         * inodes · the bytes persist but nothing executes. */
        {
            lucas_state_t *caller = lucas_get_current_caller();
            bool fpersist_override = (caller != NULL) &&
                (caller->pending_sotfs_hint & SOTFS_HINT_FUNCTOR_PERSISTENCE);
            if (caller && caller->functor && caller->functor->is_isolated &&
                !fpersist_override) {
                printf("[isolated] pid=%d tier=2 · sotfs create_file %s silently dropped (Synth branch)\n",
                       caller->synthetic_pid, path);
                if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                                   (uint32_t)caller->synthetic_pid, path);
                return -13; /* -EACCES · shell will report "Permission denied" */
            }
            if (fpersist_override) {
                printf("[mirror+fpersist] pid=%d tier=2 · %s · F_persistence override · proceeding with create\n",
                       caller ? caller->synthetic_pid : -1, path);
            }
        }

        char parent_path[256];
        const char *leaf;
        if (split_path(path, parent_path, &leaf) != 0) return -22; /* -EINVAL */

        int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
        if (parent_id == 0) {
            /* γ · F_persistence mkdir -p · for persistence-install paths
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
            int cur_parent = sotfs_resolve_path(&g_sotfs, "/");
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

                int existing = sotfs_resolve_path(&g_sotfs, cur);
                if (existing == 0) {
                    /* auto-mkdir this component */
                    char mk_extra[80];
                    snprintf(mk_extra, sizeof(mk_extra), "path=%s", cur);
                    sto_local_tx_t mtx = sto_local_begin("sotfs:mkdir", mk_extra);
                    int mrc = sotfs_rewrite_mkdir(&g_sotfs, cur_parent, seg, 0755);
                    if (mrc <= 0) { sto_local_abort(mtx); return -28; }
                    sotfs_wal_log_mkdir((uint64_t)mtx, cur_parent, seg, 0755);
                    sto_local_commit(mtx);
                    existing = sotfs_resolve_path(&g_sotfs, cur);
                    if (existing == 0) return -5;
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
            return -28; /* -ENOSPC */
        }
        sotfs_wal_log_create_file((uint64_t)tx, parent_id, leaf, mode ? mode : 0644);
        sto_local_commit(tx);
        /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
        {
            lucas_state_t *caller = lucas_get_current_caller();
            uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
            sotfs_graph_curvature_on_commit(cpid, "sotfs:create_file"); /* sotFS-η */
        }

        inode_id = sotfs_resolve_path(&g_sotfs, path);
        if (inode_id == 0) return -5; /* -EIO: shouldn't happen */

        /* γ · PR 3 · stamp F_persistence at create time so an
         * open(O_CREAT|O_WRONLY, ...) install gets flagged on the very
         * first byte (write follows on the same handle). */
        apply_pending_sotfs_hint(inode_id);
    }

    /* Allocate a handle slot. */
    for (int i = 0; i < SOTFS_HANDLE_POOL; ++i) {
        if (!g_handles[i].in_use) {
            g_handles[i].in_use          = true;
            g_handles[i].inode_id        = inode_id;
            g_handles[i].flags           = flags;
            g_handles[i].next_child_edge = 0;
            g_handles[i].path[0]         = '\0';
            if (path) {
                strncpy(g_handles[i].path, path, sizeof(g_handles[i].path) - 1);
                g_handles[i].path[sizeof(g_handles[i].path) - 1] = '\0';
            }
            *out_handle = &g_handles[i];
            /* sottrace · P3 · FS_OPEN with the resolved VFS path. */
            {
                lucas_state_t *caller = lucas_get_current_caller();
                trace_emit_fs(caller ? caller->slot_index : -1,
                              caller ? (uint32_t)caller->synthetic_pid : 0u,
                              SG_EV_FS_OPEN, 0, g_handles[i].path);
            }
            return 0;
        }
    }
    return -24; /* -EMFILE */
}

/* ── op_close ─────────────────────────────────────────────────────────── */

static int op_close(void *backend, void *handle)
{
    (void)backend;
    sotfs_handle_t *h = handle;
    if (h) h->in_use = false;
    return 0;
}

/* ── op_read ──────────────────────────────────────────────────────────── */

static int64_t op_read(void *backend, void *handle, void *buf,
                        size_t count, int64_t cursor)
{
    (void)backend;
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) return -9; /* -EBADF */

    int slot = h->inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -9;
    if (g_sotfs.inodes[slot].kind == SOTFS_KIND_DIR) return -21; /* -EISDIR */

    int rc = sotfs_file_read(&g_sotfs, h->inode_id,
                              (uint32_t)cursor,
                              (uint8_t *)buf, (uint32_t)count);
    if (rc < 0) return (int64_t)rc;
    /* sottrace · P3 · FS_READ once per open (cursor==0), path from the handle. */
    if (cursor == 0) {
        lucas_state_t *rc_caller = lucas_get_current_caller();
        trace_emit_fs(rc_caller ? rc_caller->slot_index : -1,
                      rc_caller ? (uint32_t)rc_caller->synthetic_pid : 0u,
                      SG_EV_FS_READ, (uint64_t)rc, h->path);
    }
    return (int64_t)rc;
}

/* ── op_write ─────────────────────────────────────────────────────────── */

static int64_t op_write(void *backend, void *handle, const void *buf,
                         size_t count, int64_t cursor)
{
    (void)backend;
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) return -9; /* -EBADF */

    int slot = h->inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -9;
    if (g_sotfs.inodes[slot].kind == SOTFS_KIND_DIR) return -21; /* -EISDIR */

    /* sotFS-ε: Tier 2 isolated-write path · silence write, no graph mutation. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        if (caller && caller->functor && caller->functor->is_isolated) {
            printf("[isolated] pid=%d tier=2 · sotfs write inode=%d len=%zu silently dropped (Synth branch)\n",
                   caller->synthetic_pid, h->inode_id, count);
            if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                               (uint32_t)caller->synthetic_pid, "");
            return (int64_t)count;   /* synthetic success · no graph mutation */
        }
    }

    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "inode=%d offset=%ld len=%zu",
             h->inode_id, (long)cursor, count);
    sto_local_tx_t tx = sto_local_begin("sotfs:write", op_extra);
    int rc = sotfs_file_write(&g_sotfs, h->inode_id, (uint32_t)cursor,
                               (const uint8_t *)buf, (uint32_t)count);
    if (rc < 0) {
        sto_local_abort(tx);
        return (int64_t)rc;
    }
    sotfs_wal_log_write((uint64_t)tx, h->inode_id, (uint32_t)cursor, buf, (uint32_t)rc);
    sto_local_commit(tx);
    /* γ · PR 3 · stamp F_persistence at write time too · covers the
     * truncate-then-write install pattern where O_CREAT was never used. */
    apply_pending_sotfs_hint(h->inode_id);
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:write"); /* sotFS-η */
    }

    printf("[sotfs] write inode=%d offset=%ld len=%zu · %d bytes\n",
           h->inode_id, (long)cursor, count, rc);
    /* sottrace · P3 · FS_WRITE once per open (cursor==0), path from the handle. */
    if (cursor == 0) {
        lucas_state_t *fs_caller = lucas_get_current_caller();
        trace_emit_fs(fs_caller ? fs_caller->slot_index : -1,
                      fs_caller ? (uint32_t)fs_caller->synthetic_pid : 0u,
                      SG_EV_FS_WRITE, (uint64_t)rc, h->path);
    }
    return (int64_t)rc;
}

/* ── op_stat ──────────────────────────────────────────────────────────── */

static int op_stat(void *backend, const char *path, struct lx_stat *out)
{
    (void)backend;
    lazy_init();

    int inode_id = sotfs_resolve_path(&g_sotfs, path);
    if (inode_id == 0) return -2; /* -ENOENT */

    int slot = inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -2;

    sotfs_inode_t *ino = &g_sotfs.inodes[slot];
    memset(out, 0, sizeof(*out));

    if (ino->kind == SOTFS_KIND_DIR)
        out->st_mode = LX_S_IFDIR | (ino->mode & 0777);
    else
        out->st_mode = LX_S_IFREG | (ino->mode & 0777);

    out->st_size    = (int64_t)ino->size;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)ino->size + 511) / 512;
    out->st_nlink   = ino->nlink > 0 ? (uint64_t)ino->nlink : 1;
    out->st_ino     = (uint64_t)inode_id;
    out->st_dev     = 2; /* distinct from static backend's dev=1 */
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

    sotfs_inode_t *ino = &g_sotfs.inodes[slot];
    memset(out, 0, sizeof(*out));

    if (ino->kind == SOTFS_KIND_DIR)
        out->st_mode = LX_S_IFDIR | (ino->mode & 0777);
    else
        out->st_mode = LX_S_IFREG | (ino->mode & 0777);

    out->st_size    = (int64_t)ino->size;
    out->st_blksize = 4096;
    out->st_blocks  = ((int64_t)ino->size + 511) / 512;
    out->st_nlink   = ino->nlink > 0 ? (uint64_t)ino->nlink : 1;
    out->st_ino     = (uint64_t)h->inode_id;
    out->st_dev     = 2;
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
    (void)backend; (void)cursor;
    sotfs_handle_t *h = handle;
    if (!h || !h->in_use) return -9; /* -EBADF */

    int slot = h->inode_id - 1;
    if (slot < 0 || slot >= SOTFS_MAX_INODES) return -9;
    if (g_sotfs.inodes[slot].kind != SOTFS_KIND_DIR) return -20; /* -ENOTDIR */

    uint8_t *out   = dirp;
    size_t  written = 0;

    while (h->next_child_edge < (size_t)SOTFS_MAX_EDGES) {
        const sotfs_edge_t *e = &g_sotfs.edges[h->next_child_edge];
        h->next_child_edge++;

        if (e->id == 0) continue;                     /* free slot */
        if (e->parent_id != h->inode_id) continue;    /* not a child */

        int child_slot = e->child_id - 1;
        if (child_slot < 0 || child_slot >= SOTFS_MAX_INODES) continue;

        const char *name     = e->name;
        size_t      name_len = strlen(name) + 1; /* include NUL */
        size_t      reclen   = (offsetof(struct lx_dirent64, d_name)
                                + name_len + 7) & ~(size_t)7;

        if (written + reclen > count) break;

        struct lx_dirent64 *de = (struct lx_dirent64 *)(out + written);
        de->d_ino    = (uint64_t)e->child_id;
        de->d_off    = (int64_t)h->next_child_edge;
        de->d_reclen = (uint16_t)reclen;
        de->d_type   = (g_sotfs.inodes[child_slot].kind == SOTFS_KIND_DIR)
                       ? LX_DT_DIR : LX_DT_REG;
        memcpy(de->d_name, name, name_len);
        written += reclen;
    }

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
int lucas_sotfs_mkdir(const char *path, uint32_t mode)
{
    lazy_init();

    /* sotFS-ε: Tier 2 isolated-write path · silence mkdir, no graph mutation. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        if (caller && caller->functor && caller->functor->is_isolated) {
            printf("[isolated] pid=%d tier=2 · sotfs mkdir %s silently dropped (Synth branch)\n",
                   caller->synthetic_pid, path);
            if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                               (uint32_t)caller->synthetic_pid, path);
            return -13; /* -EACCES */
        }
    }

    char parent_path[256];
    const char *leaf;
    if (split_path(path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    if (parent_id == 0) return -2;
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
    sotfs_wal_log_mkdir((uint64_t)tx, parent_id, leaf, mode ? mode : 0755);
    sto_local_commit(tx);
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:mkdir"); /* sotFS-η */
    }
    printf("[mkdir] %s · inode created\n", path);
    return 0;
}

/* Spec A · unlink a file by path.  WAL-logged by parent_id+name (stable
 * across replay like create_file) so the deletion survives simreboot.
 * Accepts either a raw VFS path (/tmp/...) from the lucas_sys_unlink
 * handler or an already-root-relative path from orch (orch_strip_tmp) ·
 * strip_tmp_prefix is idempotent on a path with no /tmp prefix. */
int lucas_sotfs_unlink(const char *path)
{
    lazy_init();

    /* sotFS-ε: Tier 2 isolated-write path · silence unlink, no graph mutation. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        if (caller && caller->functor && caller->functor->is_isolated) {
            printf("[isolated] pid=%d tier=2 · sotfs unlink %s silently dropped (Synth branch)\n",
                   caller->synthetic_pid, path);
            if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                               (uint32_t)caller->synthetic_pid, path);
            return -13; /* -EACCES */
        }
    }

    if (!path) return -22; /* EINVAL */
    const char *fs_path = strip_tmp_prefix(path);
    char parent_path[256];
    const char *leaf;
    if (split_path(fs_path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    if (parent_id == 0) return -2;
    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "path=%s", fs_path);
    sto_local_tx_t tx = sto_local_begin("sotfs:unlink", op_extra);
    int rc = sotfs_rewrite_unlink(&g_sotfs, parent_id, leaf);
    if (rc != SOTFS_OK) {
        sto_local_abort(tx);
        return -2;
    }
    sotfs_wal_log_unlink((uint64_t)tx, parent_id, leaf);
    sto_local_commit(tx);
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:unlink"); /* sotFS-η */
    }
    printf("[rm] %s · unlinked\n", fs_path);
    return 0;
}

/* Spec A · rmdir a directory by path (used by unlinkat AT_REMOVEDIR in
 * PR 2).  Mirrors lucas_sotfs_unlink: Tier-2 mirror guard, /tmp strip,
 * WAL-log by parent_id+name, graph_curvature hook.  sotfs_rewrite_rmdir returns
 * SOTFS_OK(0) or a negative SOTFS_ERR_* (e.g. NOTEMPTY/NOENT). */
int lucas_sotfs_rmdir(const char *path)
{
    lazy_init();

    /* sotFS-ε: Tier 2 isolated-write path · silence rmdir, no graph mutation. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        if (caller && caller->functor && caller->functor->is_isolated) {
            printf("[isolated] pid=%d tier=2 · sotfs rmdir %s silently dropped (Synth branch)\n",
                   caller->synthetic_pid, path);
            if (caller) trace_emit_isolated_write_drop(caller->slot_index,
                                               (uint32_t)caller->synthetic_pid, path);
            return -13; /* -EACCES */
        }
    }

    if (!path) return -22; /* EINVAL */
    const char *fs_path = strip_tmp_prefix(path);
    char parent_path[256];
    const char *leaf;
    if (split_path(fs_path, parent_path, &leaf) != 0) return -22;
    int parent_id = sotfs_resolve_path(&g_sotfs, parent_path);
    if (parent_id == 0) return -2;
    char op_extra[64];
    snprintf(op_extra, sizeof(op_extra), "path=%s", fs_path);
    sto_local_tx_t tx = sto_local_begin("sotfs:rmdir", op_extra);
    int rc = sotfs_rewrite_rmdir(&g_sotfs, parent_id, leaf);
    if (rc < 0) {
        sto_local_abort(tx);
        return rc;
    }
    sotfs_wal_log_rmdir((uint64_t)tx, parent_id, leaf);
    sto_local_commit(tx);
    /* CURVATURE-AUTOPROMOTE · attribute curvature to calling sotbox. */
    {
        lucas_state_t *caller = lucas_get_current_caller();
        uint32_t cpid = (caller ? (uint32_t)caller->synthetic_pid : 0u);
        sotfs_graph_curvature_on_commit(cpid, "sotfs:rmdir"); /* sotFS-η */
    }
    printf("[rmdir] %s · removed\n", fs_path);
    return 0;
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
};

/* ── public mount-installation entrypoint ────────────────────────────── */

vfs_mount_t lucas_sotfs_mount(void)
{
    /* Eagerly initialise the graph so [sotfs] mounted appears at boot
     * (when vfs_install_defaults runs) rather than on the first /tmp access. */
    lazy_init();

    return (vfs_mount_t) {
        .prefix        = "/tmp",
        .ops           = &sotfs_ops,
        .backend_state = (void *)1, /* non-NULL: "backend present" anomaly */
    };
}

/* ── sotFS-θ → anomaly-ext correlation ─────────────────────────────── */

/* Strong override of the weak stub in graph_curvature.c.
 * Called when a RANSOMWARE (rule_kind=1) or LATERAL (rule_kind=2) rule fires.
 * Sends ANOMALY_EV_CURVATURE to anomaly-ext for audit + correlation.
 * This function lives here (not in graph_curvature.c) so it can use seL4 IPC headers
 * without polluting sotos-sotfs with autoconf/seL4 include requirements.
 *
 * CURVATURE-AUTOPROMOTE · pid attributes the alert to the calling sotbox so
 * anomaly-ext can auto-promote it to Tier-2.  pid=0 = "system" (operator
 * / bootstrap commit · no per-sotbox context). */
void sotfs_graph_curvature_anomaly_notify(uint32_t pid, int rule_kind, int severity)
{
    extern seL4_CPtr orch_get_anomaly_ep(void);
    seL4_CPtr ep = orch_get_anomaly_ep();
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

    seL4_SetMR(0, (seL4_Word)pid);          /* pid · 0 = system, >0 = sotbox synthetic_pid */
    seL4_SetMR(1, ANOMALY_EV_CURVATURE);
    seL4_SetMR(2, (seL4_Word)rule_kind);
    seL4_SetMR(3, (seL4_Word)severity);
    seL4_Call(ep, seL4_MessageInfo_new(ORCH_OP_ANOMALY_EVENT, 0, 0, 4));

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
