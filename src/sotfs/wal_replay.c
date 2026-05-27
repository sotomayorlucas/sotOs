/* sotOs · sotfs · WAL replay dispatcher · scans v2 records, dispatches
 * by kind to per-subsystem handlers.  PR 5 lands the file-only path
 * (sotfs's own FS kinds).  Non-FS kinds (PROCD_MUT, SENTINEL_EV,
 * SOTNET_PHANTOM, CHECKPOINT) are surfaced via per-subsystem replay
 * IPCs in PR 6 · for now they're SKIPPED in this dispatcher (the
 * file-only handler already steps past them via the
 * `>= SOTFS_WAL_KIND_PROCD_MUT` skip arm landed in PR 2).
 *
 * Boot-time call site: src/lucas/backends_sotfs.c lazy_init() · the
 * old `sotfs_wal_replay()` call site has been swapped for the
 * sotfs_wal_replay_apply() dispatcher so future PRs can extend the
 * dispatch tree without touching the lucas backend.
 */
#include <stdio.h>
#include <sotfs/wal.h>
#include <sotfs/graph.h>

int sotfs_wal_replay_apply(sotfs_graph_t *g) {
    /* PR 5: only file kinds.  PR 6 will add per-subsystem dispatchers
     * (procd / sentinel / sotnet) that consume the non-FS kinds the
     * file-only handler currently skips. */
    int n = sotfs_wal_replay_files(g);
    printf("[sotfs] WAL replay apply · files=%d\n", n);
    return n;
}
