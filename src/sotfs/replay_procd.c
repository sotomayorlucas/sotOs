/* sotOs · sotfs · WAL replay-applies for PROCD_MUT records (PR 6).
 *
 * Walks the WAL region scanning for SOTFS_WAL_KIND_PROCD_MUT frames
 * and, when the cross-vspace procd SHM mapping is live in orch's
 * address space (g_procd_shm_base != 0), seqlock-mutates the
 * corresponding proc_t slot fields with last-write-wins semantics.
 *
 * Scope note · PR 6 · the procd WAL WRITER gate (g_wal_attached in
 * procd's address space) stays at 0 from PR 4 because the synchronous
 * SOTFS_OP_WAL_LOG IPC re-enters orch's main loop and deadlocks (see
 * src/procd/main.c:116-119).  Until the async SHM-ring transport lands
 * in a follow-up PR, this scanner finds 0 records to replay.  The
 * code is correct and ready · it just exercises no records today.
 *
 * Separately, the cross-vspace procd_shm_base mapping is also still
 * deferred (root/main.c:564 hard-codes bs.procd_shm_base = 0), so
 * even if records did exist, the mutation step would be a no-op
 * because there's no proc_t table reachable from orch's vspace yet.
 * The handler treats both gates as soft fail-paths so the boot line
 * always prints with a record count.
 *
 * Runs inside orch's address space (the only place with direct
 * sotos-sotfs linkage) · per the PR 6 design "Option B": all replay
 * handlers consume records from orch.
 */
#include <stdio.h>
#include <string.h>
#include <sotfs/wal.h>
#include <sotfs/crc64.h>
#include <sotfs/layout.h>
#include <sotguard/event.h>
#include <procd/proc.h>
#include <procd/shm.h>

/* α · PR 9 · audit-event bridge · weak-stub override lives in
 * src/orch/main.c.  Declared as `extern` so the C front-end accepts
 * the call even though the weak no-op stub is defined in wal.c. */
extern void sotfs_wal_audit_emit(uint16_t kind, uint64_t arg0);

/* g_procd_shm_base lives in orch's procd_client.c · still 0 in PR 6
 * because the SHM cross-vspace mapping is deferred (root/main.c:560-564).
 * Resolved at link time; if 0, we just count records without mutating. */
extern void *g_procd_shm_base;

static proc_t *procd_shm_proc_at(uint32_t slot) {
    if (g_procd_shm_base == NULL) return NULL;
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_procd_shm_base;
    if (slot == 0 || slot >= hdr->table_n) return NULL;
    return (proc_t *)((uint8_t *)g_procd_shm_base + hdr->table_ofs +
                      sizeof(proc_t) * slot);
}

int procd_wal_replay(void) {
    uint64_t off = SOTFS_WAL_OFFSET;
    const uint64_t cap = SOTFS_WAL_OFFSET + SOTFS_WAL_REGION_BYTES;
    uint32_t applied = 0;
    uint32_t scanned = 0;
    uint32_t skipped_torn = 0;
    uint32_t skipped_no_shm = 0;

    while (off + sizeof(sotfs_wal_v2_header_t) <= cap) {
        sotfs_wal_v2_header_t hdr;
        if (sotfs_storage_read(off, &hdr, sizeof(hdr)) < 0) break;
        if (hdr.seq == 0 || hdr.len < sizeof(hdr)) break;
        if (off + hdr.len > cap) break;
        if (hdr.kind != SOTFS_WAL_KIND_PROCD_MUT) { off += hdr.len; continue; }

        scanned++;
        sotfs_wal_payload_procd_mut_t p;
        if (hdr.len - sizeof(hdr) != sizeof(p)) { off += hdr.len; continue; }
        if (sotfs_storage_read(off + sizeof(hdr), &p, sizeof(p)) < 0) {
            off += hdr.len; continue;
        }
        if (sotfs_crc64(&p, sizeof(p)) != hdr.crc64) {
            skipped_torn++;
            sotfs_wal_audit_emit(SOTGUARD_KIND_WAL_TORN_RECORD, hdr.seq);
            off += hdr.len;
            continue;
        }

        proc_t *slot = procd_shm_proc_at(p.slot);
        if (slot == NULL) {
            /* No cross-vspace SHM mapping · record counts as scanned
             * but cannot mutate.  Tracked separately so the boot log
             * surfaces the gate state. */
            skipped_no_shm++;
            off += hdr.len;
            continue;
        }

        /* Last-write-wins seqlock mutation · mirrors PR 4's writer
         * which builds the payload from these same fields. */
        procd_seqlock_begin(slot);
        slot->fake_pid     = p.fake_pid;
        slot->ppid         = p.ppid;
        slot->pgid         = p.pgid;
        slot->sid          = p.sid;
        slot->tier         = (proc_tier_t)p.tier;
        slot->functor_fs   = p.functor_fs;
        slot->functor_net  = p.functor_net;
        slot->functor_proc = p.functor_proc;
        slot->state        = (proc_state_t)p.state;
        slot->pledge_mask  = p.pledge_mask;
        procd_seqlock_end(slot);
        applied++;
        off += hdr.len;
    }

    printf("[procd] WAL replay · %u applied · %u scanned · %u torn · %u no-shm\n",
           applied, scanned, skipped_torn, skipped_no_shm);
    return (int)applied;
}
