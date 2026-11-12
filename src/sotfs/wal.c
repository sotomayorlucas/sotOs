/*
 * sotOs · sotFS- Phase 1 · Write-Ahead Log + storage abstraction.
 *
 * Every DPO rewrite that commits emits a sotfs_wal_record_t serialized
 * to the storage backend.  Phase 1 backend is RAM; Phase 2 is virtio-blk.
 * The record format is stable across phases · once Phase 2 lands,
 * existing logs replay correctly on reboot.
 *
 * Log layout (v2): linear and append-only, inside ONE HALF of the WAL region.
 * Each frame is a 24 B outer header (sotfs_wal_v2_header_t · seq + kind +
 * len + crc64) followed by a payload of `len - sizeof(header)` bytes.
 * The iterator walks forward by hdr.len; EOF is the first slot where
 * hdr.seq == 0 (the zeroed/unwritten anomaly) or hdr.len underflows.
 *
 * ONE HALF, not the whole region, since §10g. The log used to run to the end
 * of the region and then stop accepting records FOREVER, silently, for the
 * life of the image. Compaction re-serialises the RAM graph into the other
 * half and makes it current with an epoch frame written last; g_wal_base and
 * g_wal_limit are the active half, and every scanner in this file has to use
 * them rather than the region constants, or it reads two generations at once.
 * A legacy image (no epoch frame in either half) is treated as one log over
 * the whole region -- which is what it is -- and normalised by the compaction
 * that runs the instant its replay finishes.
 */
#include <sotfs/wal.h>
#include <sotfs/op_log.h>
#include <sotfs/graph.h>
#include <sotfs/rewrite.h>
#include <sotfs/layout.h>
#include <sotfs/crc64.h>
#include <sotguard/event.h>
#include <stdio.h>
#include <string.h>
#include <sotos/string.h>

/*  · PR 9 · v0.26.0 · audit-event bridge.  Defined as a weak no-op
 * stub here so sotos-sotfs links cleanly without orch headers; the
 * real implementation lives in src/orch/main.c where it routes the
 * (kind, arg0) pair into the in-orch anomaly-log ring (the same
 * ring sotShell's `anomaly-log` reads).  Same pattern as
 * sotfs_graph_curvature_anomaly_notify in src/sotfs/graph_curvature.c. */
void sotfs_wal_audit_emit(uint16_t kind, uint64_t arg0) __attribute__((weak));
void sotfs_wal_audit_emit(uint16_t kind, uint64_t arg0)
{
    (void)kind; (void)arg0;  /* default no-op stub */
}

static sotfs_storage_t g_storage;
static uint64_t        g_wal_cursor;   /* write cursor · next record goes here (absolute backend offset) */
/* §10 · the active half, and the generation that made it active. A legacy image
 * (no epoch frame anywhere) is treated as ONE log over the whole region, which
 * is exactly what it is, and is normalised into the half scheme by the
 * compaction that runs right after its first replay. */
static uint64_t        g_wal_base;      /* first byte of the active log        */
static uint64_t        g_wal_limit;     /* one past its last usable byte       */
static uint64_t        g_wal_gen;       /* generation of the active half · 1 = legacy */
static unsigned        g_wal_half;      /* 0 or 1 · meaningless while legacy   */
static int             g_wal_legacy;    /* 1 = whole region, no epoch frame    */
static sotfs_graph_t *wal_graph(void);   /* defined with the registration API */
static sotfs_graph_t  *g_wal_graph;     /* what compaction re-serialises       */
static int             g_compacting;    /* re-entry guard for the append path  */

static uint64_t wal_half_generation(uint64_t base);   /* defined with compaction */
static void     prep_header(sotfs_wal_record_t *r, uint16_t kind, uint64_t tx);

/* POR QUE FALLA UN ATTACH, contado por razon.
 *
 * El replay reporta "failed N" y ese N va de ~5% a ~55% de los registros
 * segun el arranque. Todos salian como -28 con el comentario "out of mapping
 * slots", que es UNA de las cinco causas posibles dicha como si fueran todas.
 * Dos de las cinco son el guard nunca-alias, que es reciente (§10g), asi que
 * saber cual domina decide si el problema es el guard o el log. */
static uint32_t g_attach_why[6];
static uint32_t g_alias_named;
static int      wal_try_compact(const char *why);
/* LOS INODOS DE UNA SESION DE ATACANTE NO SE COMPACTAN.  Son de vida de sesion: se cosechan al desconectar, y sus
 * operaciones ya no se escriben al WAL (backends_sotfs.c).  Pero la compactacion re-serializa el grafo ENTERO, y un
 * inodo de sesion vivo en ese momento volvia en el arranque siguiente SIN dueño (la tabla de dueños esta en memoria):
 * como BASE, visible para todos.  Medido: `/tmp/.bb` y `/root/.ash_history.15955.new` de una sesion de pentest
 * aparecian en una VM recien arrancada, antes de que nadie entrara.  La tabla es de lucAs (sotfs_session.c); aca se
 * la consulta por un simbolo debil para que sotfs no dependa de lucAs (los tests de host no la enlazan). */
extern uint32_t lucas_sotfs_session_owner(int inode_id) __attribute__((weak));
static int wal_inode_is_session(int id) { return lucas_sotfs_session_owner && lucas_sotfs_session_owner(id) != 0; }
static uint64_t        g_wal_seq = 1;  /* v2 outer header seq counter · 0 reserved as end-of-log anomaly */
static int             g_initialised;

/* PR 8 · CHECKPOINT throttling.  Every SOTFS_WAL_CHECKPOINT_INTERVAL
 * records (any kind, including CHECKPOINT itself), the shared append
 * paths emit a periodic CHECKPOINT record so operators can locate
 * epoch boundaries in the WAL hex dump.  The in_checkpoint flag
 * prevents recursion if sotfs_wal_log_checkpoint re-enters the
 * payload writer that triggered it. */
#define SOTFS_WAL_CHECKPOINT_INTERVAL 4096u
static uint32_t g_records_since_checkpoint = 0;
static int      g_in_checkpoint = 0;

static void wal_maybe_checkpoint(void) {
    if (g_in_checkpoint) return;
    g_records_since_checkpoint++;
    if (g_records_since_checkpoint < SOTFS_WAL_CHECKPOINT_INTERVAL) return;
    g_records_since_checkpoint = 0;
    sotfs_wal_payload_checkpoint_t ck;
    memset(&ck, 0, sizeof(ck));
    ck.epoch_seq        = g_wal_seq;
    ck.simreboot_count  = 0;     /* periodic · not simreboot-driven */
    ck.shutdown_reason  = 0;
    ck.total_records    = g_wal_seq;
    g_in_checkpoint = 1;
    sotfs_wal_log_checkpoint(&ck);
    g_in_checkpoint = 0;
}

/* EXHAUSTION IS PERMANENT, SO ANNOUNCING IT PER-APPEND DROWNS THE LOG.
 *
 * Both append paths printed a line and emitted an audit event on EVERY rejected
 * append. Since the WAL never wraps and never compacts, the first rejection is
 * the last state it will ever be in, so those two grow without bound against a
 * condition that does not change.
 *
 * Measured, and it destroyed the evidence: 33 of the 112 lines in a smoke run's
 * serial log were this one line, and `just smoke` pipes the suite through
 * `tail -5` -- so the recipe's five surviving lines were five copies of it and
 * none of the suite's results. A log that drowns its own failure report is worse
 * than one that says nothing.
 *
 * Announce once, count the rest, report the total where a total belongs (the
 * flush). The audit event fires once too: the anomaly ring is bounded, so
 * thousands of identical events push the real ones out. */
static uint32_t g_full_drops     = 0;
/* Hueco de ordenamiento BLKMAP-vs-bytes. Declarados ACA y no al lado de
 * sotfs_wal_log_blkmap, que es donde se cuentan, porque sotfs_wal_flush --que
 * es quien los reporta-- esta ANTES en el archivo. El comentario largo que
 * explica que miden esta en el emisor. */
static uint32_t g_blkmap_named   = 0;   /* bloques nombrados por un BLKMAP */
/* BLKMAPs que el replay salteo porque su nombre ya no existe y sus bloques ya
 * tienen dueno · o sea que un rename posterior los dejo obsoletos. Contarlos
 * como fallas era lo que inflaba "failed N". */
static uint32_t g_blkmap_superseded = 0;
static uint32_t g_blkmap_pending = 0;   /* ...que al journalar seguian sucios */
static int      g_full_announced = 0;

static void wal_note_full(uint64_t cursor, uint32_t len, uint64_t cap, uint32_t kind) {
    g_full_drops++;
    if (g_full_announced) return;
    g_full_announced = 1;
    printf("[wal] capacity exhausted · offset=%lu len=%u cap=%lu kind=0x%x\n",
           (unsigned long)cursor, len, (unsigned long)cap, kind);
    /* Spell out what the operator cannot infer from "exhausted": that it does
     * not recover, and that the guest is unaffected so nothing else will look
     * wrong until the next boot. See docs/known-gaps.md §10g. */
    /* This used to say "no wrap and no compaction, so this does not recover on
     * its own". Since §10g there IS compaction, and the append path tries it
     * before giving up -- so reaching here means compaction ran and did not
     * free space, or could not run at all. Naming which is the difference
     * between a message that helps and one that describes a version of the
     * system that no longer exists. */
    printf("[wal] PERSISTENCE OFF · compaction was tried and did not free space "
           "(%s). Nothing from here on survives a reboot, and the guest sees a "
           "perfectly normal filesystem meanwhile. Further drops are silent; "
           "the total is reported at flush.\n",
           wal_graph() == NULL ? "no graph registered · sotfs_wal_set_graph was "
                                 "never called"
                               : "the compacted graph does not fit in one half");
    /* α · PR 9 · audit event · operator triages WAL exhaustion from
     * anomaly-log.  arg0 = the cursor, so the operator sees the wrap point. */
    sotfs_wal_audit_emit(SOTGUARD_KIND_WAL_FULL_DROP, cursor);
}

/* Public getter · PR 3-4 writer hooks use this rather than the file-static. */
uint64_t sotfs_wal_cursor(void) { return g_wal_cursor; }
/* Donde empieza el log vigente (la mitad activa, o la region entera en el formato legado).  Con sotfs_wal_cursor()
 * delimita lo que hay que leer: lo que esta despues del cursor es de una generacion anterior. */
uint64_t sotfs_wal_active_base(void) { return g_wal_base; }
/* libsot · the WAL record sequence counter (== total records appended + 1) ·
 * read by `sotctl wal` for the deception-timeline status. */
uint64_t sotfs_wal_seq(void) { return g_wal_seq; }

/* PR 6 · raw storage read helper · exposed so per-subsystem replay
 * scanners (replay_procd.c / replay_anomaly.c / replay_sotnet.c) can
 * walk the WAL region without each duplicating the storage-vtable
 * indirection.  Returns 0 on success, negative on backend error /
 * pre-init.  -22 = EINVAL (not initialised / null ops); -19 = ENODEV
 * (no read_block in vtable).  read_block returns the byte count or
 * negative on IO error · we collapse the success case to 0 to match
 * the simpler "either it all worked or it didn't" contract the
 * replays need. */
int sotfs_storage_read(uint64_t off, void *buf, uint32_t len) {
    if (!g_initialised || buf == NULL || len == 0) return -22;
    if (g_storage.ops == NULL || g_storage.ops->read_block == NULL) return -19;
    int rc = g_storage.ops->read_block(g_storage.backend_state, off, buf, len);
    if (rc < 0) return rc;
    if ((uint32_t)rc != len) return -5; /* EIO · short read */
    return 0;
}

static uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

void sotfs_wal_init(sotfs_storage_t *storage) {
    g_storage    = *storage;

    g_wal_seq    = 1;
    g_initialised = 1;

    /* WHICH HALF IS CURRENT.
     *
     * Each half either starts with an epoch frame -- written last by compaction,
     * so its presence means "this half is complete" -- or it does not. A legacy
     * image has neither, and is treated as ONE log over the whole region, which
     * is exactly what it is; the compaction that runs right after its first
     * replay normalises it. A half whose epoch frame is torn reads as generation
     * 0 and loses, which is the point of writing that frame last. */
    const uint64_t g0 = wal_half_generation(SOTFS_WAL_HALF_OFFSET(0));
    const uint64_t g1 = wal_half_generation(SOTFS_WAL_HALF_OFFSET(1));
    if (g0 <= 1 && g1 <= 1) {
        g_wal_legacy = 1; g_wal_half = 0; g_wal_gen = 1;
        g_wal_base   = SOTFS_WAL_OFFSET;
        g_wal_limit  = (uint64_t)SOTFS_WAL_OFFSET + SOTFS_WAL_REGION_BYTES;
    } else {
        g_wal_legacy = 0;
        g_wal_half   = (g1 > g0) ? 1u : 0u;
        g_wal_gen    = (g1 > g0) ? g1 : g0;
        g_wal_base   = SOTFS_WAL_HALF_OFFSET(g_wal_half);
        g_wal_limit  = g_wal_base + SOTFS_WAL_HALF_BYTES;
    }
    g_wal_cursor = g_wal_base;
    printf("[wal] init · backend capacity=%lu bytes · active=%s half=%u gen=%lu "
           "base=%lu limit=%lu\n",
           (unsigned long)g_storage.ops->capacity_bytes(g_storage.backend_state),
           g_wal_legacy ? "legacy" : "compacted", g_wal_half,
           (unsigned long)g_wal_gen,
           (unsigned long)g_wal_base, (unsigned long)g_wal_limit);
}

/* TEST INSTRUMENT · halt between a WAL frame's two writes.
 *
 * Needed for the same reason the ACK-drop instrument is (see src/CMakeLists.txt,
 * "a loopback QEMU link never loses a packet"): the window between the payload
 * write and the header write is ONE virtio round-trip, microseconds wide, and a
 * kill -9 at a random instant cannot find it. Measured -- three cuts across ~180
 * files each hit it zero times, so the crash gate passed identically against
 * BOTH frame orders and demonstrated nothing about either.
 *
 * Halting here leaves exactly the state a real tear leaves: with the current
 * order, a payload with no header (the frame is absent, replay stops clean);
 * with the old order, a header with no payload (a record claiming something
 * that never happened). That difference IS the fix, and this is what makes it
 * observable.
 *
 * Compiled out entirely unless the flag is set, and the flag makes the build
 * announce itself as not deployable. */
#ifdef SOTOS_WAL_TEAR_NTH
/* SINGLE-SHOT PER IMAGE · armed only when the WAL was EMPTY at mount.
 *
 * Without this the instrument cannot measure the thing it exists to measure.
 * The gate cuts, then reboots the SAME image, and the reboot re-runs the same
 * workload -- so it reaches seq=N again and halts again. Measured: with the
 * current frame order the reboot's replay stops clean at seq=5 and leaves the
 * cursor ON frame 6's slot, so the re-appended frame 6 re-triggers the tear and
 * the box never finishes booting. With the OLD order the header survived, the
 * cursor moved PAST it and g_wal_seq advanced to 7, so the tear did NOT re-fire
 * and that boot ran to completion.
 *
 * That asymmetry is an artifact of the instrument, not of the defect, and it
 * pointed the wrong way: the DEFECTIVE order looked like the healthy one.
 * Arming only on an empty WAL makes the first boot the only boot that can cut,
 * so both orders reboot to completion and the ONLY surviving difference is
 * whether the replay reports a torn record -- which is the actual assertion. */
static int g_tear_armed = 0;
#endif

static void wal_tear_point(uint64_t seq)
{
#ifdef SOTOS_WAL_TEAR_NTH
    if (g_tear_armed && seq == (uint64_t)(SOTOS_WAL_TEAR_NTH)) {
        printf("[wal] TEST TEAR · halting between the two writes of frame seq=%lu\n",
               (unsigned long)seq);
        /* Spin rather than exit, and rather than `cli; hlt`.
         *
         * An orderly exit would flush, and the torn state would never reach the
         * disk -- which is the whole point. `cli; hlt` is privileged and would
         * fault out of a sotKernel userspace task, killing the box for a different
         * reason than the one under test. Spinning stops all further writes and
         * lets the gate kill QEMU on the marker above, which is the state a real
         * power cut leaves. */
        for (;;) { __asm__ volatile("pause" ::: "memory"); }
    }
#else
    (void)seq;
#endif
}

/* --------------------------------------------------------------------------
 * §10 · COMPACTION.
 *
 * The WAL is a history and the graph is what that history means. Once the graph
 * is in RAM the history is redundant: a few dozen records re-create it exactly.
 * That is the idea -- compaction is not garbage collection, it is re-serialising
 * the meaning and throwing the derivation away.
 *
 * Crash safety comes from writing into the INACTIVE half and making it current
 * with a single frame at its start, written LAST. The epoch slot is ZEROED
 * first, so a crash anywhere in between leaves that half headerless (generation
 * 0), the previous half stays current, and the outcome is a consistent older
 * graph rather than a mixture of two.
 * -------------------------------------------------------------------------- */
#define WAL_EPOCH_FRAME_BYTES (sizeof(sotfs_wal_v2_header_t) + sizeof(sotfs_wal_payload_epoch_t))

/* 0 = no usable log here · 1 = legacy records (no epoch frame) · >=2 = compacted. */
static uint64_t wal_half_generation(uint64_t base)
{
    sotfs_wal_v2_header_t hdr;
    if (g_storage.ops->read_block(g_storage.backend_state, base, &hdr, sizeof(hdr)) < 0)
        return 0;
    if (hdr.seq == 0 || hdr.len < sizeof(hdr)) return 0;
    if (hdr.kind != (uint32_t)SOTFS_WAL_KIND_EPOCH) return 1;   /* legacy content */
    if (hdr.len - sizeof(hdr) != sizeof(sotfs_wal_payload_epoch_t)) return 1;
    sotfs_wal_payload_epoch_t ep;
    if (g_storage.ops->read_block(g_storage.backend_state, base + sizeof(hdr),
                                  &ep, sizeof(ep)) < 0) return 0;
    if (sotfs_crc64(&ep, sizeof(ep)) != hdr.crc64) return 0;   /* torn epoch */
    return ep.generation >= 2 ? ep.generation : 2;
}

/* Absolute path of an inode, by walking edges up to the root. 0 on failure
 * (unreachable inode, or a path longer than a record name field). */
static int wal_path_of(const sotfs_graph_t *g, int id, char *out, size_t n)
{
    const char *parts[32];
    int nparts = 0, cur = id;
    while (cur != g->root_id && nparts < 32) {
        int e, found = 0;
        for (e = 0; e < SOTFS_MAX_EDGES; ++e) {
            if (g->edges[e].id == 0) continue;
            if (g->edges[e].child_id != cur) continue;
            parts[nparts++] = g->edges[e].name;
            cur = g->edges[e].parent_id;
            found = 1;
            break;
        }
        if (!found) return 0;      /* orphan · nothing to serialise */
    }
    if (cur != g->root_id) return 0;
    size_t o = 0;
    int i;
    for (i = nparts - 1; i >= 0; --i) {
        size_t l = strnlen(parts[i], SOTFS_MAX_NAME);
        if (o + 1 + l + 1 > n) return 0;
        out[o++] = 0x2F;                       /* '/' */
        memcpy(out + o, parts[i], l);
        o += l;
    }
    if (o == 0) { if (n < 2) return 0; out[o++] = 0x2F; }
    out[o] = 0;
    return 1;
}

/* One frame at the cursor, payload first and header last · the same discipline
 * as the two public append routes, kept local so compaction does not go back
 * through their cap checks (it manages its own). */
static int wal_raw_frame(uint32_t kind, const void *pl, uint32_t len)
{
    if (g_wal_cursor + sizeof(sotfs_wal_v2_header_t) + len > g_wal_limit) return -28;
    sotfs_wal_v2_header_t hdr;
    hdr.seq   = g_wal_seq;
    hdr.kind  = kind;
    hdr.len   = (uint32_t)(sizeof(hdr) + len);
    hdr.crc64 = sotfs_crc64(pl, len);
    if (g_storage.ops->write_block(g_storage.backend_state,
                                   g_wal_cursor + sizeof(hdr), pl, len) < 0) return -5;
    if (g_storage.ops->write_block(g_storage.backend_state,
                                   g_wal_cursor, &hdr, sizeof(hdr)) < 0) return -5;
    g_wal_cursor += hdr.len;
    g_wal_seq++;
    return 0;
}

/* CARRY THE NON-FS HISTORY FORWARD.
 *
 * Compaction re-serialises the FILE GRAPH, and for filesystem records that is
 * exactly right: the graph is what the history means. The other kinds are not
 * derivable from anything -- anomaly events, synth-net events, procd mutations
 * are HISTORY, and `sotctl replay-export` walks these very frames to produce the
 * attacker timeline. Measured, one full battery writes 242 anomaly_ev records.
 * Dropping them at every compaction would silently destroy the forensic record
 * of a deception OS, which is a worse defect than the one compaction fixes.
 *
 * They are carried verbatim, newest-first-fit: the tail that fits in HALF the
 * new half's remaining space, so history can never crowd out the writes the
 * region exists for. What did not fit is reported as a number, not dropped in
 * silence.
 *
 * `safe_limit` exists for the legacy normalisation only. A legacy log spans the
 * whole region including the half being written INTO, and reading frames out of
 * an area that is being overwritten reads garbage. So the scan stops where the
 * target half begins, and says how many frames that put out of reach. */
/* LA CONFIGURACION PERSISTENTE NO COMPITE POR EL PRESUPUESTO.  Un registro CONFIG lleva el estado entero, asi que basta con los ULTIMOS: se llevan siempre, aparte del
 * presupuesto de la historia.  Si compitieran con los demas (eventos de anomalia, mutaciones de procd, que son muchos mas), una persona fijada hace dias podria quedar
 * entre lo que "no entro" y el siguiente reinicio volveria a la de fabrica sin avisar. */
#define WAL_CONFIG_KEEP 4u
#ifndef MUT_CONFIG_BUDGETED
#define WAL_IS_NOT_CONFIG(k) ((k) != (uint32_t)SOTFS_WAL_KIND_CONFIG)
#else
#define WAL_IS_NOT_CONFIG(k) 1          /* MUTANTE: la configuracion compite con la historia por el presupuesto, como los demas registros no-FS */
#endif
static uint32_t wal_carry_config(uint64_t old_base, uint64_t safe_limit)
{
    uint8_t buf[sizeof(sotfs_wal_payload_config_t)];
    uint32_t total = 0, seen = 0, carried = 0;
    uint64_t off;
    for (off = old_base; off + sizeof(sotfs_wal_v2_header_t) <= safe_limit; ) {
        sotfs_wal_v2_header_t h;
        if (g_storage.ops->read_block(g_storage.backend_state, off, &h, sizeof(h)) < 0) break;
        if (h.seq == 0 || h.len < sizeof(h) || off + h.len > safe_limit) break;
        if (h.kind == (uint32_t)SOTFS_WAL_KIND_CONFIG && h.len - sizeof(h) == sizeof(buf)) total++;
        off += h.len;
    }
    const uint32_t skip = total > WAL_CONFIG_KEEP ? total - WAL_CONFIG_KEEP : 0;
    for (off = old_base; off + sizeof(sotfs_wal_v2_header_t) <= safe_limit; ) {
        sotfs_wal_v2_header_t h;
        if (g_storage.ops->read_block(g_storage.backend_state, off, &h, sizeof(h)) < 0) break;
        if (h.seq == 0 || h.len < sizeof(h) || off + h.len > safe_limit) break;
        if (h.kind == (uint32_t)SOTFS_WAL_KIND_CONFIG && h.len - sizeof(h) == sizeof(buf) && seen++ >= skip &&
            g_storage.ops->read_block(g_storage.backend_state, off + sizeof(h), buf, sizeof(buf)) >= 0 &&
            sotfs_crc64(buf, sizeof(buf)) == h.crc64 && wal_raw_frame(h.kind, buf, sizeof(buf)) == 0)
            carried++;
        off += h.len;
    }
    return carried;
}

static void wal_carry_nonfs(uint64_t old_base, uint64_t safe_limit,
                            uint32_t *out_carried, uint32_t *out_dropped)
{
    uint8_t buf[sizeof(sotfs_wal_record_t)];
    uint32_t carried = 0, dropped = 0;
    uint64_t budget = (g_wal_limit - g_wal_cursor) / 2u;

    /* Pass 1 · total bytes of carryable frames, so pass 2 can start late enough
     * that what survives is the NEWEST tail rather than the oldest head. */
    uint64_t total = 0, off;
    for (off = old_base; off + sizeof(sotfs_wal_v2_header_t) <= safe_limit; ) {
        sotfs_wal_v2_header_t h;
        if (g_storage.ops->read_block(g_storage.backend_state, off, &h, sizeof(h)) < 0) break;
        if (h.seq == 0 || h.len < sizeof(h) || off + h.len > safe_limit) break;
        if (h.kind >= (uint32_t)SOTFS_WAL_KIND_PROCD_MUT &&
            h.kind != (uint32_t)SOTFS_WAL_KIND_EPOCH &&
            WAL_IS_NOT_CONFIG(h.kind) &&      /* la configuracion se conserva aparte, SIEMPRE (wal_carry_config) */
            h.kind != (uint32_t)SOTFS_WAL_KIND_CHECKPOINT)
            total += h.len;
        off += h.len;
    }

    uint64_t skip = (total > budget) ? (total - budget) : 0;
    uint64_t seen = 0;
    for (off = old_base; off + sizeof(sotfs_wal_v2_header_t) <= safe_limit; ) {
        sotfs_wal_v2_header_t h;
        if (g_storage.ops->read_block(g_storage.backend_state, off, &h, sizeof(h)) < 0) break;
        if (h.seq == 0 || h.len < sizeof(h) || off + h.len > safe_limit) break;
        const uint32_t plen = h.len - (uint32_t)sizeof(h);
        if (h.kind >= (uint32_t)SOTFS_WAL_KIND_PROCD_MUT &&
            h.kind != (uint32_t)SOTFS_WAL_KIND_EPOCH &&
            WAL_IS_NOT_CONFIG(h.kind) &&
            h.kind != (uint32_t)SOTFS_WAL_KIND_CHECKPOINT &&
            plen <= sizeof(buf)) {
            seen += h.len;
            if (seen <= skip) {
                dropped++;
            } else if (g_storage.ops->read_block(g_storage.backend_state,
                                                 off + sizeof(h), buf, plen) >= 0) {
                if (wal_raw_frame(h.kind, buf, plen) == 0) carried++;
                else dropped++;
            } else {
                dropped++;
            }
        }
        off += h.len;
    }
#ifndef MUT_CONFIG_BUDGETED
    carried += wal_carry_config(old_base, safe_limit);
#endif
    *out_carried = carried;
    *out_dropped = dropped;
}

int sotfs_wal_compact(void)
{
    if (!g_initialised || wal_graph() == NULL) return -22;
    if (g_compacting) return -11;
    g_compacting = 1;

    const sotfs_graph_t *g = wal_graph();
    const unsigned other   = g_wal_legacy ? 1u : (g_wal_half ^ 1u);
    const uint64_t  nbase  = SOTFS_WAL_HALF_OFFSET(other);
    const uint64_t  nlimit = nbase + SOTFS_WAL_HALF_BYTES;

    const uint64_t o_base = g_wal_base, o_limit = g_wal_limit, o_cur = g_wal_cursor;
    const unsigned o_half = g_wal_half; const int o_legacy = g_wal_legacy;

    /* ZERO THE EPOCH SLOT FIRST. A crash from here to the epoch write leaves
     * this half headerless, so the OTHER half stays current and the result is a
     * consistent older graph -- never a mixture. Without this the stale frame
     * sitting at nbase would still read as a valid log. */
    {
        sotfs_wal_v2_header_t z;
        memset(&z, 0, sizeof(z));
        if (g_storage.ops->write_block(g_storage.backend_state, nbase, &z, sizeof(z)) < 0) {
            g_compacting = 0; return -5;
        }
    }
    /* Y EL RESTO DE LA MITAD.  Esta mitad tiene el log de hace DOS compactaciones, frames con seq y CRC validos.  Lo nuevo
     * se escribe desde el principio y deja esa cola detras del cursor; como los registros del grafo miden todos lo mismo,
     * el primer frame viejo queda alineado justo donde termina el nuevo y el replay lo aplicaba: un unlink o un create de
     * otra epoca sobre el arbol vigente (tests/host: sotfs_wal_compact_unit, 2471 registros en vez de ~20).  El replay
     * tambien corta donde el seq deja de crecer, para las imagenes que ya tienen esa cola. */
    {
        static const uint8_t zero[4096];
        for (uint64_t o = nbase + sizeof(sotfs_wal_v2_header_t); o < nlimit; o += sizeof(zero)) {
            const uint64_t n = nlimit - o < sizeof(zero) ? nlimit - o : sizeof(zero);
            if (g_storage.ops->write_block(g_storage.backend_state, o, zero, (uint32_t)n) < 0) {
                g_compacting = 0; return -5;
            }
        }
    }

    g_wal_base = nbase; g_wal_limit = nlimit;
    g_wal_cursor = nbase + WAL_EPOCH_FRAME_BYTES;   /* epoch frame goes at nbase, last */

    uint32_t recs = 0, inodes = 0, skipped_session = 0;
    char path[SOTFS_WAL_NAME_BYTES];
    int rc = 0, i, b;

    /* Directories first, so an empty one survives on a record of its own. */
    for (i = 0; i < SOTFS_MAX_INODES && rc == 0; ++i) {
        const sotfs_inode_t *in = &g->inodes[i];
        if (in->id == 0 || in->kind != SOTFS_KIND_DIR || in->id == g->root_id) continue;
        if (wal_inode_is_session(in->id)) { skipped_session++; continue; }
        if (!wal_path_of(g, in->id, path, sizeof(path))) continue;
        sotfs_wal_record_t r;
        prep_header(&r, SOTFS_WAL_KIND_MKDIRP, 0);
        sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
        r.mode = in->mode;
        r.blob_len = 0;
        rc = wal_raw_frame(SOTFS_WAL_KIND_MKDIRP, &r, sizeof(r));
        if (rc == 0) { recs++; inodes++; }
    }

    /* Files, as BLKMAPs. That kind is self-sufficient -- it creates its own path
     * -- so a file with no blocks still comes back, from a record with zero
     * entries. Which is why compaction needs no create_file record at all. */
    for (i = 0; i < SOTFS_MAX_INODES && rc == 0; ++i) {
        const sotfs_inode_t *in = &g->inodes[i];
        if (in->id == 0 || in->kind != SOTFS_KIND_FILE) continue;
        if (wal_inode_is_session(in->id)) { skipped_session++; continue; }
        if (!wal_path_of(g, in->id, path, sizeof(path))) continue;
        sotfs_wal_blkmap_ent_t ents[SOTFS_WAL_BLKMAP_PER_REC];
        uint32_t n = 0;
        inodes++;
        for (b = 0; b < SOTFS_MAX_BLOCKS && rc == 0; ++b) {
            const sotfs_block_t *bl = &g->blocks[b];
            if (bl->id == 0 || bl->file_id != in->id || bl->disk_blk == 0) continue;
            ents[n].offset = bl->offset; ents[n].length = bl->length;
            ents[n].disk_blk = bl->disk_blk;
            if (++n == SOTFS_WAL_BLKMAP_PER_REC) {
                sotfs_wal_record_t r;
                prep_header(&r, SOTFS_WAL_KIND_BLKMAP, 0);
                sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
                r.blob_len = n * (uint32_t)sizeof(ents[0]);
                memcpy(r.blob, ents, r.blob_len);
                rc = wal_raw_frame(SOTFS_WAL_KIND_BLKMAP, &r, sizeof(r));
                if (rc == 0) recs++;
                n = 0;
            }
        }
        if (rc == 0) {   /* always emit the tail, even empty · it creates the file */
            sotfs_wal_record_t r;
            prep_header(&r, SOTFS_WAL_KIND_BLKMAP, 0);
            sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
            r.blob_len = n * (uint32_t)sizeof(ents[0]);
            if (n) memcpy(r.blob, ents, r.blob_len);
            rc = wal_raw_frame(SOTFS_WAL_KIND_BLKMAP, &r, sizeof(r));
            if (rc == 0) recs++;
        }
    }

    /* Hard links · the passes above name each inode through the FIRST edge that
     * points at it (wal_path_of takes the first match), so any further edge onto
     * the same inode is a second name that would otherwise be lost.  Emit those
     * as path-keyed LINK records, after every file exists, which also keeps
     * nlink right after a replay. */
    for (i = 0; i < SOTFS_MAX_EDGES && rc == 0; ++i) {
        const sotfs_edge_t *e = &g->edges[i];
        if (e->id == 0 || e->child_id <= 0 || e->child_id > SOTFS_MAX_INODES) continue;
        if (g->inodes[e->child_id - 1].kind != SOTFS_KIND_FILE) continue;
        if (wal_inode_is_session(e->child_id)) continue;
        int first = -1, j;
        for (j = 0; j < SOTFS_MAX_EDGES; ++j)
            if (g->edges[j].id != 0 && g->edges[j].child_id == e->child_id) { first = j; break; }
        if (first == i || first < 0) continue;

        char canonical[SOTFS_WAL_NAME_BYTES], parent_path[SOTFS_WAL_NAME_BYTES];
        char linkpath[SOTFS_WAL_NAME_BYTES];
        if (!wal_path_of(g, e->child_id, canonical, sizeof(canonical))) continue;
        if (e->parent_id == g->root_id) {
            parent_path[0] = '\0';
        } else if (!wal_path_of(g, e->parent_id, parent_path, sizeof(parent_path))) {
            continue;
        }
        size_t pl = strnlen(parent_path, sizeof(parent_path));
        size_t nl = strnlen(e->name, SOTFS_MAX_NAME);
        if (pl + 1 + nl >= sizeof(linkpath)) continue;
        memcpy(linkpath, parent_path, pl);
        linkpath[pl] = '/';
        memcpy(linkpath + pl + 1, e->name, nl);
        linkpath[pl + 1 + nl] = '\0';

        sotfs_wal_record_t r;
        prep_header(&r, SOTFS_WAL_KIND_LINK, 0);
        r.parent_id = SOTFS_WAL_PARENT_BY_PATH;
        sotos_strlcpy(r.name,  linkpath,  SOTFS_WAL_NAME_BYTES);
        sotos_strlcpy(r.name2, canonical, SOTFS_WAL_NAME_BYTES);
        rc = wal_raw_frame(SOTFS_WAL_KIND_LINK, &r, sizeof(r));
        if (rc == 0) recs++;
    }

    if (rc != 0) {
        printf("[wal] COMPACTION ABORTED rc=%d after %u record(s) · the previous "
               "half is untouched and still current\n", rc, recs);
        g_wal_base = o_base; g_wal_limit = o_limit; g_wal_cursor = o_cur;
        g_wal_half = o_half; g_wal_legacy = o_legacy;
        g_compacting = 0;
        return rc;
    }

    /* The non-FS history rides along · see wal_carry_nonfs for why it must. */
    uint32_t carried = 0, cdropped = 0;
    {
        const uint64_t safe = (o_base < nbase && o_limit > nbase) ? nbase : o_limit;
        /* hasta el cursor: lo que sigue es de una generacion anterior y entraria al log nuevo con seq nuevo */
        wal_carry_nonfs(o_base, safe < o_cur ? safe : o_cur, &carried, &cdropped);
    }

    /* THE EPOCH FRAME, LAST. Until it lands this half is not current. */
    {
        const uint64_t save = g_wal_cursor;
        sotfs_wal_payload_epoch_t ep;
        ep.generation   = g_wal_gen + 1;
        ep.records      = recs + carried;
        ep.graph_inodes = inodes;
        g_wal_cursor = nbase;
        int erc = wal_raw_frame(SOTFS_WAL_KIND_EPOCH, &ep, sizeof(ep));
        g_wal_cursor = save;
        if (erc != 0) {
            printf("[wal] COMPACTION epoch write failed rc=%d · previous half still "
                   "current\n", erc);
            g_wal_base = o_base; g_wal_limit = o_limit; g_wal_cursor = o_cur;
            g_wal_half = o_half; g_wal_legacy = o_legacy;
            g_compacting = 0;
            return erc;
        }
        g_wal_gen = ep.generation;
    }

    g_wal_half = other; g_wal_legacy = 0;
    printf("[wal] COMPACTED · gen=%lu half=%u · %u record(s) for %u inode(s) · "
           "%u non-FS carried, %u aged out, %u de sesion omitidos · %lu -> %lu bytes used\n",
           (unsigned long)g_wal_gen, other, recs, inodes, carried, cdropped, skipped_session,
           (unsigned long)(o_cur - o_base),
           (unsigned long)(g_wal_cursor - g_wal_base));
    g_compacting = 0;
    return 0;
}

static int wal_try_compact(const char *why)
{
    if (g_compacting || wal_graph() == NULL) return -1;
    printf("[wal] region full on %s · compacting\n", why);
    return sotfs_wal_compact();
}

void sotfs_wal_set_graph(sotfs_graph_t *g) { g_wal_graph = g; }

/* Second way to register the graph: a callback, for callers that own the graph
 * behind an accessor.  Either registration is enough for compaction. */
static sotfs_graph_t *(*g_wal_graph_fn)(void);
void sotfs_wal_set_graph_source(sotfs_graph_t *(*fn)(void)) { g_wal_graph_fn = fn; }
static sotfs_graph_t *wal_graph(void) {
    if (g_wal_graph != NULL) return g_wal_graph;
    return g_wal_graph_fn ? g_wal_graph_fn() : NULL;
}

int sotfs_wal_append(const sotfs_wal_record_t *rec) {
    if (!g_initialised) return -22;
    /* THE END OF THE WAL REGION, not the end of the DEVICE.
     *
     * This took its cap from the backend's capacity -- 528 MiB, the whole image
     * -- while the WAL region is 4 MiB ending at 272 MiB. So the cap check below
     * let the cursor walk straight out of the WAL and into the data heap that
     * follows it. The twin route (sotfs_wal_log_payload) has always used the
     * region end: the two append paths disagreed and only one was right.
     *
     * The min() rather than a plain replacement, because the device capacity
     * term is load-bearing on the RAM fallback (storage_ram.c is 64 KiB): drop
     * it and an append there would pass this check and fail inside the backend
     * instead, losing the WAL_FULL_DROP audit event and the triage line below.
     * Both terms, in both routes, so they cannot drift apart again. */
    uint64_t cap = g_wal_limit;
    uint64_t devcap = g_storage.ops->capacity_bytes(g_storage.backend_state);
    if (devcap < cap) cap = devcap;

    /* v2 framing · prepend a 24 B outer header carrying seq + kind + len + crc64.
     * Stamp seq with g_wal_seq but DO NOT bump until after the cap check + writes
     * succeed · prevents burning sequence numbers on failed appends. */
    sotfs_wal_v2_header_t hdr;
    hdr.seq   = g_wal_seq;
    hdr.kind  = (uint32_t)rec->kind;
    hdr.len   = (uint32_t)(sizeof(hdr) + sizeof(*rec));
    hdr.crc64 = sotfs_crc64(rec, sizeof(*rec));

    if (g_wal_cursor + hdr.len > cap) {
        /* §10 · out of room is not the end any more: the region holds a full
         * history and the graph that history describes is in RAM, so it can be
         * re-serialised into the other half in a few dozen frames. Tried ONCE
         * (the guard also stops compaction's own appends from recursing); if it
         * does not free space the old behaviour stands and says so. */
        if (wal_try_compact("append") == 0) {
            cap = g_wal_limit;
            if (devcap < cap) cap = devcap;
            hdr.seq = g_wal_seq;
        }
        if (g_wal_cursor + hdr.len > cap) {
            wal_note_full(g_wal_cursor, hdr.len, cap, hdr.kind);
            return -28;
        }
    }

    /* PAYLOAD FIRST, HEADER LAST · the header IS the frame's commit marker.
     *
     * These two were the other way round, and that is the literal write-ahead
     * violation: the header is exactly what makes a slot visible to the replay
     * iterator -- it decides "there is a record here" on `hdr.seq != 0` -- and
     * the CRC covers ONLY the payload, so the 24 header bytes are unprotected.
     * A crash in the window between the two writes therefore left a header with
     * a plausible seq/kind/len standing over a payload that was never written,
     * and the window is a full virtio round-trip wide (824 payload bytes is 2-3
     * sectors), not a narrow race.
     *
     * Inverting them turns "valid header over nothing" into "frame absent",
     * which is the failure mode the replay already handles correctly: the scan
     * simply stops at the first zero seq.
     *
     * Safe because the write really is ordered underneath. virtio_blk_write_sector
     * polls req->status until the device acknowledges, and there is a single
     * request in flight (fixed descriptors, one request vaddr), so guest issue
     * order equals device completion order. If the header landed, the payload
     * is already down.
     *
     * NOT the change the roadmap asked for, and deliberately so. It asked to log
     * BEFORE the mutation. That would reintroduce a loss this tree documents
     * having fixed (backends_sotfs.c: logging the clobber-unlink before a rename
     * that then fails deletes the destination on replay) -- and it is not needed,
     * because the graph is RAM-only and rebuilt from the WAL each boot, so the
     * record IS the only durable form of the mutation. A crash before the record
     * loses the whole mutation rather than leaving a torn state. */
    int rc = g_storage.ops->write_block(g_storage.backend_state,
                                        g_wal_cursor + sizeof(hdr),
                                        rec, sizeof(*rec));
    if (rc < 0) return rc;
    wal_tear_point(hdr.seq);            /* TEST ONLY · no-op unless built with it */
    rc = g_storage.ops->write_block(g_storage.backend_state,
                                    g_wal_cursor, &hdr, sizeof(hdr));
    if (rc < 0) return rc;
    g_wal_cursor += hdr.len;
    g_wal_seq++;
    /* PR 8 · periodic CHECKPOINT throttle · in_checkpoint guard
     * prevents recursion when the CHECKPOINT itself is being written. */
    wal_maybe_checkpoint();
    return 0;
}

/* "/a/b/c" -> the resolved inode of "/a/b", with *leaf pointed at "c".
 * Returns 0 when the parent is absent, so the caller drops the record instead
 * of attaching the node to the wrong directory. */
static int wal_split_parent(const sotfs_graph_t *g, const char *path,
                            const char **leaf, char *pbuf, size_t pcap) {
    const char *slash = NULL;
    for (const char *p = path; *p; ++p) if (*p == '/') slash = p;
    if (slash == NULL) return 0;
    *leaf = slash + 1;
    if (**leaf == '\0') return 0;
    size_t plen = (size_t)(slash - path);
    if (plen == 0) return g->root_id;          /* "/leaf" */
    if (plen >= pcap) return 0;
    memcpy(pbuf, path, plen);
    pbuf[plen] = '\0';
    return sotfs_resolve_path(g, pbuf);
}

/* -1: replay is not idempotent · dup tx_ids may produce -EEXIST · ignored */
/* δ-1: replay is not idempotent · dup tx_ids may produce -EEXIST · ignored */
/* Partir "/a/b/c" en padre "/a/b" y hoja "c", con la convencion que ya usaba
 * el apply de UNLINKP: cut==0 quiere decir que la hoja cuelga de la raiz.
 * Extraido para que RENAMEP no lleve una segunda copia de esta logica · dos
 * copias de un split sutil es exactamente como se separan con el tiempo. */
static size_t wal_split(const char *full, char *parent, size_t pn,
                        const char **leaf) {
    size_t cut = 0, i;
    for (i = 0; full[i] && i < SOTFS_WAL_NAME_BYTES; i++)
        if (full[i] == '/') cut = i;
    for (i = 0; i < cut && i < pn - 1; i++) parent[i] = full[i];
    parent[i] = '\0';
    *leaf = full + cut + 1;
    return cut;
}

static int apply_record(sotfs_graph_t *g, const sotfs_wal_record_t *rec) {
    /* Compacted CREATE_FILE/MKDIR records are path-keyed (parent_id ==
     * SOTFS_WAL_PARENT_BY_PATH) for the same reason WRITE is: inode ids are not
     * stable across replay.  Records with a real parent_id are untouched. */
    const char *name = rec->name;
    int parent = rec->parent_id;
    char pbuf[SOTFS_WAL_NAME_BYTES];
    if (parent == SOTFS_WAL_PARENT_BY_PATH &&
        (rec->kind == SOTFS_WAL_KIND_CREATE_FILE || rec->kind == SOTFS_WAL_KIND_MKDIR)) {
        parent = wal_split_parent(g, rec->name, &name, pbuf, sizeof(pbuf));
        if (parent <= 0) return -2;            /* ENOENT · parent record is gone */
    }

    switch (rec->kind) {
    /* YA EXISTE NO ES UNA FALLA, es el log coincidiendo con la realidad:
     * replayar la creacion de algo que ya esta es idempotencia, no error.
     * (Contarlo como falla pone "failed N" en el resumen de cada arranque.)
     * `parent`/`name` ya vienen resueltos arriba para los records path-keyed. */
    case SOTFS_WAL_KIND_CREATE_FILE: {
        int rc = sotfs_rewrite_create_file(g, parent, name, rec->mode);
        return (rc == SOTFS_ERR_EXISTS) ? 0 : rc;
    }
    case SOTFS_WAL_KIND_MKDIR: {
        int rc = sotfs_rewrite_mkdir(g, parent, name, rec->mode);
        return (rc == SOTFS_ERR_EXISTS) ? 0 : rc;
    }
    case SOTFS_WAL_KIND_UNLINK:
        return sotfs_rewrite_unlink(g, rec->parent_id, rec->name);
    case SOTFS_WAL_KIND_RMDIR:
        return sotfs_rewrite_rmdir(g, rec->parent_id, rec->name);
    case SOTFS_WAL_KIND_RENAME:
        return sotfs_rewrite_rename(g, rec->parent_id, rec->name,
                                       rec->new_parent_id, rec->name2);
    case SOTFS_WAL_KIND_WRITE:
        /* If the record carries a path (rec->name set), resolve the inode
         * by path · inode IDs are NOT stable across replay (the demo installs
         * run after replay in lazy_init, shifting allocation), so a write
         * keyed only on target_id lands on the wrong/absent inode and the
         * file replays empty.  Path resolution is stable like INSTALL.
         * Legacy writes with no name fall back to target_id. */
        if (rec->name[0] != '\0') {
            int fid = sotfs_resolve_path(g, rec->name);
            if (fid == 0) return -2; /* ENOENT · create_file record precedes it */
            return sotfs_file_write(g, fid, rec->offset, rec->blob, rec->blob_len);
        }
        return sotfs_file_write(g, rec->target_id, rec->offset,
                                   rec->blob, rec->blob_len);
    case SOTFS_WAL_KIND_LINK: {
        /* Both names are full paths: the new link and the existing one. */
        int target = sotfs_resolve_path(g, rec->name2);
        if (target == 0) return -2;               /* ENOENT · target record gone */
        const char *leaf = rec->name;
        char lbuf[SOTFS_WAL_NAME_BYTES];
        int p = wal_split_parent(g, rec->name, &leaf, lbuf, sizeof(lbuf));
        if (p <= 0) return -2;
        return sotfs_rewrite_link(g, p, leaf, target);
    }
    case SOTFS_WAL_KIND_MKDIRP:
        /* Idempotent by construction · rebuilding a chain that already exists
         * descends it instead of creating duplicates, so replaying the same
         * record twice (or replaying it over a graph a fixture already built)
         * is a no-op rather than a second set of edges. */
        if (rec->name[0] == '\0') return -22;
        return sotfs_rewrite_mkdir_p(g, rec->name, rec->mode) > 0 ? 0 : -28;
    case SOTFS_WAL_KIND_UNLINKP: {
        /* IDEMPOTENT, and deliberately so. Replaying a deletion of something
         * that is not there is the log agreeing with reality, not a failure --
         * counting it as one would put "failed N" lines in every boot's summary
         * and train the reader to ignore them. */
        if (rec->name[0] == '\0') return -22;
        char parent[SOTFS_WAL_NAME_BYTES];
        const char *leaf;
        size_t cut = wal_split(rec->name, parent, sizeof(parent), &leaf);
        if (leaf[0] == '\0') return -22;
        int pid = (cut == 0) ? g->root_id : sotfs_resolve_path(g, parent);
        if (pid <= 0) return 0;                  /* parent gone · already absent */
        if (sotfs_find_edge(g, pid, leaf) == 0) return 0;   /* already absent */
        sotfs_rewrite_unlink(g, pid, leaf);
        return 0;
    }
    case SOTFS_WAL_KIND_RENAMEP: {
        /* IDEMPOTENTE, como UNLINKP: si la fuente ya no esta, el rename ya se
         * aplico (o nunca hubo que hacerlo) y el log esta de acuerdo con la
         * realidad. Contarlo como falla llenaria de "failed N" el resumen de
         * cada arranque y entrenaria al lector para ignorarlos. */
        if (rec->name[0] == '\0' || rec->name2[0] == '\0') return -22;
        char sparent[SOTFS_WAL_NAME_BYTES], dparent[SOTFS_WAL_NAME_BYTES];
        const char *sleaf, *dleaf;
        size_t scut = wal_split(rec->name,  sparent, sizeof(sparent), &sleaf);
        size_t dcut = wal_split(rec->name2, dparent, sizeof(dparent), &dleaf);
        if (sleaf[0] == '\0' || dleaf[0] == '\0') return -22;
        int p_src = (scut == 0) ? g->root_id : sotfs_resolve_path(g, sparent);
        int p_dst = (dcut == 0) ? g->root_id : sotfs_resolve_path(g, dparent);
        if (p_dst <= 0) return 0;   /* el destino no tiene padre · nada que hacer */
        if (p_src <= 0 || sotfs_find_edge(g, p_src, sleaf) == 0)
            return 0;               /* la fuente ya no esta · ya aplicado */
        /* EL CLOBBER VA ACA, no en un record aparte: asi el replay hace las dos
         * cosas o ninguna. Con dos records, un WAL que se llena en el medio
         * replaya como "borra el destino y no hagas el rename". */
        if (sotfs_find_edge(g, p_dst, dleaf) != 0)
            sotfs_rewrite_unlink(g, p_dst, dleaf);
        return sotfs_rewrite_rename(g, p_src, sleaf, p_dst, dleaf);
    }
    case SOTFS_WAL_KIND_BLKMAP: {
        /* REATTACH · the bytes are already on the device; only the mapping was
         * ever missing.  Contrast the WRITE case above, which re-writes
         * journalled content and so both loses everything past 512 bytes and
         * allocates fresh blocks over the ones that already held the data. */
        if (rec->name[0] == '\0') return -22;
        int fid = sotfs_resolve_path(g, rec->name);
        if (fid == 0) {
            /* SUPERSEDIDO · el nombre ya no existe Y sus bloques ya tienen dueno.
             *
             * Este chequeo va ANTES de la rama autosuficiente porque esa rama
             * crea un inodo, y crearlo aca es fabricar un fantasma que despues
             * pierde una pelea que no tenia por que existir.
             *
             * El caso, medido: fontconfig escribe X.NEW y lo renombra a X (la
             * escritura atomica de medio mundo). El log queda
             *     BLKMAP(X.NEW → bloque B) ... RENAMEP(X.NEW → X)
             * y en el replay el BLKMAP corre PRIMERO, cuando X.NEW ya no existe
             * porque el ciclo anterior aplico el rename. La rama autosuficiente
             * resucitaba X.NEW con un inodo fresco, y ese inodo le reclamaba a
             * X el bloque B → nunca-alias → rc=-28, ocho por replay.
             *
             * Journalar el rename por path (KIND_RENAMEP) era necesario pero no
             * alcanzaba: el BLKMAP del nombre temporal se replaya solo, sin
             * saber que un record posterior lo dejo obsoleto.
             *
             * La distincion importa y por eso NO se saltea siempre: si los
             * bloques NO tienen dueno, la rama autosuficiente sigue siendo lo
             * correcto --es el caso para el que se escribio, /lib/dpkg/status y
             * /lib/apk/db/installed, cuyos padres venian de un mkdir -p que no
             * journalaba nada--. Con dueno, en cambio, el record describe un
             * mapeo que la historia ya reemplazo.
             *
             * Se cuenta aparte: superseded NO es failed. Meterlo en `failed`
             * fue lo que hizo que este numero se leyera como "sin espacio"
             * durante meses. */
            {
                const sotfs_wal_blkmap_ent_t *se =
                    (const sotfs_wal_blkmap_ent_t *)rec->blob;
                uint32_t sn = rec->blob_len / (uint32_t)sizeof(*se);
                for (uint32_t k = 0; k < sn; k++) {
                    if (se[k].disk_blk > 0 &&
                        sotfs_block_owner(g, se[k].disk_blk) != 0) {
                        g_blkmap_superseded++;
                        return 0;
                    }
                }
            }
            /* SELF-SUFFICIENT · make the path rather than depending on a
             * create_file record having landed first.
             *
             * Depending on one was measured to fail: /lib/dpkg/status and
             * /lib/apk/db/installed replayed as `apply FAILED kind=0x8 rc=-2`
             * every boot, and their blocks were left owned by nobody. Two
             * reasons, and the record kinds could fix neither. The parent dirs
             * came from a mkdir -p that journalled NOTHING, and create_file
             * carries a numeric parent_id that sotfs_alloc_inode reassigns once
             * the graph has holes -- so even a journalled create could name a
             * parent that means something else on replay.
             *
             * A path means the same thing in both boots. This case now needs
             * nothing but itself. */
            char parent[SOTFS_WAL_NAME_BYTES];
            const char *leaf = rec->name;
            size_t cut = 0, i;
            for (i = 0; rec->name[i] && i < SOTFS_WAL_NAME_BYTES; i++)
                if (rec->name[i] == '/') cut = i;
            for (i = 0; i < cut && i < sizeof(parent) - 1; i++) parent[i] = rec->name[i];
            parent[i] = '\0';
            leaf = rec->name + cut + 1;
            if (leaf[0] == '\0') return -22;

            int pid = (cut == 0) ? g->root_id : sotfs_rewrite_mkdir_p(g, parent, 0);
            if (pid <= 0) return -2;
            if (sotfs_rewrite_create_file(g, pid, leaf, 0644) <= 0) return -28;
            fid = sotfs_resolve_path(g, rec->name);
            if (fid == 0) return -2;
        }
        const uint32_t esz = (uint32_t)sizeof(sotfs_wal_blkmap_ent_t);
        uint32_t n = rec->blob_len / esz;
        if (n > SOTFS_WAL_BLKMAP_PER_REC) n = SOTFS_WAL_BLKMAP_PER_REC;
        uint32_t end = 0;
        for (uint32_t i = 0; i < n; i++) {
            /* memcpy rather than a cast · blob[] is a byte array inside the
             * record and nothing guarantees it is aligned for the entry type
             * on every target the record format is meant to outlive. */
            sotfs_wal_blkmap_ent_t e;
            memcpy(&e, rec->blob + (size_t)i * esz, esz);
            sotfs_attach_why_t why = SOTFS_ATTACH_OK;
            if (sotfs_attach_block(g, fid, e.offset, e.length, e.disk_blk, &why) == 0) {
                if ((unsigned)why < 6) g_attach_why[why]++;
                /* NOMBRAR A LOS DOS QUE SE PELEAN EL BLOQUE.
                 *
                 * alias-new es el 97% de las fallas: un mapeo nuevo quiere un
                 * bloque que otro ya nombra. Saber CUALES son los dos archivos
                 * dice si el log tiene un borrado sin journalear (y de que
                 * ruta) o si es otra cosa. Un contador no lo dice; nombrar el
                 * par si, que es lo que destrabo el aliasing en §10g.
                 *
                 * Primeros seis por arranque: son ~150 por replay y once
                 * replays, o sea que imprimirlos todos ahogaria el log · que es
                 * el error que este archivo ya cometio una vez. */
                if (why == SOTFS_ATTACH_ALIAS_NEW && g_alias_named < 6) {
                    int owner = 0, k;
                    for (k = 0; k < SOTFS_MAX_BLOCKS; k++)
                        if (g->blocks[k].id != 0 && g->blocks[k].disk_blk == e.disk_blk) {
                            owner = g->blocks[k].file_id; break;
                        }
                    g_alias_named++;
                    /* EL PATH DEL DUENO ES EL DISCRIMINADOR.
                     *
                     * Tres respuestas posibles y cada una manda a un lado
                     * distinto, asi que no hay que elegir de antemano:
                     *
                     *   mismo path  -> la ruta EXISTE y sotfs_resolve_path no
                     *                  la encontro. Bug de resolucion (p.ej.
                     *                  /usr es un punto de montaje, no grafo).
                     *   otro path   -> el bloque se mudo por un rename y el
                     *                  registro es historia vieja legitima.
                     *   sin path    -> el dueno es un huerfano no alcanzable. */
                    char opath[SOTFS_WAL_NAME_BYTES];
                    const char *od = wal_path_of(g, owner, opath, sizeof(opath))
                                     ? opath : "(sin ruta · huerfano)";
                    printf("[wal] alias-new · blk=%d lo pide %s (fid=%d off=%u) "
                           "y ya es de fid=%d en %s\n",
                           e.disk_blk, rec->name, fid, e.offset, owner, od);
                }
                return -28;
            }
            uint32_t fin = e.offset + e.length;
            if (fin > end) end = fin;
        }
        /* Grow the inode to cover what was attached · sotfs_file_write does the
         * same at the end of a write, and replay has to reach the same size or
         * every read stops short of the bytes that are actually there. */
        if (fid > 0 && fid <= SOTFS_MAX_INODES && end > g->inodes[fid - 1].size)
            g->inodes[fid - 1].size = end;
        return 0;
    }
    case SOTFS_WAL_KIND_INSTALL: {
        /* Install = create + write atomically.  Path stored in rec->name is
         * a full path under root (Phase 1 · /<leaf>).  Strip leading '/'. */
        const char *leaf = (rec->name[0] == '/') ? rec->name + 1 : rec->name;
        (void)sotfs_rewrite_create_file(g, g->root_id, leaf, 0644);
        int file_id = sotfs_resolve_path(g, rec->name);
        if (file_id == 0) return -2; /* ENOENT */
        return sotfs_file_write(g, file_id, 0, rec->blob, rec->blob_len);
    }
    default:
        return -22; /* EINVAL · unknown kind */
    }
}

/* PR 5 · file-only WAL replay handler.  Was sotfs_wal_replay() pre-PR-5;
 * the top-level dispatcher sotfs_wal_replay_apply() (in wal_replay.c)
 * now calls this for the FS kinds and (in PR 6) will route non-FS kinds
 * to per-subsystem replays.  Behaviour for FS kinds is identical to the
 * pre-PR-5 function: scan v2 frames, CRC-validate FS records, apply
 * via the local apply_record() switch, skip non-FS kinds, count torn
 * records, advance g_wal_cursor + g_wal_seq past the last good slot. */
int sotfs_wal_replay_files(sotfs_graph_t *g) {
    if (!g_initialised) return -22;
    uint64_t off = g_wal_base;         /* the active half · see sotfs_wal_init */
    const uint64_t cap = g_wal_limit;
    uint32_t applied = 0;
    uint32_t torn = 0;
    /* Records that PARSED and then failed to apply. They were dropped silently:
     * not counted, not printed. A blkmap whose file the replay could not resolve
     * leaves its blocks owned by nobody, which is exactly the leak being chased,
     * and the summary line said "applied N" as if nothing had happened. */
    uint32_t failed = 0;
    uint64_t last_seq = 0;
    /* EL LOG TERMINA DONDE EL SEQ DEJA DE CRECER.  Los seq son globales y cada frame lleva uno mayor que el anterior; un
     * frame con uno menor es de una generacion vieja que quedo detras del ultimo (ver la compactacion).  La excepcion es
     * el frame de EPOCA, que se escribe ULTIMO al principio de la mitad: lleva el seq mas alto de la compactacion y no
     * entra en la cuenta.  max_seq es lo que sigue el contador al terminar. */
    uint64_t max_seq = 0;
    int stale = 0;

    while (off + sizeof(sotfs_wal_v2_header_t) <= cap) {
        sotfs_wal_v2_header_t hdr;
        int rc = g_storage.ops->read_block(g_storage.backend_state,
                                             off, &hdr, sizeof(hdr));
        if (rc < 0) break;
        if (hdr.seq == 0 || hdr.len < sizeof(hdr)) break;  /* end of WAL · zeroed/unwritten slot */
        if (off + hdr.len > cap) break;
        if (hdr.seq > max_seq) max_seq = hdr.seq;
        if (hdr.kind != (uint32_t)SOTFS_WAL_KIND_EPOCH) {
            if (last_seq && hdr.seq <= last_seq) { stale = 1; break; }
        }
        if (hdr.kind == (uint32_t)SOTFS_WAL_KIND_EPOCH) { off += hdr.len; continue; }

        /*  · skip non-FS kinds · PR 6 routes them to per-subsystem replays. */
        if (hdr.kind >= SOTFS_WAL_KIND_PROCD_MUT) {
            off += hdr.len;
            last_seq = hdr.seq;
            continue;
        }

        /* FS record · read payload and CRC-validate. */
        if (hdr.len - sizeof(hdr) == sizeof(sotfs_wal_record_t)) {
            sotfs_wal_record_t rec;
            rc = g_storage.ops->read_block(g_storage.backend_state,
                                            off + sizeof(hdr),
                                            &rec, sizeof(rec));
            if (rc >= 0 && sotfs_crc64(&rec, sizeof(rec)) == hdr.crc64) {
                int ar = apply_record(g, &rec);
                if (ar >= 0) {
                    applied++;
                } else {
                    /* First few only · a replay that fails on one record
                     * usually fails on many, and this file already learned what
                     * a per-record printf does to a serial log (see
                     * wal_note_full). The count in the summary carries the rest. */
                    failed++;
                    if (failed <= 4)
                        printf("[wal] apply FAILED · seq=%lu kind=0x%x rc=%d name=%s\n",
                               (unsigned long)hdr.seq, hdr.kind, ar, rec.name);
                }
            } else {
                printf("[wal] CRC mismatch · skip torn record · off=%lu seq=%lu kind=0x%x\n",
                       (unsigned long)off, (unsigned long)hdr.seq, hdr.kind);
                torn++;
                /*  · PR 9 · audit event · arg0 = seq of the torn frame
                 * so the operator can correlate against the WAL hex dump. */
                sotfs_wal_audit_emit(SOTGUARD_KIND_WAL_TORN_RECORD, hdr.seq);
            }
        }
        off += hdr.len;
        last_seq = hdr.seq;
    }

    /* Position the write cursor past the last good record · future
     * appends overwrite the partial / zeroed tail. */
    g_wal_cursor = off;
    if (max_seq >= g_wal_seq) g_wal_seq = max_seq + 1;
    if (stale)
        printf("[wal] replay · el log termina en seq=%lu · detras queda un log de una generacion anterior (ignorado; "
               "la proxima compactacion lo borra)\n", (unsigned long)last_seq);

#ifdef SOTOS_WAL_TEAR_NTH
    /* Arm the tear only on a virgin WAL · see wal_tear_point() for why. This
     * runs at mount, before any append, so the decision is made once per boot
     * off the on-disk state and cannot be re-armed by this boot's own writes. */
    g_tear_armed = (applied == 0 && torn == 0 && last_seq == 0);
    /* Marcador PROPIO, y no un prefijo del marcador de corte. El gate espera el
     * corte con un grep de 'TEST TEAR', así que compartir ese prefijo hacía que
     * matcheara ESTA línea --emitida al montar, mucho antes del frame-- y matara
     * QEMU en un instante cualquiera: justo el kill al azar que el inyector
     * existe para reemplazar. */
    printf("[wal] TEAR-ARM %s · WAL was %s at mount\n",
           g_tear_armed ? "armed" : "disarmed",
           g_tear_armed ? "empty" : "non-empty");
#endif

    printf("[wal] replay applied %u records · torn %u · failed %u · last_seq=%lu cursor=%lu\n",
           applied, torn, failed, (unsigned long)last_seq, (unsigned long)g_wal_cursor);
    /* Aparte del resumen, y solo si hubo: un BLKMAP supersedido no es una
     * falla, es el log contando una historia que sigue. Pero tampoco es nada,
     * asi que se dice cuantos en vez de esconderlos. */
    if (g_blkmap_superseded)
        printf("[wal] replay · %u blkmap supersedido(s) por un rename posterior "
               "(salteados, no fallados)\n", g_blkmap_superseded);
    g_blkmap_superseded = 0;
    /* El desglose sale SOLO si hubo fallas, asi que un arranque sano no gana
     * una linea mas. Cuando salga, dice cual de las cinco causas domina en vez
     * de dejar que "failed N" se lea como "sin espacio". */
    if (g_attach_why[SOTFS_ATTACH_BADARG] | g_attach_why[SOTFS_ATTACH_ALIAS_REPOINT] |
        g_attach_why[SOTFS_ATTACH_ALIAS_NEW] | g_attach_why[SOTFS_ATTACH_NOSLOT] |
        g_attach_why[SOTFS_ATTACH_MARK_FAILED]) {
        printf("[wal] attach fallidos por razon · badarg=%u alias-repoint=%u "
               "alias-new=%u sin-ranura=%u blk_mark=%u\n",
               g_attach_why[SOTFS_ATTACH_BADARG],
               g_attach_why[SOTFS_ATTACH_ALIAS_REPOINT],
               g_attach_why[SOTFS_ATTACH_ALIAS_NEW],
               g_attach_why[SOTFS_ATTACH_NOSLOT],
               g_attach_why[SOTFS_ATTACH_MARK_FAILED]);
        memset(g_attach_why, 0, sizeof(g_attach_why));
    }

    /* OCCUPANCY, at the one moment an operator is looking.
     *
     * Without this the only signal that the WAL is about to stop journalling
     * forever is the first `capacity exhausted` -- which arrives AFTER the fact,
     * and after which nothing recovers. The dev image in this tree reached
     * 285212640 of 285212672 bytes and every boot since had journalled nothing,
     * silently, because a full WAL changes nothing the guest can see. */
    {
        const uint64_t used   = g_wal_cursor - g_wal_base;
        const uint64_t region = g_wal_limit - g_wal_base;
        const unsigned pct    = (unsigned)((used * 100u) / region);
        printf("[wal] region %lu/%lu bytes used (%u%%)%s\n",
               (unsigned long)used, (unsigned long)region, pct,
               pct >= 90u ? " · WARN · near full; the next append compacts "
                            "into the other half · see docs/known-gaps.md §10" : "");
    }
    /* §10 · NORMALISE A LEGACY IMAGE, once, here.
     *
     * The graph is fully in RAM at exactly this point, which is the only moment
     * a legacy log can be converted without risking a mixture: compaction writes
     * the whole graph into half 1 and the epoch frame makes it current. If the
     * legacy log physically extended into half 1 it is overwritten -- deliberate,
     * and safe because the epoch slot is zeroed first, so a crash midway leaves
     * half 0 current and the log truncated at the halfway point. That is an
     * older graph, not a corrupted one, and it only ever happens to an image
     * whose WAL was already full and therefore already journalling nothing. */
    if (g_wal_legacy && wal_graph() != NULL) {
        printf("[wal] legacy log · normalising into the half scheme\n");
        (void)sotfs_wal_compact();
    }
    return (int)applied;
}

void sotfs_wal_flush(void) {
    if (!g_initialised) return;
    /* WRITE BACK THE DIRTY CACHE FIRST · this call is named the durability
     * boundary in two places and did not reach the data.
     *
     * It only invoked the storage backend's flush, and on virtio-blk that is a
     * stub (feature negotiation is skipped, so VIRTIO_BLK_T_FLUSH is never
     * sent). Meanwhile sotfs_blk_flush -- which writes back the block cache and
     * the dirty allocation bitmap -- was called from exactly ONE place in the
     * tree, and that place is compile-gated test code. So a clean poweroff threw
     * away up to 1 MiB of dirty data pages and the whole bitmap, and the two
     * sites whose comments call this the "fsync boundary the persistence
     * narrative depends on" were no-ops.
     *
     * WHAT THIS DOES AND DOES NOT BUY, because the distinction matters: the
     * data now reaches the device, which for QEMU over a raw file means the
     * HOST page cache. That survives the guest dying -- a kill, a panic, a
     * simreboot -- which is the case this box actually faces.
     *
     * LO QUE DECIA ACA Y ESTA MEDIDO AL REVES: "no sobrevive un corte de luz
     * del host; para eso hace falta VIRTIO_BLK_T_FLUSH". Justamente porque
     * storage_virtio_blk.c manda features=0, QEMU apaga el write cache del
     * host y cada escritura baja al plato -- medido, 11x el costo por
     * escritura contra cache=unsafe (docs/known-gaps.md 9f, y fijado por
     * `just gate-blk-durability`). El WAL SI sobrevive un corte de luz.
     *
     * Lo que no lo sobrevive es otra cosa, y esta un nivel mas arriba: los
     * bytes que un BLKMAP nombra viven sucios en el cache de bloques hasta
     * ESTE flush, mientras el record que los promete ya bajo. Ver los
     * contadores de abajo. */
    extern void sotfs_blk_flush(void);
    sotfs_blk_flush();
    g_storage.ops->flush(g_storage.backend_state);

    /* The total the per-append announcement stopped printing. Here rather than
     * at each drop, because this is the one place that claims to be a durability
     * boundary -- and if records were dropped, it is not one. */
    if (g_full_drops)
        printf("[wal] PERSISTENCE OFF · %u record(s) dropped since the WAL "
               "filled · this flush guarantees nothing for them\n", g_full_drops);

    /* El hueco de ordenamiento, en numeros. `pendientes` son los bloques que
     * un BLKMAP prometio estando todavia sucios en RAM: durante esa ventana el
     * WAL afirmaba durablemente bytes que el disco no tenia. Este flush la
     * cierra para todos ellos; el numero dice cuan grande fue. */
    if (g_blkmap_named)
        printf("[wal] orden · %u bloque(s) nombrados por BLKMAP, %u seguian "
               "sucios al journalar (%u%%) · este flush los baja\n",
               g_blkmap_named, g_blkmap_pending,
               (unsigned)((g_blkmap_pending * 100u) / g_blkmap_named));
}

/* sotfs_wal_kind_t → short name (for the replay export). */
static const char *wal_kind_name(uint32_t kind) {
    switch (kind) {
    case SOTFS_WAL_KIND_CREATE_FILE: return "CREATE";
    case SOTFS_WAL_KIND_MKDIR:       return "MKDIR";
    case SOTFS_WAL_KIND_UNLINK:      return "UNLINK";
    case SOTFS_WAL_KIND_RMDIR:       return "RMDIR";
    case SOTFS_WAL_KIND_RENAME:      return "RENAME";
    case SOTFS_WAL_KIND_WRITE:       return "WRITE";
    case SOTFS_WAL_KIND_INSTALL:     return "INSTALL";
    case SOTFS_WAL_KIND_LINK:        return "LINK";
    case SOTFS_WAL_KIND_BLKMAP:      return "BLKMAP";
    case SOTFS_WAL_KIND_MKDIRP:      return "MKDIRP";
    case SOTFS_WAL_KIND_UNLINKP:     return "UNLINKP";
    case SOTFS_WAL_KIND_RENAMEP:     return "RENAMEP";
    case SOTFS_WAL_KIND_PROCD_MUT:   return "PROCD_MUT";
    case SOTFS_WAL_KIND_ANOMALY_EV:  return "ANOMALY";
    case SOTFS_WAL_KIND_SOTNET_SYNTH:return "SYNTH_NET";
    case SOTFS_WAL_KIND_CONFIG:      return "CONFIG";
    case SOTFS_WAL_KIND_CHECKPOINT:  return "CHECKPOINT";
    default:                         return "OTHER";
    }
}

/* `sotctl replay-export` · the PER-RECORD WAL reader (the deception-replay
 * timeline · was status-only).  Walks the on-disk v2 frames the replays walk and
 * FORMATS each record as a text line into `buf` (instead of applying it), so the
 * operator can export the attacker's recorded create/rename/write/synth-net/
 * anomaly timeline.  Returns bytes written; max_records bounds the output. */
int sotfs_wal_export(char *buf, int cap, int max_records) {
    if (!buf || cap < 64) return 0;
    int pos = 0;
    if (!g_initialised) {
        pos = snprintf(buf, (size_t)cap, "[sotctl] REPLAY · WAL not initialised\n");
        return pos > 0 ? pos : 0;
    }
    pos += snprintf(buf + pos, (size_t)(cap - pos),
                    "[sotctl] REPLAY · deception timeline (WAL · oldest→newest)\n");
    /* THE ACTIVE HALF, not the whole region. Since §10g the region holds two
     * generations and only one of them is current; scanning both would print a
     * timeline that mixes the live history with a superseded copy of it. This
     * is the tool the carry-forward in compaction exists to protect, so it had
     * better read what compaction actually wrote. */
    uint64_t off = g_wal_base;
    const uint64_t end = g_wal_cursor;   /* despues del cursor: otra generacion */
    int n = 0;
    while (off + sizeof(sotfs_wal_v2_header_t) <= end &&
           n < max_records && pos < cap - 96) {
        sotfs_wal_v2_header_t hdr;
        if (g_storage.ops->read_block(g_storage.backend_state, off, &hdr, sizeof(hdr)) < 0) break;
        if (hdr.seq == 0 || hdr.len < sizeof(hdr) || off + hdr.len > end) break;
        const char *kn = wal_kind_name(hdr.kind);
        if (hdr.kind < SOTFS_WAL_KIND_PROCD_MUT &&
            hdr.len - sizeof(hdr) == sizeof(sotfs_wal_record_t)) {
            sotfs_wal_record_t rec;
            if (g_storage.ops->read_block(g_storage.backend_state,
                                          off + sizeof(hdr), &rec, sizeof(rec)) >= 0) {
                rec.name[SOTFS_WAL_NAME_BYTES - 1] = '\0';
                rec.name2[SOTFS_WAL_NAME_BYTES - 1] = '\0';
                pos += snprintf(buf + pos, (size_t)(cap - pos),
                                "[sotctl]   seq=%-4lu %-10s %s%s%s\n",
                                (unsigned long)hdr.seq, kn, rec.name,
                                rec.name2[0] ? " -> " : "", rec.name2);
            }
        } else {
            pos += snprintf(buf + pos, (size_t)(cap - pos),
                            "[sotctl]   seq=%-4lu %-10s\n", (unsigned long)hdr.seq, kn);
        }
        off += hdr.len;
        n++;
    }
    pos += snprintf(buf + pos, (size_t)(cap - pos),
                    "[sotctl]   (%d record(s) · replayable deception timeline)\n", n);
    return pos;
}

/* PR 8 · scan the WAL region forward and return the absolute storage
 * offset of the LAST CHECKPOINT record.  Walks the same v2 frames the
 * replays do · stops at the first zero/short slot (end-of-log
 * anomaly).  Returns SOTFS_WAL_OFFSET if no CHECKPOINT exists yet
 * (callers should treat that as "scan from the start").
 *
 * NOTE on replay narrowing: PR 6's per-subsystem replays scan from
 * SOTFS_WAL_OFFSET unconditionally.  Narrowing them to start at the
 * value returned by this helper would bound replay time, BUT requires
 * the invariant that CHECKPOINT is written AFTER all subsystem state
 * ≤ epoch_seq is durable.  PR 8 KEEPS the full-scan behaviour and
 * provides this helper for OPERATIONAL inspection only · a future PR
 * can wire the narrowing once the durability invariant is enforced.
 */
uint64_t sotfs_wal_find_last_checkpoint(void) {
    /* Active half only · see the note in the replay exporter above. Note also
     * that compaction does NOT carry CHECKPOINT records forward: they mark
     * positions in a history that no longer exists after a compaction, so the
     * honest answer on a compacted half is 'the start of it'. */
    if (!g_initialised) return g_wal_base;
    uint64_t off = g_wal_base;
    const uint64_t cap = g_wal_cursor;   /* despues del cursor: otra generacion */
    uint64_t last_ck = g_wal_base;
    while (off + sizeof(sotfs_wal_v2_header_t) <= cap) {
        sotfs_wal_v2_header_t hdr;
        if (sotfs_storage_read(off, &hdr, sizeof(hdr)) < 0) break;
        if (hdr.seq == 0 || hdr.len < sizeof(hdr)) break;
        if (off + hdr.len > cap) break;
        if (hdr.kind == SOTFS_WAL_KIND_CHECKPOINT) last_ck = off;
        off += hdr.len;
    }
    return last_ck;
}

/* --- per-kind emitters --- */

/* THE LOG SAID THE RECORD WAS JOURNALLED EVEN WHEN THE APPEND WAS REJECTED.
 *
 * All 8 per-kind emitters append, discard the return value, and print their line
 * unconditionally. Same family as the defect the frame-order fix addresses -- a
 * record asserting something that never happened -- except here it is not the
 * WAL but the operator's evidence, which is where every gate reads from. And a
 * full WAL rejects PERMANENTLY (see sotfs_wal_append: no wrap, no compaction),
 * so from that point all 8 lines look exactly like a healthy run's while nothing
 * whatsoever is being recorded.
 *
 * The empty tag leaves the success line BYTE FOR BYTE as it was, so nothing that
 * greps it moves. The failure is marked in place rather than asserting it and
 * retracting it on the next line. */
static const char *wal_drop_tag(int rc) { return rc < 0 ? "NOT-LOGGED " : ""; }

static void prep_header(sotfs_wal_record_t *rec, uint16_t kind, uint64_t tx) {
    memset(rec, 0, sizeof(*rec));
    rec->magic     = SOTFS_WAL_MAGIC;
    rec->length    = sizeof(*rec);
    rec->tx_id     = tx;
    rec->timestamp = rdtsc_now();
    rec->kind      = kind;
}

void sotfs_wal_log_create_file(uint64_t tx, int parent, const char *name, uint32_t mode) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_CREATE_FILE, tx);
    r.parent_id = parent;
    r.mode      = mode;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    r.blob_len  = (uint32_t)strnlen(r.name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=create_file parent=%d name=%s mode=%o\n",
           wal_drop_tag(wrc), (unsigned long)tx, parent, r.name, mode);
}

void sotfs_wal_log_mkdir(uint64_t tx, int parent, const char *name, uint32_t mode) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_MKDIR, tx);
    r.parent_id = parent;
    r.mode      = mode;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=mkdir parent=%d name=%s mode=%o\n",
           wal_drop_tag(wrc), (unsigned long)tx, parent, r.name, mode);
}

void sotfs_wal_log_unlink(uint64_t tx, int parent, const char *name) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_UNLINK, tx);
    r.parent_id = parent;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=unlink parent=%d name=%s\n",
           wal_drop_tag(wrc), (unsigned long)tx, parent, r.name);
}

void sotfs_wal_log_rmdir(uint64_t tx, int parent, const char *name) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_RMDIR, tx);
    r.parent_id = parent;
    sotos_strlcpy(r.name, name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=rmdir parent=%d name=%s\n",
           wal_drop_tag(wrc), (unsigned long)tx, parent, r.name);
}

void sotfs_wal_log_rename(uint64_t tx, int p_src, const char *old_name,
                            int p_dst, const char *new_name) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_RENAME, tx);
    r.parent_id     = p_src;
    r.new_parent_id = p_dst;
    sotos_strlcpy(r.name,  old_name, SOTFS_WAL_NAME_BYTES);
    sotos_strlcpy(r.name2, new_name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=rename %d:%s -> %d:%s\n",
           wal_drop_tag(wrc), (unsigned long)tx, p_src, r.name, p_dst, r.name2);
}

void sotfs_wal_log_write(uint64_t tx, int file_id, uint32_t offset,
                          const void *buf, uint32_t len) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_WRITE, tx);
    r.target_id = file_id;
    r.offset    = offset;
    uint32_t n = len > SOTFS_WAL_MAX_BLOB ? SOTFS_WAL_MAX_BLOB : len;
    r.blob_len  = n;
    memcpy(r.blob, buf, n);
    const int wrc = sotfs_wal_append(&r);
    if (wrc < 0 || sot_burst_ok(SOT_BURST_WAL, (uint64_t)file_id))
        printf("[wal] %stx=%lu kind=write inode=%d off=%u len=%u%s\n",
               wal_drop_tag(wrc), (unsigned long)tx, file_id, offset, len,
               sot_burst_muted(SOT_BURST_WAL) ? " · (racha · ver el contador)" : "");
}

/* Path-keyed write · replay resolves the inode by path (stable across
 * reboots) instead of target_id (which is not).  Used by sotnano's
 * chunked save so edited files survive simreboot. */
void sotfs_wal_log_write_path(uint64_t tx, const char *path, uint32_t offset,
                              const void *buf, uint32_t len) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_WRITE, tx);
    r.target_id = 0;
    r.offset    = offset;
    if (path) {
        size_t pl = strlen(path);
        if (pl >= SOTFS_WAL_NAME_BYTES) pl = SOTFS_WAL_NAME_BYTES - 1;
        memcpy(r.name, path, pl);
        r.name[pl] = '\0';
    }
    uint32_t n = len > SOTFS_WAL_MAX_BLOB ? SOTFS_WAL_MAX_BLOB : len;
    r.blob_len  = n;
    memcpy(r.blob, buf, n);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=write path=%s off=%u len=%u\n",
           wal_drop_tag(wrc), (unsigned long)tx, path ? path : "?", offset, len);
}

void sotfs_wal_log_mkdirp(uint64_t tx, const char *path, uint32_t mode) {
    if (path == NULL || path[0] == '\0') return;
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_MKDIRP, tx);
    sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
    r.mode     = mode;
    r.blob_len = (uint32_t)strnlen(r.name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=mkdirp path=%s mode=%o\n",
           wal_drop_tag(wrc), (unsigned long)tx, r.name, mode);
}

void sotfs_wal_log_unlinkp(uint64_t tx, const char *path) {
    if (path == NULL || path[0] == '\0') return;
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_UNLINKP, tx);
    sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
    r.blob_len = (uint32_t)strnlen(r.name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=unlinkp path=%s\n",
           wal_drop_tag(wrc), (unsigned long)tx, r.name);
}

/* EL HUECO DE ORDENAMIENTO, contado en vez de razonado.
 *
 * Un BLKMAP dice "el archivo X, offset Y, vive en el bloque Z, y Z YA TIENE
 * esos bytes" (ver el comentario de sotfs_attach_block en graph.h). El record
 * baja al plato en el append: wal_append escribe por
 * g_storage.ops->write_block, salteandose el cache de bloques. Los bytes, en
 * cambio, los dejo sotfs_blk_write sucios en RAM (blkdev.c) y no bajan hasta
 * el proximo sotfs_blk_flush, que corre en tres boundaries y nada mas.
 *
 * O sea que entre los dos hay una ventana en la que el WAL promete
 * DURABLEMENTE bytes que no existen en el disco. Un corte de luz ahi no deja
 * un frame torn --el record esta entero y valida-- deja un replay que
 * reengancha un bloque con lo que hubiera antes. Silencioso.
 *
 * Estos contadores dicen cuan real es. Se reportan en sotfs_wal_flush, que es
 * el unico lugar del archivo que afirma ser una frontera de durabilidad. */
void sotfs_wal_log_renamep(uint64_t tx, const char *oldpath,
                           const char *newpath) {
    if (oldpath == NULL || oldpath[0] == '\0') return;
    if (newpath == NULL || newpath[0] == '\0') return;
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_RENAMEP, tx);
    sotos_strlcpy(r.name,  oldpath, SOTFS_WAL_NAME_BYTES);
    sotos_strlcpy(r.name2, newpath, SOTFS_WAL_NAME_BYTES);
    r.blob_len = (uint32_t)strnlen(r.name, SOTFS_WAL_NAME_BYTES);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=renamep %s -> %s\n",
           wal_drop_tag(wrc), (unsigned long)tx, r.name, r.name2);
}

void sotfs_wal_log_blkmap(uint64_t tx, const char *path,
                          const sotfs_wal_blkmap_ent_t *ents, uint32_t n) {
    if (path == NULL || ents == NULL || n == 0) return;
    const uint32_t esz = (uint32_t)sizeof(*ents);
    uint32_t done = 0, recs = 0, dropped = 0;

    {
        extern int sotfs_blk_dirty(int blk);
        for (uint32_t i = 0; i < n; ++i) {
            g_blkmap_named++;
            if (sotfs_blk_dirty(ents[i].disk_blk)) g_blkmap_pending++;
        }
    }

    /* SPLIT, do not truncate.  Every other emitter in this file clamps at
     * SOTFS_WAL_MAX_BLOB and then reports the UNCLAMPED length, so the log says
     * it stored 72410 bytes when it stored 512. A map that silently lost its
     * tail would be worse than the content it replaces: the file would come
     * back with holes and no line saying so. */
    while (done < n) {
        uint32_t chunk = n - done;
        if (chunk > SOTFS_WAL_BLKMAP_PER_REC) chunk = SOTFS_WAL_BLKMAP_PER_REC;
        sotfs_wal_record_t r;
        prep_header(&r, SOTFS_WAL_KIND_BLKMAP, tx);
        sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
        r.blob_len = chunk * esz;
        memcpy(r.blob, &ents[done], (size_t)r.blob_len);
        if (sotfs_wal_append(&r) < 0) dropped++;
        done += chunk;
        recs++;
    }
    /* entries= is the count actually journalled, across all the records this
     * call emitted · there is no second, larger number being hidden here. */
    printf("[wal] %stx=%lu kind=blkmap path=%s entries=%u records=%u\n",
           wal_drop_tag(dropped ? -1 : 0), (unsigned long)tx, path, n, recs);
}

void sotfs_wal_log_link(uint64_t tx, const char *newpath, const char *oldpath) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_LINK, tx);
    r.parent_id = SOTFS_WAL_PARENT_BY_PATH;
    sotos_strlcpy(r.name,  newpath, SOTFS_WAL_NAME_BYTES);
    sotos_strlcpy(r.name2, oldpath, SOTFS_WAL_NAME_BYTES);
    sotfs_wal_append(&r);
    printf("[wal] tx=%lu kind=link %s -> %s\n",
           (unsigned long)tx, r.name, r.name2);
}

void sotfs_wal_log_install(uint64_t tx, const char *path,
                          const void *content, uint32_t len) {
    sotfs_wal_record_t r;
    prep_header(&r, SOTFS_WAL_KIND_INSTALL, tx);
    sotos_strlcpy(r.name, path, SOTFS_WAL_NAME_BYTES);
    uint32_t n = len > SOTFS_WAL_MAX_BLOB ? SOTFS_WAL_MAX_BLOB : len;
    r.blob_len = n;
    memcpy(r.blob, content, n);
    const int wrc = sotfs_wal_append(&r);
    printf("[wal] %stx=%lu kind=install path=%s len=%u\n",
           wal_drop_tag(wrc), (unsigned long)tx, path, len);
}

/*  · per-subsystem WAL writers (PR 1 declared prototypes · PR 3 lands
 * the implementations).  Each builds a v2 outer header for the payload
 * type, CRC-stamps the payload, and appends the frame to the storage
 * backend at g_wal_cursor.  Pre-init mutations are rejected with
 * -EINVAL so the writer is safe to call from any subsystem (PR 4 wires
 * the actual cross-process IPC).
 *
 * Cap check matches sotfs_wal_append's discipline · seq is bumped only
 * after both writes succeed so failed appends don't burn sequence
 * numbers.  Returns:
 *    0       · committed
 *   -EINVAL  · null payload or pre-init
 *   -ENOSPC  · WAL region full
 *   negative · storage backend IO error
 */
static int sotfs_wal_log_payload(uint32_t kind, const void *p, uint32_t len) {
    if (!g_initialised) return -22;
    if (p == NULL || len == 0) return -22;
    /* Same two terms as sotfs_wal_append · this route already respected the
     * region; the device term is what it was missing, and having both in both
     * places is what stops them diverging again. */
    uint64_t cap = g_wal_limit;
    uint64_t devcap = g_storage.ops->capacity_bytes(g_storage.backend_state);
    if (devcap < cap) cap = devcap;

    sotfs_wal_v2_header_t hdr;
    hdr.seq   = g_wal_seq;
    hdr.kind  = kind;
    hdr.len   = (uint32_t)(sizeof(hdr) + len);
    hdr.crc64 = sotfs_crc64(p, len);

    if (g_wal_cursor + hdr.len > cap) {
        if (wal_try_compact("payload") == 0) {
            cap = g_wal_limit;
            if (devcap < cap) cap = devcap;
            hdr.seq = g_wal_seq;
        }
        if (g_wal_cursor + hdr.len > cap) {
            /* Same helper as the FS-record path · the operator sees the wrap
             * regardless of which writer hit the cap first, and sees it once. */
            wal_note_full(g_wal_cursor, hdr.len, cap, kind);
            return -28; /* ENOSPC */
        }
    }

    /* PAYLOAD FIRST, HEADER LAST · same reason as the FS-record path above:
     * the header is the frame's commit marker, and it is the only part the
     * CRC does not cover. Both append routes have to agree or the replay sees
     * two different failure modes depending on which writer torn. */
    int rc = g_storage.ops->write_block(g_storage.backend_state,
                                        g_wal_cursor + sizeof(hdr), p, len);
    if (rc < 0) return rc;
    wal_tear_point(hdr.seq);            /* TEST ONLY · no-op unless built with it */
    rc = g_storage.ops->write_block(g_storage.backend_state,
                                    g_wal_cursor, &hdr, sizeof(hdr));
    if (rc < 0) return rc;
    g_wal_cursor += hdr.len;
    g_wal_seq++;
    /* PR 8 · periodic CHECKPOINT throttle · shared with the FS path.
     * The g_in_checkpoint flag in wal_maybe_checkpoint prevents the
     * CHECKPOINT-driven append from recursively triggering another
     * CHECKPOINT.  Counter includes CHECKPOINT records themselves so
     * the cadence is exactly 1 per 4096 frames. */
    wal_maybe_checkpoint();
    return 0;
}

int sotfs_wal_log_procd_mut(const sotfs_wal_payload_procd_mut_t *p) {
    int rc = sotfs_wal_log_payload(SOTFS_WAL_KIND_PROCD_MUT, p, sizeof(*p));
    if (rc == 0) {
        printf("[wal] kind=procd_mut slot=%u synthetic_pid=%u tier=%u "
               "state=%u pledge=0x%llx\n",
               p->slot, p->synthetic_pid, (unsigned)p->tier,
               (unsigned)p->state, (unsigned long long)p->pledge_mask);
    }
    return rc;
}

int sotfs_wal_log_config(const sotfs_wal_payload_config_t *p) {
    int rc = sotfs_wal_log_payload(SOTFS_WAL_KIND_CONFIG, p, sizeof(*p));
    if (rc == 0)
        printf("[wal] kind=config cfg_id=%lu persona=%lu egress=%lu (%s)\n", (unsigned long)p->cfg_id, (unsigned long)p->persona,
               (unsigned long)p->egress, p->kind ? "revert" : "cambio");
    return rc;
}

/* La ULTIMA configuracion persistente de la mitad VIGENTE del log.  Lee hasta el cursor; un registro con el CRC malo no cuenta. */
int sotfs_wal_last_config(sotfs_wal_payload_config_t *out, uint32_t *total) {
    uint32_t n = 0;
    int found = -2;
    uint64_t off;
    if (!g_initialised || !out) return -22;
    for (off = g_wal_base; off + sizeof(sotfs_wal_v2_header_t) <= g_wal_cursor; ) {
        sotfs_wal_v2_header_t h;
        if (g_storage.ops->read_block(g_storage.backend_state, off, &h, sizeof(h)) < 0) break;
        if (h.seq == 0 || h.len < sizeof(h) || off + h.len > g_wal_cursor) break;
        if (h.kind == (uint32_t)SOTFS_WAL_KIND_CONFIG && h.len - sizeof(h) == sizeof(*out)) {
            sotfs_wal_payload_config_t p;
            if (g_storage.ops->read_block(g_storage.backend_state, off + sizeof(h), &p, sizeof(p)) >= 0 && sotfs_crc64(&p, sizeof(p)) == h.crc64) {
                *out = p; found = 0; n++;
            }
        }
        off += h.len;
    }
    if (total) *total = n;
    return found;
}

int sotfs_wal_log_anomaly_ev(const sotfs_wal_payload_anomaly_ev_t *p) {
    int rc = sotfs_wal_log_payload(SOTFS_WAL_KIND_ANOMALY_EV, p, sizeof(*p));
    if (rc == 0) {
        if (sot_burst_ok(SOT_BURST_WAL_ANOM, (uint64_t)p->pid))
            printf("[wal] kind=anomaly_ev pid=%u kind=%u arg0=%u arg1=%u\n",
                   p->pid, (unsigned)p->kind, p->arg0, p->arg1);
    }
    return rc;
}

int sotfs_wal_log_sotnet_synth(const sotfs_wal_payload_sotnet_synth_t *p) {
    int rc = sotfs_wal_log_payload(SOTFS_WAL_KIND_SOTNET_SYNTH, p, sizeof(*p));
    if (rc == 0) {
        printf("[wal] kind=sotnet_synth src_slot=%u dst_ip=0x%x:%u bytes=%u\n",
               p->src_slot, p->dst_ip_be,
               (unsigned)p->dst_port_be, p->bytes_redirected);
    }
    return rc;
}

int sotfs_wal_log_checkpoint(const sotfs_wal_payload_checkpoint_t *p) {
    int rc = sotfs_wal_log_payload(SOTFS_WAL_KIND_CHECKPOINT, p, sizeof(*p));
    if (rc == 0) {
        printf("[wal] kind=checkpoint epoch_seq=%lu simreboot_count=%u "
               "shutdown_reason=%u total_records=%lu\n",
               (unsigned long)p->epoch_seq, p->simreboot_count,
               p->shutdown_reason, (unsigned long)p->total_records);
    }
    return rc;
}
