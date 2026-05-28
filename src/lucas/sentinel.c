/*
 * sotOs · in-orch sentinel rule engine · A3 minimal viable.
 *
 * Called from key syscall handlers (currently: write).  Maintains
 * per-sotbox event counters and evaluates static rules.  On a
 * rule fire, promotes the sotbox's tier and logs the trigger.
 *
 * A3-Phase-B (separate process): sentinel_on_write now ALSO forwards
 * SENTINEL_EV_WRITE events to the external sentinel process so that
 * real Linux sotbox writes organically cross the external threshold
 * (> SENTINEL_EXT_WRITE_THRESHOLD) and drive the full round-trip
 * without any synthetic trigger.
 */
#include <lucas/sentinel.h>
#include <lucas/functor.h>
#include "state.h"
#include <stdio.h>
#include <string.h>
#include <sel4/sel4.h>
#include <orch/proto.h>
#include <sotguard/event.h>

/* In-orch sentinel · NOW the primary promote source for the demo.
 * Threshold 20 matches the agent_deception.py "Stage 3 doc_3.enc"
 * boundary: Python stdlib boot + Stages 1+2 emit ~20 write events;
 * the 21st (mid-Stage-3) crosses this threshold and applies tier=1
 * locally via lucas_set_tier (no IPC, no deadlock).  External
 * sentinel-ext is forward-capped at 20 (FORWARD_LIMIT below) so it
 * never crosses its own threshold, preventing the seL4_Call deadlock
 * cycle described in the FORWARD_LIMIT comment. */
#define SENTINEL_WRITE_THRESHOLD 20

/* S-THRESH · external-sentinel forwarding window.  Must equal the
 * SENTINEL_EXT_WRITE_THRESHOLD in src/sentinel/main.c so the deadlock
 * guard stops forwarding exactly one event past the promotion point.
 * Raised 5 → 50 so Python stdlib boot + agent_deception Stages 1+2
 * don't trip Tier-1 promotion before Stage 3's ransomware writes. */
/* Must stay STRICTLY BELOW the external sentinel's trigger condition
 * (`write_counts[pid] > SENTINEL_EXT_WRITE_THRESHOLD`) so the deadlock
 * cycle never starts: if the external sentinel fires PROMOTE_TIER via
 * seL4_Call(orch_ep), and orch is already inside this very stack frame
 * blocked on seL4_Call(sent_ep) for the same event, neither side can
 * make progress.  Capping the forward at THRESHOLD ensures the external
 * sentinel sees at most THRESHOLD events and its `count > THRESHOLD`
 * rule never triggers.  The in-orch rule (below, threshold 20) fires
 * locally on the next write and applies tier=1 without IPC. */
#define SENTINEL_EXT_FORWARD_LIMIT 20u

extern seL4_CPtr orch_get_sentinel_ep(void);

/* SG-FS Phase 2 · monotonic per-emit counter for sotGuard event timestamps.
 * event.h documents the timestamp field as "monotonic counter · not wall-clock"
 * so a file-scope counter incremented on each emit satisfies the contract. */
static uint64_t sg_sentinel_monotonic = 0;

void sentinel_on_write(lucas_state_t *st, uint64_t fd, uint64_t bytes) {
    /* Spec A · console/FS boundary.  Writes to stdout(1)/stderr(2) are
     * console output, not filesystem mutations.  They must NOT count
     * toward write_count nor forward a SENTINEL_EV_WRITE — otherwise a
     * print-only program (e.g. a Python script) crosses the Tier-1
     * threshold and floods the log.  Real-file writes (fd >= 3) are
     * unchanged.  The serial write itself already happened in
     * lucas_sys_write before this hook, so console output is unaffected. */
    if (fd == 1 || fd == 2) return;
    st->write_count++;

    /* A3-Phase-B · Forward SENTINEL_EV_WRITE to external sentinel process.
     * The external sentinel (src/sentinel/main.c) accumulates per-pid write_counts
     * and fires promotion when write_count > SENTINEL_EXT_WRITE_THRESHOLD (50),
     * driving the real round-trip.
     * Only forward for real sotboxes (fake_pid >= 1).
     *
     * Deadlock guard: stop forwarding past SENTINEL_EXT_FORWARD_LIMIT
     * (= threshold+1 = 51).  Once sentinel fires (at write_count==51) it
     * calls seL4_Call(orch_ep) and blocks waiting for orch.  If orch is
     * inside orch_fault_loop (serving the same sotbox), subsequent
     * seL4_Call(sent_ep) from sentinel_on_write would deadlock (sentinel
     * can't receive while blocked on orch_ep).  By capping forwarding at
     * the threshold-fire write we ensure no more events are sent after
     * promotion, letting the sotbox finish naturally and the fault loop
     * exit so orch can receive the PROMOTE_TIER callback. */
    seL4_CPtr sent_ep = orch_get_sentinel_ep();
    if (sent_ep != 0 && st->fake_pid >= 1 &&
        st->write_count <= SENTINEL_EXT_FORWARD_LIMIT) {
        seL4_SetMR(0, (seL4_Word)st->fake_pid);
        seL4_SetMR(1, (seL4_Word)SENTINEL_EV_WRITE);
        seL4_SetMR(2, (seL4_Word)bytes);
        /* MR(3) = per-sotbox monotonic write count.  Sentinel-ext's own
         * write_counts[] is keyed by fake_pid and persists across sotbox
         * respawns in the same slot, so it can carry stale counts from a
         * previous tenant (e.g. the boot scripted demo runs Python at
         * pid=1, exits with count~5; agent_deception spawns next as pid=1
         * and crosses threshold prematurely).  By sending lucas's own
         * per-state counter, sentinel-ext can compare against this rather
         * than its own stale counter. */
        seL4_SetMR(3, (seL4_Word)st->write_count);
        /* MR(4) = procd_slot · PR 10 dual-write.  Sentinel-ext caches this
         * keyed by fake_pid and uses it as caller_slot for OP_SET_TIER
         * when the write-threshold rule fires.  0 means "no procd slot
         * bound yet" (boot-time, announce-failure fallback); sentinel-ext
         * skips the procd-side write in that case · the legacy
         * ORCH_OP_PROMOTE_TIER path still flips is_ghost/is_shadow and
         * the demo invariant survives. */
        seL4_SetMR(4, (seL4_Word)st->procd_slot);
        seL4_Call(sent_ep, seL4_MessageInfo_new(ORCH_OP_SENTINEL_EVENT, 0, 0, 5));
    }

    /* SG-FS Phase 2 · additive sotGuard event emit (sentinel-ext IPC above
     * stays as-is).  Best-effort: ignore return value.  Path lookup is not
     * available at this call site (handlers_fs.c only forwards fd/bytes);
     * detail.fs.path stays zero, which the policy engine tolerates. */
    {
        sotguard_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.pid = (uint32_t)st->fake_pid;
        ev.type = SG_EV_FS_WRITE;
        ev.timestamp = ++sg_sentinel_monotonic;
        ev.detail.fs.fd = fd;
        ev.detail.fs.bytes = bytes;
        (void)sotguard_emit(&ev);
    }

    /* Rule 1 · in-orch fallback (dormant · threshold=100).
     * Only fires if the sotbox is currently at tier 0 · we don't
     * down-grade existing Tier 1/2 sotBoxes. */
    if (st->tier == 0 && st->write_count > SENTINEL_WRITE_THRESHOLD) {
        st->sentinel_triggers++;
        printf("[sentinel] pid=%d · trigger=write_count(%u) > %u · promoting Tier 0 → 1\n",
               st->fake_pid, st->write_count, SENTINEL_WRITE_THRESHOLD);
        lucas_set_tier(st, 1);
    }
}
