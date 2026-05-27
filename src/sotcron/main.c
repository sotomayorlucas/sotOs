/* sotOs · sotcron · Path D process · cron-like scheduler.
 *
 * argv[0] = "sotOs-sotcron"
 * argv[1] = listen EP slot
 * argv[2] = sotinit listen EP slot (PR 8 · 0 if sotinit was not configured)
 *
 * PR 7 · scaffold + TSC calibration + idle poll loop.
 * PR 8 · OnCalendar / OnUnitActiveSec parsers + fire dispatch into sotinit
 *        via SOTINIT_OP_ACTIVATE.  Each fire packs the target unit name in
 *        MR(2..9) (64 bytes, 8 chars per word) so sotinit's listen loop can
 *        memcpy the name and run sotinit_activate_service.
 *
 * sotcron is the systemd-style timer scheduler · sibling of sotinit / procd
 * in the Path D layout.  PR 9 will add the operator-driven query loop
 * (SOTCRON_OP_LIST / SOTCRON_OP_FIRE_NOW) on top of this PR 8 baseline.
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §4.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sel4/sel4.h>

#include <sotinit/proto.h>
#include <sotcron/timer.h>

extern void sotcron_tsc_calibrate(void);
extern uint64_t sotcron_tsc_now(void);
extern uint64_t g_tsc_per_second;
extern uint64_t g_boot_tsc;

/* PR 8 · timer registry + parsers · scan.c / calendar.c. */
extern sotcron_timer_t g_timers[SOTCRON_MAX_TIMERS];
extern uint32_t g_timer_count;
extern int sotcron_scan(void);
extern uint64_t sotcron_compute_next_calendar(const sotcron_calendar_spec_t *,
                                               uint64_t);

/* sotinit's listen EP in sotcron's CSpace · set from argv[2] in main().
 * 0 means root either did not configure sotinit or the mint failed ·
 * sotcron_process_timers skips the seL4_Call and emits a SKIPPED line so
 * the per-tick walk is still observable. */
static seL4_CPtr g_sotinit_ep = 0;

/* Fire every timer whose next_fire_tsc has elapsed.  For each fire:
 *
 *   1. Pack SOTINIT_OP_ACTIVATE into MR(0), zero MR(1), then memcpy the
 *      target_unit (64 bytes) into MR(2..9).  Total = 10 words · well
 *      under the 120-word MR budget so no SHM scratch is required.
 *   2. seL4_Call sotinit · sotinit's listen loop demuxes ACTIVATE and
 *      runs sotinit_activate_service for the named unit.  Reply is the
 *      sotinit_reply_t triple (result / state / procd_slot) which we log
 *      but don't currently store back into the timer (the registry's
 *      last_fire_tsc is the only post-fire state we track today).
 *   3. Recompute next_fire_tsc based on kind: interval timers add the
 *      stored interval_tsc; calendar timers re-run compute_next_calendar.
 *
 * Failure paths just log · the scheduler keeps walking the rest of the
 * registry so one bad timer doesn't stall the cadence. */
void sotcron_process_timers(uint64_t now_tsc) {
    for (uint32_t i = 0; i < g_timer_count; i++) {
        sotcron_timer_t *t = &g_timers[i];
        if (t->next_fire_tsc > now_tsc) continue;

        seL4_SetMR(0, SOTINIT_OP_ACTIVATE);
        seL4_SetMR(1, 0);
        for (int j = 0; j < 8; j++) {
            uint64_t w = 0;
            memcpy(&w, &t->target_unit[j * 8], 8);
            seL4_SetMR(2 + j, w);
        }
        seL4_MessageInfo_t mi = seL4_MessageInfo_new(0, 0, 0, 10);
        seL4_MessageInfo_t reply;
        if (g_sotinit_ep) {
            reply = seL4_Call(g_sotinit_ep, mi);
            int rc = (int)seL4_GetMR(0);
            if (rc == 0) {
                printf("[sotcron] fire %s · target=%s\n", t->name, t->target_unit);
            } else {
                printf("[sotcron] fire %s FAILED rc=%d · target=%s\n",
                       t->name, rc, t->target_unit);
            }
        } else {
            printf("[sotcron] fire %s SKIPPED · no sotinit EP · target=%s\n",
                   t->name, t->target_unit);
        }
        t->last_fire_tsc = now_tsc;
        if (t->kind == TIMER_KIND_CALENDAR) {
            t->next_fire_tsc = sotcron_compute_next_calendar(&t->calendar_spec, now_tsc);
        } else {
            t->next_fire_tsc = now_tsc + t->interval_tsc;
        }
        (void)reply;
    }
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    g_sotinit_ep        = (argc > 2) ? (seL4_CPtr)atol(argv[2]) : 0;
    printf("[sotcron] alive · ep=%lu sotinit_ep=%lu\n",
           (unsigned long)listen_ep, (unsigned long)g_sotinit_ep);

    sotcron_tsc_calibrate();

    /* PR 8 · populate the timer registry from the rodata-bundled .timer
     * units (scan.c).  sotcron_scan also seeds g_boot_tsc with the
     * post-calibration TSC reading so subsequent next_fire_tsc deltas are
     * meaningful · the calibrate path samples g_boot_tsc too but the scan
     * pass refreshes it so the smoke log "next_fire=+Ns" deltas read as
     * small positive integers. */
    sotcron_scan();

    uint64_t last_poll = sotcron_tsc_now();
    uint64_t poll_interval = g_tsc_per_second;
    printf("[sotcron] polling loop entering · interval=1s\n");

    while (1) {
        uint64_t now = sotcron_tsc_now();
        if (now - last_poll >= poll_interval) {
            sotcron_process_timers(now);
            last_poll = now;
        }
        seL4_Yield();
    }
    return 0;
}
