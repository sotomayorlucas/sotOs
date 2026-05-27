/* sotOs · sotcron · Path D process · cron-like scheduler.
 *
 * argv[0] = "sotOs-sotcron"
 * argv[1] = listen EP slot
 *
 * PR 7: scaffold + TSC calibration + idle poll loop. PR 8 wires fire dispatch.
 *
 * sotcron is the systemd-style timer scheduler · sibling of sotinit / procd
 * in the Path D layout.  Once PR 8 lands sotcron will own a registry of
 * .timer units (OnCalendar / OnUnitActiveSec) and forward fire events to
 * sotinit's listen EP via SOTINIT_OP_ACTIVATE (NBSend, no reply).  PR 9 adds
 * the operator-driven query loop (SOTCRON_OP_LIST / SOTCRON_OP_FIRE_NOW).
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §4.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sel4/sel4.h>

extern void sotcron_tsc_calibrate(void);
extern uint64_t sotcron_tsc_now(void);
extern uint64_t g_tsc_per_second;

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    printf("[sotcron] alive · ep=%lu\n", (unsigned long)listen_ep);

    sotcron_tsc_calibrate();

    uint64_t last_poll = sotcron_tsc_now();
    uint64_t poll_interval = g_tsc_per_second;
    printf("[sotcron] polling loop entering · interval=1s\n");

    while (1) {
        uint64_t now = sotcron_tsc_now();
        if (now - last_poll >= poll_interval) {
            /* PR 8: sotcron_process_timers(now); */
            last_poll = now;
        }
        seL4_Yield();
    }
    return 0;
}
