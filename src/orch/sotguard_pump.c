/*
 * sotGuard policy pump · Phase 3 observation.
 *
 * Periodically polls the sotguard event ring, runs each recent event
 * through the policy engine, and logs any verdict.  Promotion decisions
 * stay inline in the existing trigger sites; this pump is purely an
 * observation layer that proves the bus + engine wire up end-to-end.
 *
 * Phase 4 will move promotion to be driven by these verdicts.
 *
 * H5 · the pump keeps a cursor into the bus (sotguard_since), so each event
 * reaches the engine exactly once and oldest first.  It used to re-read the
 * newest 16 events on every tick, which replayed the same writes into the
 * burst counter.  It ticks from orch_fault_loop too: that is where the
 * attacker's syscalls are served, and the main IPC loop alone almost never
 * reached a tick during a session.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

#include <sotguard/event.h>
#include <sotguard/engine.h>

#include "sotguard_pump.h"

/* Events handed to the engine per tick.  A tick that finds more drains them
 * in several passes; the ring itself holds SOTGUARD_RING_CAPACITY. */
#define SG_PUMP_BATCH 32

static uint64_t g_cursor;

void sotguard_pump_init(void)
{
    sotguard_engine_init();
    g_cursor = sotguard_total_emitted();
}

void sotguard_pump_tick(void)
{
    sotguard_event_t buf[SG_PUMP_BATCH];
    uint64_t lost = 0;
    size_t n;
    if (g_cursor == sotguard_total_emitted()) {
        return;                         /* nothing new · the common case */
    }
    while ((n = sotguard_since(&g_cursor, buf, SG_PUMP_BATCH, &lost)) > 0) {
        for (size_t i = 0; i < n; ++i) {
            sotguard_rule_result_t verdict;
            memset(&verdict, 0, sizeof(verdict));
            if (sotguard_engine_eval(&buf[i], &verdict)) {
                printf("[sotguard] verdict: rule=%u pid=%u target_tier=%u %s\n",
                       (unsigned)verdict.rule,
                       (unsigned)verdict.pid,
                       (unsigned)verdict.target_tier,
                       verdict.reason);
            }
        }
    }
    if (lost) {
        printf("[sotguard] pump: %lu events overwritten before evaluation\n",
               (unsigned long)lost);
    }
}
