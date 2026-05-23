/*
 * sotOs · in-orch sentinel rule engine · A3 minimal viable.
 *
 * Called from key syscall handlers (currently: write).  Maintains
 * per-sotbox event counters and evaluates static rules.  On a
 * rule fire, promotes the sotbox's tier and logs the trigger.
 *
 * Separate sentinel process is A3-Phase-B · keeps the same
 * call sites here; we just replace the body of sentinel_evaluate
 * with a notification send.
 */
#include <lucas/sentinel.h>
#include <lucas/functor.h>
#include "state.h"
#include <stdio.h>

#define SENTINEL_WRITE_THRESHOLD 100   /* C2-B · raised so sentinel-ext drives promotion; was 5 */

void sentinel_on_write(lucas_state_t *st, uint64_t fd, uint64_t bytes) {
    (void)fd; (void)bytes;
    st->write_count++;

    /* Rule 1 · write_count > THRESHOLD → promote tier 0 → 1.
     * Only fires if the sotbox is currently at tier 0 · we don't
     * down-grade existing Tier 1/2 sotBoxes. */
    if (st->tier == 0 && st->write_count > SENTINEL_WRITE_THRESHOLD) {
        st->sentinel_triggers++;
        printf("[sentinel] pid=%d · trigger=write_count(%u) > %u · promoting Tier 0 → 1\n",
               st->fake_pid, st->write_count, SENTINEL_WRITE_THRESHOLD);
        lucas_set_tier(st, 1);
    }
}
