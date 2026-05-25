/*
 * sotGuard · event bus ring buffer implementation.
 *
 * Static storage, no locking (orch is single-threaded).  Producer writes
 * at g_head, advancing mod SOTGUARD_RING_CAPACITY.  Consumers peek the
 * most-recent N entries via sotguard_recent(); read order is newest-first
 * so correlation rules can short-circuit on the freshest hits.
 *
 * Overflow semantics: lossy.  Once g_total >= SOTGUARD_RING_CAPACITY the
 * head index laps and overwrites the oldest entry.  Rules MUST tolerate
 * gaps.
 */
#include <sotguard/event.h>

static sotguard_event_t g_ring[SOTGUARD_RING_CAPACITY];
static size_t           g_head;   /* next slot to write */
static uint64_t         g_total;  /* monotonic emit counter */

void
sotguard_event_init(void)
{
    for (size_t i = 0; i < SOTGUARD_RING_CAPACITY; i++) {
        g_ring[i] = (sotguard_event_t){0};
    }
    g_head = 0;
    g_total = 0;
}

int
sotguard_emit(const sotguard_event_t *ev)
{
    if (ev == NULL) {
        return -1;
    }
    if (ev->type == SG_EV_NONE || ev->type > SG_EV_HONEY_READ) {
        return -1;
    }

    g_ring[g_head] = *ev;
    g_head = (g_head + 1) % SOTGUARD_RING_CAPACITY;
    g_total++;
    return 0;
}

size_t
sotguard_recent(sotguard_event_t *out, size_t want)
{
    if (out == NULL || want == 0) {
        return 0;
    }

    /* Number of valid entries currently in the ring.  Before the first
     * lap, only g_total slots are populated; after, the full capacity. */
    size_t valid = (g_total < SOTGUARD_RING_CAPACITY)
                       ? (size_t)g_total
                       : SOTGUARD_RING_CAPACITY;
    if (want > valid) {
        want = valid;
    }

    /* Walk backwards from the slot just before g_head, newest-first. */
    size_t idx = g_head;
    for (size_t i = 0; i < want; i++) {
        idx = (idx == 0) ? (SOTGUARD_RING_CAPACITY - 1) : (idx - 1);
        out[i] = g_ring[idx];
    }
    return want;
}

uint64_t
sotguard_total_emitted(void)
{
    return g_total;
}
