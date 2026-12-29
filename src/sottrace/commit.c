/* sotOs · el contrato esta en include/sottrace/commit.h */
#include <sottrace/commit.h>
#include <sottrace/trace.h>
#include <sotos/sha256.h>
#include <stdbool.h>
#include <string.h>

static struct {
    sottrace_commit_sink_t sink;
    uint64_t       tail[SOTTRACE_NRINGS];
    uint64_t       seen;                /* el ultimo id que habia la vez pasada */
    uint8_t        prev[SOTOS_SHA256_DIGEST_SIZE];
    bool           open;                /* hay un lote sin sacar */
    sotos_sha256_t sha;
    uint64_t       last_id, events, lost, due;
} g_c;

static uint64_t tsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static bool flood(const sotguard_event_t *e) { return e->type == SG_EV_SYSCALL_ENTER || e->type == SG_EV_SYSCALL_EXIT; }

/* El evento sin resumir de menor id entre todos los anillos, o NULL.  El id sale de un contador unico. */
static const sotguard_event_t *next(void)
{
    const sotguard_event_t *best = NULL;
    int from = 0;
    for (int r = 0; r < SOTTRACE_NRINGS; ++r) {
        const sottrace_ring_t *f = sottrace_ring(r);
        const uint64_t head = __atomic_load_n(&f->head_seq, __ATOMIC_ACQUIRE);
        if (head - g_c.tail[r] > SOTTRACE_RING_N) {
            g_c.lost += head - g_c.tail[r] - SOTTRACE_RING_N;
            g_c.tail[r] = head - SOTTRACE_RING_N;
        }
        while (g_c.tail[r] < head && flood(&f->entries[g_c.tail[r] & (SOTTRACE_RING_N - 1)])) g_c.tail[r]++;
        if (g_c.tail[r] == head) continue;
        const sotguard_event_t *e = &f->entries[g_c.tail[r] & (SOTTRACE_RING_N - 1)];
        if (!best || e->id < best->id) { best = e; from = r; }
    }
    if (best) g_c.tail[from]++;
    return best;
}

static void fold(void)
{
    char line[SOTTRACE_JSON_LINE_MAX];
    const sotguard_event_t *e;
    while ((e = next()) != NULL) {
        if (!g_c.open) {
            g_c.open = true;
            g_c.events = 0;
            g_c.due = tsc() + SOTTRACE_COMMIT_TICKS;
            sotos_sha256_init(&g_c.sha);
#ifndef MUT_COMMIT_UNCHAINED    /* cada lote se compromete solo: sacar uno entero no se nota en los demas */
            sotos_sha256_update(&g_c.sha, g_c.prev, sizeof g_c.prev);
#endif
        }
        sottrace_format_json(line, sizeof line, e);
        sotos_sha256_update(&g_c.sha, line, strlen(line));
        sotos_sha256_update(&g_c.sha, "\n", 1);
        g_c.last_id = e->id;
        g_c.events++;
    }
}

static void before_reset(int ring_idx)
{
#ifndef MUT_COMMIT_RESET_BLIND   /* la celda reusada se lleva lo que faltaba resumir */
    if (g_c.sink) fold();
#endif
    g_c.tail[ring_idx] = 0;
}

void sottrace_set_commit_sink(sottrace_commit_sink_t sink)
{
    memset(&g_c, 0, sizeof g_c);
    g_c.sink = sink;
    sottrace_set_reset_hook(before_reset);
}

void sottrace_commit_tick(void)
{
    if (!g_c.sink) return;
    const uint64_t last = sottrace_last_id();
    if (last != g_c.seen) { g_c.seen = last; fold(); }
    if (!g_c.open || (int64_t)(tsc() - g_c.due) < 0) return;

    sottrace_commit_t c = { .last_id = g_c.last_id, .events = g_c.events, .lost = g_c.lost };
    sotos_sha256_t sha = g_c.sha;       /* una copia: si no sale, el lote sigue abierto */
    sotos_sha256_final(&sha, c.sha);
    const int rc = g_c.sink(&c);
    if (rc == SOTTRACE_COMMIT_NO_CHANNEL) { g_c.sink = NULL; return; }
#ifndef MUT_COMMIT_FORGETS              /* da por sacado un lote que no salio */
    if (rc != 0) { g_c.due = tsc() + SOTTRACE_COMMIT_TICKS; return; }
#endif
    memcpy(g_c.prev, c.sha, sizeof g_c.prev);
    g_c.open = false;
    g_c.lost = 0;
}
