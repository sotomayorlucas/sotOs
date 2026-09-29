/* Host unit test for the typing-cadence aggregator (Hito 1 · classifier input).
 *
 *   cc -I include src/sottrace/trace.c src/sottrace/cadence.c \
 *      src/test/sottrace_cadence_unit/sottrace_cadence_unit.c -o /tmp/cad && /tmp/cad
 *
 * Drives the aggregator with an injected clock (1 tick = 1 ns) so the two
 * populations are exercised deterministically, and asserts that what comes out
 * actually separates them — a test that only checked "an event was emitted"
 * would pass even if the features were useless.
 */
#include <sottrace/trace.h>
#include <sottrace/cadence.h>
#include <sotguard/event.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>

#define MS 1000000ULL          /* ns ticks */
#define US 1000ULL

/* Type `s` with a fixed gap between bytes, starting at *t.
 *
 * `per_key` picks the population: 1 = an interactive client, one inbound
 * segment per keystroke; 0 = a script, the whole line in a single write.  Both
 * also feed the consumption side, because that is what the canary shell sees
 * either way.  36 / n+36 approximate the AES-GCM framing of an SSH packet. */
static void type_line(uint16_t conn, const char *s, uint64_t gap, uint64_t *t, int per_key)
{
    size_t n = strlen(s);
    if (!per_key) sottrace_cadence_segment_at(conn, (uint32_t)(n + 36), *t);
    for (const char *p = s; *p; ++p) {
        if (per_key) sottrace_cadence_segment_at(conn, 36, *t);
        sottrace_cadence_byte_at(conn, (uint8_t)*p, *t);
        *t += gap;
    }
}

/* Newest-first scan for the Nth cadence event of a connection (0 = newest). */
static int find_cadence(uint16_t conn, int nth, sotguard_event_t *out)
{
    sotguard_event_t buf[64];
    uint32_t total = 0;
    uint32_t n = sottrace_peek_recent(buf, 64, &total);
    int seen = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (buf[i].type != SG_EV_INPUT_CADENCE || buf[i].conn_id != conn) continue;
        /* consumption-side LINES only · arrival segments are a different sample
         * and carry none of the per-line fields these assertions check */
        if (buf[i].detail.cadence.flags & SOT_CAD_F_SEGMENT) continue;
        if (seen++ == nth) { *out = buf[i]; return 1; }
    }
    return 0;
}

int main(void)
{
    int fail = 0;
    sottrace_cadence_reset_all();
    for (int s = 0; s < SOTTRACE_MAX_SLOTS; ++s) sottrace_reset_slot(s);

    /* ---- a person at a keyboard: real gaps, one correction, real think time ---- */
    uint64_t t = 1000 * MS;
    type_line(11, "cat /etc/passwd\r", 150 * MS, &t, 1);  t += 2200 * MS;
    type_line(11, "ls -la /root\r",    170 * MS, &t, 1);  t += 3100 * MS;
    type_line(11, "id\r",              130 * MS, &t, 1);  t += 1800 * MS;
    type_line(11, "unme", 140 * MS, &t, 1);
    sottrace_cadence_byte_at(11, 0x7F, t); t += 400 * MS;   /* noticed the typo */
    type_line(11, "ame -a\r", 160 * MS, &t, 1);

    /* ---- an agent: each whole line is already in the ring when the shell reads ---- */
    uint64_t a = 1000 * MS;
    type_line(22, "cat /etc/passwd\r", 2 * US, &a, 0);  a += 2400 * MS;
    type_line(22, "ls -la /root\r",    2 * US, &a, 0);  a += 2600 * MS;
    type_line(22, "id\r",              2 * US, &a, 0);  a += 2500 * MS;
    type_line(22, "uname -a\r",        2 * US, &a, 0);

    sotguard_event_t human, agent;
    if (!find_cadence(11, 0, &human)) { printf("FAIL · no cadence event for the human\n"); return 1; }
    if (!find_cadence(22, 0, &agent)) { printf("FAIL · no cadence event for the agent\n"); return 1; }

    /* both submitted a line of the same length */
    if (!(human.detail.cadence.flags & SOT_CAD_F_LINE_END) ||
        !(agent.detail.cadence.flags & SOT_CAD_F_LINE_END)) {
        printf("FAIL · LINE_END not set\n"); fail = 1;
    }
    if (agent.detail.cadence.bytes != 9) {
        printf("FAIL · agent bytes=%llu (expected 9)\n",
               (unsigned long long)agent.detail.cadence.bytes); fail = 1;
    }
    if (human.detail.cadence.backspaces != 1) {
        printf("FAIL · backspace not counted (%u)\n", human.detail.cadence.backspaces); fail = 1;
    }
    if (agent.detail.cadence.backspaces != 0) {
        printf("FAIL · agent should have no corrections\n"); fail = 1;
    }

    /* the point of the whole feature: the shapes must be far apart */
    double h_span = (double)human.detail.cadence.span_ticks;
    double a_span = (double)agent.detail.cadence.span_ticks;
    if (!(h_span > a_span * 100.0)) {
        printf("FAIL · spans do not separate: human=%.0f agent=%.0f\n", h_span, a_span); fail = 1;
    }
    double h_gap = (double)human.detail.cadence.max_gap_ticks;
    double a_gap = (double)agent.detail.cadence.max_gap_ticks;
    if (!(h_gap > a_gap * 100.0)) {
        printf("FAIL · max gaps do not separate: human=%.0f agent=%.0f\n", h_gap, a_gap); fail = 1;
    }

    /* per-byte pace: the frequency-free feature the classifier actually uses */
    double h_pace = h_span / (double)human.detail.cadence.bytes;
    double a_pace = a_span / (double)agent.detail.cadence.bytes;
    printf("INFO · per-byte pace  human=%.0f ticks  agent=%.0f ticks  ratio=%.0fx\n",
           h_pace, a_pace, a_pace > 0 ? h_pace / a_pace : 0.0);

    /* ---- the FIRST line of a session has no idle baseline (must be 0, not junk) ---- */
    sotguard_event_t first_line;
    int oldest = -1;
    for (int k = 0; k < 64; ++k) {
        sotguard_event_t probe;
        if (!find_cadence(22, k, &probe)) break;
        first_line = probe;          /* peek is newest-first, so the last hit is the oldest */
        oldest = k;
    }
    if (oldest < 0) { printf("FAIL · no agent lines found\n"); return 1; }
    if (first_line.detail.cadence.idle_ticks != 0) {
        printf("FAIL · first line reported idle=%llu (expected 0)\n",
               (unsigned long long)first_line.detail.cadence.idle_ticks); fail = 1;
    }
    /* ...but a second line must measure the think time between them */
    a += 3000 * MS;
    type_line(22, "id\r", 2 * US, &a, 0);
    sotguard_event_t agent2;
    if (!find_cadence(22, 0, &agent2)) { printf("FAIL · no second agent line\n"); return 1; }
    if (agent2.detail.cadence.idle_ticks < 2900 * MS) {
        printf("FAIL · idle not measured between lines (%llu)\n",
               (unsigned long long)agent2.detail.cadence.idle_ticks); fail = 1;
    }

    /* ---- a runaway line must flush instead of growing without bound ---- */
    uint64_t r = 1;
    for (int i = 0; i < SOTTRACE_CADENCE_MAXLINE + 5; ++i)
        sottrace_cadence_byte_at(33, 'x', r += US);
    sotguard_event_t big;
    if (!find_cadence(33, 0, &big)) { printf("FAIL · runaway line never flushed\n"); fail = 1; }
    else if (!(big.detail.cadence.flags & SOT_CAD_F_TRUNCATED)) {
        printf("FAIL · runaway flush not marked TRUNCATED\n"); fail = 1;
    }

    /* ---- closing a session must not lose a line left unsubmitted ---- */
    uint64_t c = 1;
    type_line(44, "whoami", 100 * MS, &c, 1);        /* no CR */
    sottrace_cadence_close(44, c);
    sotguard_event_t part;
    if (!find_cadence(44, 0, &part)) { printf("FAIL · unsubmitted line lost on close\n"); fail = 1; }
    else if (part.detail.cadence.flags & SOT_CAD_F_LINE_END) {
        printf("FAIL · unsubmitted line marked as a submitted command\n"); fail = 1;
    }

    /* conn_id 0 is the free-slot marker · must be ignored, not crash */
    sottrace_cadence_byte_at(0, 'x', 1);
    sottrace_cadence_close(0, 2);

    /* ---- hand the whole thing to the host classifier, oldest-first ----
     * This is the real chain: C aggregator -> C JSON formatter -> Python.
     * tools/agent_classify.py must separate conn 11 from conn 22 off this file. */
    {
        sotguard_event_t all[128];
        uint32_t total = 0;
        uint32_t n = sottrace_peek_recent(all, 128, &total);
        FILE *jf = fopen("/tmp/sottrace_cadence_sample.ndjson", "w");
        if (!jf) { printf("FAIL · cannot write the cadence sample\n"); fail = 1; }
        else {
            for (int i = (int)n - 1; i >= 0; --i) {      /* peek is newest-first */
                if (all[i].type != SG_EV_INPUT_CADENCE) continue;
                char jl[512];
                sottrace_format_json(jl, sizeof jl, &all[i]);
                fprintf(jf, "%s\n", jl);
            }
            fclose(jf);
        }
    }

    printf("sottrace_cadence_unit %s\n", fail ? "FAIL" : "OK (separation/backspace/idle/truncate/close verified)");
    return fail;
}
