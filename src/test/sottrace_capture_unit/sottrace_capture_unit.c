#include <sottrace/trace.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
int main(void) {
    const char *a = "GET /admin HTTP/1.0\r\n";
    sottrace_capture_append(7, SOTTRACE_DIR_IN, (const uint8_t*)a, (uint32_t)strlen(a));
    sottrace_capture_append(7, SOTTRACE_DIR_IN, (const uint8_t*)"x", 1);
    const sottrace_capture_t *c = sottrace_capture_get(7);
    assert(c && c->len == strlen(a) + 1 && c->dropped == 0);
    assert(memcmp(c->buf, a, strlen(a)) == 0);
    static uint8_t big[SOTTRACE_CAPTURE_CAP + 100];
    memset(big, 'A', sizeof(big));
    sottrace_capture_append(9, SOTTRACE_DIR_IN, big, sizeof(big));
    c = sottrace_capture_get(9);
    assert(c && c->len == SOTTRACE_CAPTURE_CAP && c->dropped == 100);
    /* OUT stream is independent of the IN stream on a given conn. */
    sottrace_capture_append(5, SOTTRACE_DIR_OUT, (const uint8_t*)"resp", 4);
    assert(sottrace_capture_get(5)->len_out == 4 && sottrace_capture_get(5)->len == 0);
    sottrace_capture_release(7);
    assert(sottrace_capture_get(7) == NULL);
    for (int id = 100; id < 100 + SOTTRACE_CAPTURE_SLOTS + 1; ++id)
        sottrace_capture_append((uint16_t)id, SOTTRACE_DIR_IN, (const uint8_t*)"z", 1);
    assert(sottrace_capture_get(100) == NULL);                          /* oldest evicted */
    assert(sottrace_capture_get(100 + SOTTRACE_CAPTURE_SLOTS) != NULL);  /* newest kept */

    /* ---- clear the table so the two cases below start from a known state --- */
    for (int id = 1; id < 1000; ++id) sottrace_capture_release((uint16_t)id);

    /* CASE 1 · a zero-length append must not claim a slot.
     *
     * It used to: find_or_bind ran BEFORE the `len == 0` guard, so an empty
     * append memset 128 KiB and evicted a live transcript without recording a
     * single byte. The product reaches it — orch appends `sent`, which is 0
     * whenever the first tcp_send_data on a live-but-unsendable conn returns
     * <= 0. */
    for (int id = 200; id < 200 + SOTTRACE_CAPTURE_SLOTS; ++id)
        sottrace_capture_append((uint16_t)id, SOTTRACE_DIR_IN, (const uint8_t*)"z", 1);
    sottrace_capture_append(299, SOTTRACE_DIR_IN, (const uint8_t*)"", 0);
    assert(sottrace_capture_get(299) == NULL);   /* took no slot */
    assert(sottrace_capture_get(200) != NULL);   /* and evicted nobody */

    for (int id = 1; id < 1000; ++id) sottrace_capture_release((uint16_t)id);

    /* CASE 2 · the victim is the least recently USED, not the first bound.
     *
     * `bound` was written once at bind time and never refreshed, so the
     * eviction was a FIFO with an LRU's comment on it. That is backwards in the
     * exact case this table exists for: the SSH session stays bound longest
     * BECAUSE it lasts, so it was always first out. Eight scans or TLS
     * handshakes after it and the one transcript worth keeping was gone, while
     * eight records of somebody knocking on 443 survived.
     *
     * Here conn 300 is the session: bound first, still active. Against the old
     * code it is the first evicted and this assertion fails. */
    const uint16_t SESSION = 300;
    sottrace_capture_append(SESSION, SOTTRACE_DIR_IN, (const uint8_t*)"whoami\n", 7);
    /* Three times the table's capacity in noise, with the attacker still typing
     * between arrivals. Interleaved on purpose: an LRU protects a session that
     * is ACTIVE, not one that is merely old, and a session idle for longer than
     * the whole table turns over is legitimately the least recently used. The
     * claim under test is only that activity counts for something -- under the
     * old bind-order eviction it counted for nothing at all, and 300 went out
     * on the very first eviction because it was bound first. */
    for (int round = 0; round < 3; ++round) {
        for (int k = 0; k < SOTTRACE_CAPTURE_SLOTS; ++k) {
            sottrace_capture_append((uint16_t)(400 + round * 100 + k),
                                    SOTTRACE_DIR_IN, (const uint8_t*)"z", 1);
            sottrace_capture_append(SESSION, SOTTRACE_DIR_IN, (const uint8_t*)".", 1);
        }
    }
    sottrace_capture_append(SESSION, SOTTRACE_DIR_IN, (const uint8_t*)"id\n", 3);
    const sottrace_capture_t *s = sottrace_capture_get(SESSION);
    assert(s != NULL);                       /* survived all 24 of them */
    /* "whoami\n" + 24 dots + "id\n" · the transcript is intact, not just the slot */
    assert(s->len == 7 + 3 * SOTTRACE_CAPTURE_SLOTS + 3);
    assert(memcmp(s->buf, "whoami\n", 7) == 0);
    assert(memcmp(s->buf + s->len - 3, "id\n", 3) == 0);

    fprintf(stderr, "sottrace_capture_unit OK\n");
    return 0;
}
