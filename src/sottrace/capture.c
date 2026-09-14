#include <sottrace/trace.h>
#include <string.h>
static sottrace_capture_t g_trace_capture[SOTTRACE_CAPTURE_SLOTS];
static uint32_t g_capture_bind_seq = 0;

static sottrace_capture_t *find_or_bind(uint16_t conn_id) {
    if (conn_id == 0) return 0;
    for (int i = 0; i < SOTTRACE_CAPTURE_SLOTS; ++i)
        if (g_trace_capture[i].conn_id == conn_id) return &g_trace_capture[i];
    /* No slot yet · take a free one, else evict the LEAST RECENTLY USED.
     *
     * It said LRU before and it was not one. `bound` was written once, right
     * here, and never touched again — so the victim was the oldest BINDING, not
     * the oldest activity, which is a FIFO wearing an LRU's comment.
     *
     * The consequence is exact and backwards: the SSH session is the connection
     * that stays bound the longest precisely BECAUSE it lasts, so it was always
     * first in line to be thrown out. Eight scans, HTTP probes or TLS
     * handshakes after it — the ninth connection of the boot — and the one
     * transcript worth keeping was gone, while eight records of somebody
     * knocking on port 443 survived.
     *
     * `bound` is now refreshed on every append (see below), so it means what
     * the header always claimed. Nothing else in the tree reads it. */
    int victim = 0;
    for (int i = 0; i < SOTTRACE_CAPTURE_SLOTS; ++i) {
        if (g_trace_capture[i].conn_id == 0) { victim = i; break; }
        if (g_trace_capture[i].bound < g_trace_capture[victim].bound) victim = i;
    }
    memset(&g_trace_capture[victim], 0, sizeof(g_trace_capture[victim]));
    g_trace_capture[victim].conn_id = conn_id;
    g_trace_capture[victim].bound   = ++g_capture_bind_seq;
    return &g_trace_capture[victim];
}
void sottrace_capture_append(uint16_t conn_id, int dir, const uint8_t *data, uint32_t len) {
    /* Discard BEFORE binding.  An empty append used to claim a slot, memset
     * 128 KiB and evict a live transcript without recording a single byte, and
     * the product reaches it: orch passes `sent` (main.c · the in_p2c drain),
     * which is 0 whenever the first tcp_send_data on a live-but-unsendable conn
     * returns <= 0. That the connection existed is already on the record —
     * SG_EV_INBOUND_ACCEPT says so — and costs no slot to say. */
    if (!data || len == 0) return;
    sottrace_capture_t *c = find_or_bind(conn_id);
    if (!c) return;
    /* Recency, refreshed per append · this is what makes the eviction above an
     * LRU rather than a FIFO. A session that is typing, or being typed at, can
     * no longer be aged out by connections that arrived after it. */
    c->bound = ++g_capture_bind_seq;
    if (dir == SOTTRACE_DIR_OUT) {
        uint32_t room = (c->len_out < SOTTRACE_CAPTURE_CAP) ? (SOTTRACE_CAPTURE_CAP - c->len_out) : 0;
        uint32_t take = (len < room) ? len : room;
        if (take) { memcpy(c->buf_out + c->len_out, data, take); c->len_out += take; }
        if (len > take) c->dropped_out += (len - take);
    } else {
        uint32_t room = (c->len < SOTTRACE_CAPTURE_CAP) ? (SOTTRACE_CAPTURE_CAP - c->len) : 0;
        uint32_t take = (len < room) ? len : room;
        if (take) { memcpy(c->buf + c->len, data, take); c->len += take; }
        if (len > take) c->dropped += (len - take);
    }
}
void sottrace_capture_release(uint16_t conn_id) {
    for (int i = 0; i < SOTTRACE_CAPTURE_SLOTS; ++i)
        if (g_trace_capture[i].conn_id == conn_id) { g_trace_capture[i].conn_id = 0; return; }
}
const sottrace_capture_t *sottrace_capture_get(uint16_t conn_id) {
    if (conn_id == 0) return 0;
    for (int i = 0; i < SOTTRACE_CAPTURE_SLOTS; ++i)
        if (g_trace_capture[i].conn_id == conn_id) return &g_trace_capture[i];
    return 0;
}
