/* tcp_retx_unit · the guest TCP stack must recover a lost segment that has LATER data in
 * flight, by resending from snd_una.  Before the retransmit window it re-sent the last
 * segment's payload at seq=snd_nxt, so the hole never filled and the conn ended in RST. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <arpa/inet.h>
#include <sotnet/tcp_conn.h>
#include <sotnet/tcp.h>

static struct { uint32_t seq; uint32_t len; uint8_t d0; } wire[512];
static int nwire;
int virtio_net_tx(const uint8_t *f, size_t len) {
    uint32_t seq; memcpy(&seq, f + 14 + 20 + 4, 4);
    uint8_t doff = f[14 + 20 + 12] >> 4;
    size_t hl = 14 + 20 + (size_t)doff * 4;
    wire[nwire].seq = ntohl(seq); wire[nwire].len = (uint32_t)(len - hl);
    wire[nwire].d0 = len > hl ? f[hl] : 0; nwire++; return 0;
}
void virtio_net_get_mac(uint8_t o[6]) { memset(o, 0x52, 6); }
int sotnet_route_lookup(uint32_t ip, uint8_t m[6]) { (void)ip; (void)m; return -1; }
uint32_t sotnet_get_our_ip(void) { return 0x0a000001; }
int g_orch_quiet = 1;
void orch_inbound_push(uint16_t a, uint16_t b, const uint8_t *p, uint32_t n) { (void)a; (void)b; (void)p; (void)n; }
void sottrace_cadence_segment(uint16_t a, uint32_t n) { (void)a; (void)n; }
void sottrace_capture_append(uint32_t a, int d, const uint8_t *p, uint32_t n) { (void)a; (void)d; (void)p; (void)n; }

void trace_emit_close(int s, uint32_t p, uint16_t c, uint64_t i, uint64_t o) { (void)s; (void)p; (void)c; (void)i; (void)o; }

static int fails;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s\n", m); fails++; } } while (0)

int main(void)
{
    static struct tcp_conn c;
    c.state = TCP_STATE_ESTABLISHED; c.snd_una = c.snd_nxt = 1000; c.rcv_nxt = 5;
    uint8_t buf[52];
    /* five segments; the SECOND is lost on the wire */
    for (int i = 0; i < 5; i++) { memset(buf, 'A' + i, sizeof buf); CHECK(tcp_send_data(&c, buf, sizeof buf) == 52, "send"); }
    CHECK(c.snd_nxt == 1000 + 5 * 52 && c.rt_len == 5 * 52, "5 segments held un-ACKed");
    /* the peer ACKs the first, then dup-ACKs the hole */
    c.snd_una = 1052; c.rt_len -= 52; memmove(c.rt_buf, c.rt_buf + 52, c.rt_len); c.rt_seq = 1052;
    nwire = 0;
    tcp_retransmit_from_una(&c);
    CHECK(nwire == 1, "one segment resent");
    CHECK(wire[0].seq == 1052, "resent at snd_una, not at snd_nxt");
    CHECK(wire[0].len == 4 * 52 && wire[0].d0 == 'B', "resent everything outstanding from the hole (coalesced), starting with the LOST segment's bytes");
    CHECK(c.snd_nxt == 1000 + 5 * 52, "snd_nxt untouched by a retransmission");
    /* a window's worth of never-ACKed data is refused, not overwritten */
    c.rt_len = TCP_RT_WINDOW;
    CHECK(tcp_send_data(&c, buf, sizeof buf) == 0, "full window defers the send");
    printf(fails ? "RESULT: %d FAIL\n" : "RESULT: OK\n", fails);
    return fails != 0;
}
