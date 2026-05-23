/*
 * sotOs · sotNet · N2 · TCP-RST stub.
 *
 * Single entry point: tcp_handle_syn().  Builds and transmits a RST+ACK on
 * incoming SYN; everything else is a no-op.  See include/sotnet/tcp.h.
 *
 * No malloc; one static 60-byte TX buffer.  Bounded.
 */

#include <sotnet/tcp.h>
#include <sotnet/sotnet.h>      /* struct eth_hdr, struct ipv4_hdr */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

extern int  virtio_net_tx(const uint8_t *frame, size_t len);
extern void virtio_net_get_mac(uint8_t out[6]);

/* Byte-swap helpers (sotnet.c keeps its copies static; replicate here). */
static inline uint16_t tcp_htons_(uint16_t v) { return (uint16_t)((v << 8) | (v >> 8)); }
static inline uint16_t tcp_ntohs_(uint16_t v) { return (uint16_t)((v << 8) | (v >> 8)); }
static inline uint32_t tcp_htonl_(uint32_t v) {
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) |
           ((v & 0xFF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}
static inline uint32_t tcp_ntohl_(uint32_t v) { return tcp_htonl_(v); }

/* RFC 1071 ones-complement checksum, like sotnet.c's inet_csum but operates
 * on multiple disjoint buffers so we can prepend the TCP pseudo-header. */
static uint16_t tcp_csum(const uint8_t *pseudo, size_t pseudo_len,
                         const uint8_t *seg, size_t seg_len)
{
    uint32_t sum = 0;
    const uint16_t *p;
    size_t n;

    p = (const uint16_t *)pseudo;
    n = pseudo_len;
    while (n > 1) { sum += *p++; n -= 2; }
    if (n) sum += *(const uint8_t *)p;

    p = (const uint16_t *)seg;
    n = seg_len;
    while (n > 1) { sum += *p++; n -= 2; }
    if (n) sum += *(const uint8_t *)p;

    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum);
}

/* IPv4 header checksum (single buffer, no pseudo-header). */
static uint16_t ip_csum(const void *buf, size_t len)
{
    const uint16_t *p = (const uint16_t *)buf;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(const uint8_t *)p;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum);
}

void tcp_handle_syn(const uint8_t *frame, size_t len)
{
    /* Bounds: eth(14) + ip(20) + tcp(20) = 54.  Reject anything shorter. */
    if (len < 14 + 20 + 20) return;

    const struct eth_hdr  *eth = (const struct eth_hdr *)frame;
    const struct ipv4_hdr *ip  = (const struct ipv4_hdr *)(frame + 14);

    /* Use the IPv4 header length to locate the TCP header.  Reject malformed
     * IHL values and any frame that's truncated before the 20-byte TCP hdr. */
    uint8_t ihl = (uint8_t)((ip->ihl_ver & 0x0Fu) * 4u);
    if (ihl < 20) return;
    if (len < (size_t)(14 + ihl + 20)) return;

    /* Defense in depth: caller already checked proto == 6, but re-verify. */
    if (ip->proto != 6) return;

    /* Only respond to packets actually addressed to our IP (mirrors the
     * check handle_icmp() makes for ICMP echo). */
    if (ip->dst != sotnet_get_our_ip()) return;

    const struct tcp_hdr *tcp = (const struct tcp_hdr *)(frame + 14 + ihl);

    /* Only respond to plain SYN (not SYN-ACK, not RST already, etc.).  We
     * insist on SYN set AND ACK clear so we don't echo a RST at an existing
     * connection's mid-stream segment. */
    uint8_t flags = tcp->flags;
    if (!(flags & TCP_FLAG_SYN)) return;
    if (flags & TCP_FLAG_ACK)    return;
    if (flags & TCP_FLAG_RST)    return;

    const uint8_t *sip = (const uint8_t *)&ip->src;
    uint16_t their_sport = tcp_ntohs_(tcp->src_port);
    uint16_t their_dport = tcp_ntohs_(tcp->dst_port);
    uint32_t their_seq   = tcp_ntohl_(tcp->seq);

    printf("[tcp] SYN from %u.%u.%u.%u:%u -> dport=%u\n",
           sip[0], sip[1], sip[2], sip[3], their_sport, their_dport);

    /* Build RST+ACK reply · 14 + 20 + 20 = 54 bytes total. */
    static uint8_t reply[14 + 20 + 20];
    memset(reply, 0, sizeof(reply));

    struct eth_hdr  *rep_eth = (struct eth_hdr *)reply;
    struct ipv4_hdr *rep_ip  = (struct ipv4_hdr *)(reply + 14);
    struct tcp_hdr  *rep_tcp = (struct tcp_hdr *)(reply + 14 + 20);

    /* Ethernet: reply goes back to whoever sent the SYN.  Use our own MAC as
     * the source (the original frame's eth->dst could be a broadcast addr,
     * which must never appear as a source MAC). */
    uint8_t our_mac[6];
    virtio_net_get_mac(our_mac);
    memcpy(rep_eth->dst, eth->src, 6);
    memcpy(rep_eth->src, our_mac, 6);
    rep_eth->ethertype = tcp_htons_(0x0800);

    /* IPv4: swap src/dst, reset TTL, fixed 20-byte header, proto=6. */
    rep_ip->ihl_ver    = (4u << 4) | 5u;
    rep_ip->tos        = 0;
    rep_ip->total_len  = tcp_htons_((uint16_t)(20 + 20));
    rep_ip->ident      = tcp_htons_(0x1235);
    rep_ip->flags_frag = 0;
    rep_ip->ttl        = 64;
    rep_ip->proto      = 6;
    rep_ip->hdr_csum   = 0;
    rep_ip->src        = ip->dst;
    rep_ip->dst        = ip->src;
    rep_ip->hdr_csum   = ip_csum(rep_ip, 20);

    /* TCP RST+ACK:
     *   seq = 0 (their_ack was undefined since SYN has no real ack)
     *   ack = their_seq + 1 (the SYN consumes one sequence number)
     *   flags = RST | ACK
     *   window = 0
     *   data_off = 5 << 4 (5 words = 20 bytes, no options)
     */
    rep_tcp->src_port = tcp->dst_port;
    rep_tcp->dst_port = tcp->src_port;
    rep_tcp->seq      = 0;
    rep_tcp->ack      = tcp_htonl_(their_seq + 1u);
    rep_tcp->data_off = (5u << 4);
    rep_tcp->flags    = TCP_FLAG_RST | TCP_FLAG_ACK;
    rep_tcp->window   = 0;
    rep_tcp->csum     = 0;
    rep_tcp->urgent   = 0;

    /* TCP pseudo-header for checksum:
     *   src_ip(4) + dst_ip(4) + zero(1) + proto(1) + tcp_len(2) = 12B
     * tcp_len in pseudo-header is the TCP segment length (header + data) in
     * network byte order; for us that's 20. */
    uint8_t pseudo[12];
    memcpy(pseudo + 0, &rep_ip->src, 4);
    memcpy(pseudo + 4, &rep_ip->dst, 4);
    pseudo[8]  = 0;
    pseudo[9]  = 6;
    uint16_t tcp_len_be = tcp_htons_(20);
    memcpy(pseudo + 10, &tcp_len_be, 2);

    rep_tcp->csum = tcp_csum(pseudo, sizeof(pseudo),
                             (const uint8_t *)rep_tcp, 20);

    printf("[tcp] sent RST to %u.%u.%u.%u:%u\n",
           sip[0], sip[1], sip[2], sip[3], their_sport);

    virtio_net_tx(reply, sizeof(reply));
}
