/*
 * sotOs · sotNet-β-3 · minimal Ethernet/ARP/ICMP stack header.
 *
 * Provides a thin network stack above virtio-net raw frame TX/RX.
 * Handles:
 *   - ARP request → ARP reply (so the host can discover our MAC).
 *   - ICMP echo request → ICMP echo reply (ping response).
 *
 * All multi-byte fields in on-wire structures are big-endian (network byte
 * order).  Use htons_/ntohs_ from sotnet.c internals — do not include
 * <arpa/inet.h> (not available in seL4/muslc userspace without posix layer).
 */
#ifndef SOTNET_SOTNET_H
#define SOTNET_SOTNET_H

#include <stdint.h>
#include <stddef.h>

/* -------------------------------------------------------------------------
 * On-wire frame structures (all packed · no padding).
 * -------------------------------------------------------------------------*/

struct eth_hdr {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t ethertype;   /* big-endian: 0x0806 ARP, 0x0800 IPv4 */
} __attribute__((packed));

struct arp_pkt {
    uint16_t htype;   /* 1 = Ethernet · BE */
    uint16_t ptype;   /* 0x0800 = IPv4 · BE */
    uint8_t  hlen;    /* 6 */
    uint8_t  plen;    /* 4 */
    uint16_t oper;    /* 1 = request, 2 = reply · BE */
    uint8_t  sha[6];
    uint8_t  spa[4];
    uint8_t  tha[6];
    uint8_t  tpa[4];
} __attribute__((packed));

struct ipv4_hdr {
    uint8_t  ihl_ver;      /* (4<<4)|5 */
    uint8_t  tos;
    uint16_t total_len;    /* BE */
    uint16_t ident;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  proto;        /* 1 = ICMP */
    uint16_t hdr_csum;     /* BE · ones-complement */
    uint32_t src;          /* BE */
    uint32_t dst;          /* BE */
} __attribute__((packed));

struct icmp_hdr {
    uint8_t  type;    /* 8 = echo request, 0 = echo reply */
    uint8_t  code;
    uint16_t csum;    /* BE */
    uint16_t ident;
    uint16_t seq;
} __attribute__((packed));

/* -------------------------------------------------------------------------
 * Public API
 * -------------------------------------------------------------------------*/

/*
 * sotnet_init: record our IP address (network byte order) and read the
 * hardware MAC from the virtio-net device.  Must be called after
 * virtio_net_init_queues().
 *
 * our_ip_be: IP in network byte order.  10.0.2.15 = 0x0F02000A.
 */
void sotnet_init(uint32_t our_ip_be);

/*
 * sotnet_get_our_ip: return the IP address passed to sotnet_init, in
 * network byte order.  Returns 0 if sotnet_init has not been called yet.
 */
uint32_t sotnet_get_our_ip(void);

/*
 * sotnet_poll: drain one frame from the RX ring and process it.
 *   - ARP request targeting our IP → send ARP reply.
 *   - ICMP echo request targeting our IP → send ICMP echo reply.
 *   - Anything else → silently ignored.
 *
 * Returns 0 if a frame was processed, -1 if no frame was waiting.
 */
int sotnet_poll(void);

/*
 * sotnet_send_udp: build a complete eth+ip+udp packet and transmit it via
 * virtio_net_tx.
 *
 *   dst_ip_be  : destination IPv4 address, network byte order.
 *   dst_port_be: destination UDP port, network byte order.
 *   src_port_be: source UDP port, network byte order.
 *   data       : payload (copied verbatim into UDP data area).
 *   data_len   : payload length; capped to 1400 bytes internally.
 *
 * Returns 0 on success, negative on error (forwarded from virtio_net_tx).
 * Emits: [sotnet-β] UDP send · <ip>:<port> len=<n>
 */
int sotnet_send_udp(uint32_t dst_ip_be, uint16_t dst_port_be,
                    uint16_t src_port_be, const void *data, size_t data_len);

/* -------------------------------------------------------------------------
 * Flow tracker · sotNet-ζ
 * -------------------------------------------------------------------------*/

#define SOTNET_MAX_FLOWS 8

typedef struct sotnet_flow_entry {
    int      in_use;
    uint32_t pid;
    uint32_t src_ip;      /* BE */
    uint32_t dst_ip;      /* BE */
    uint16_t src_port;    /* BE */
    uint16_t dst_port;    /* BE */
    uint32_t bytes_out;
    uint32_t bytes_in;
    uint64_t last_seen_tsc;
} sotnet_flow_entry_t;

/*
 * sotnet_record_send: update flow table for an outgoing UDP send.
 * Called from sotnet_send_udp.  pid=0 for kernel-initiated sends.
 */
void sotnet_record_send(uint32_t pid, uint32_t dst_ip, uint16_t dst_port,
                        uint16_t src_port, uint32_t len);

/*
 * sotnet_get_flows: copy active flow entries into out[0..max-1].
 * Returns number of entries written.
 */
int sotnet_get_flows(sotnet_flow_entry_t *out, int max);

/* -------------------------------------------------------------------------
 * sotNet-γ Phase 1 · Ghost Connection drop counters.
 * -------------------------------------------------------------------------*/

/*
 * sotnet_record_ghost_drop: called from lucas_sys_sendto when st->functor->
 * is_ghost is true.  Increments the global drop + byte counters.
 * pid is recorded for future per-flow tracking (Phase 2).
 */
void sotnet_record_ghost_drop(uint32_t pid, uint32_t len);

/*
 * sotnet_get_ghost_drops: return total number of ghost-dropped sendto calls
 * since boot.
 */
uint32_t sotnet_get_ghost_drops(void);

/*
 * sotnet_get_ghost_bytes: return total bytes silently dropped by Ghost
 * Connection since boot.
 */
uint32_t sotnet_get_ghost_bytes(void);

/* -------------------------------------------------------------------------
 * sotNet-δ · STS (Secure Transactional Sockets) Phase 1 counters.
 * -------------------------------------------------------------------------*/

/*
 * sotnet_get_sto_commits: return number of UDP sends that completed with
 * a successful STO COMMIT since boot.
 */
uint32_t sotnet_get_sto_commits(void);

/*
 * sotnet_get_sto_aborts: return number of UDP sends that failed and were
 * recorded as STO ABORT since boot.
 */
uint32_t sotnet_get_sto_aborts(void);

#endif /* SOTNET_SOTNET_H */
