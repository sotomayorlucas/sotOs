#ifndef SOTNET_DNS_H
#define SOTNET_DNS_H
#include <stdint.h>
#include <stddef.h>
/* DNS-PID-PREWORK · pid threaded through dns_lookup so a future sotbox-side
 * interceptor in lucas_sys_sendto (UDP:53) can pass st->synthetic_pid.  Today all
 * callers pass 0 (operator / bootstrap); the anomaly-side auto-promote rule
 * is dormant until that interceptor lands. */
int dns_lookup(uint32_t pid, const char *domain, uint32_t *out_ip_be);
int dns_install(const char *domain, uint32_t ip_be);

typedef struct dns_list_entry {
    char     domain[64];
    uint32_t ip_be;
    uint32_t pad0;
} dns_list_entry_t;
int dns_list(dns_list_entry_t *out, int max);

/* sotNet-ε Phase 2 · anomaly notify hook.
 * Declared as a weak symbol so dns.c (which has no seL4 headers) can
 * call it.  The strong override lives in src/orch/backends_sotnet.c
 * next to the other sotnet anomaly hooks · same weak/strong pattern as
 * sotfs_graph_curvature_anomaly_notify.  Called by dns_lookup() on every
 * canary-domain HIT.  DNS-PID-PREWORK · pid plumbed in MR(0). */
void sotnet_dns_anomaly_notify(uint32_t pid, const char *domain, uint32_t ip_be);

/* DNS-SOTBOX-INTERCEPT · helpers used by lucas_sys_sendto to parse a UDP:53
 * query and synthesize a synth A-record reply for canary domains.
 *
 * dns_parse_qname: walk RFC-1035 length-prefixed labels starting at
 *   `qname_start` within `pkt[0..pkt_len)`.  Writes a dotted (with trailing
 *   dot) null-terminated qname into `out`.  Returns the total number of
 *   bytes consumed from the packet (including the final 0 length byte),
 *   or -1 on malformed input / buffer overflow.  Rejects DNS compression
 *   pointers (high 2 bits of any length byte set).  Caps label size at 63
 *   and total qname size at 255 bytes (RFC max).
 *
 * dns_synth_a_response: build a DNS A-record reply that echoes the query
 *   header + question, patches flags to 0x8400 and ancount to 1, then
 *   appends a single A record (NAME = 0xC00C pointer, TYPE=A, CLASS=IN,
 *   TTL=60, RDLENGTH=4, RDATA = answer_ip_be).  Returns total bytes
 *   written into `out`, or 0 on error / bounds overflow.
 */
int    dns_parse_qname(const uint8_t *pkt, size_t pkt_len, size_t qname_start,
                       char *out, size_t out_size);
size_t dns_synth_a_response(const uint8_t *query, size_t query_len,
                            uint32_t answer_ip_be,
                            uint8_t *out, size_t out_cap);
#endif
