/*
 * sotOs · sotNet-γ Phase 2 · Phantom Internet stub.
 *
 * When a sotbox at Tier 2 (Mirror Phantom) calls sendto, instead of
 * routing to the real network stack the request is diverted here.
 * Phase 2 scaffold: just counters + log line.  Phase 3 adds the
 * scripted persona (synthetic HTTP responses, fake TLS handshakes,
 * controlled second-stage payloads).
 */
#include <sotnet/phantom.h>
#include <stdio.h>

static uint32_t g_phantom_redirects_total = 0;
static uint32_t g_phantom_bytes_total = 0;

void phantom_record_redirect(uint32_t pid, uint32_t dst_ip_be,
                              uint16_t dst_port_be, uint32_t len) {
    g_phantom_redirects_total++;
    g_phantom_bytes_total += len;
    printf("[phantom] pid=%u tier=2 · would redirect %u.%u.%u.%u:%u (len=%u) "
           "to shadow C2 (Phase 3 serves scripted response)\n",
           pid,
           dst_ip_be & 0xFF, (dst_ip_be >> 8) & 0xFF,
           (dst_ip_be >> 16) & 0xFF, (dst_ip_be >> 24) & 0xFF,
           ((dst_port_be & 0xFF) << 8) | ((dst_port_be >> 8) & 0xFF),
           len);
}

uint32_t phantom_get_redirects(void) { return g_phantom_redirects_total; }
uint32_t phantom_get_bytes(void)     { return g_phantom_bytes_total; }
