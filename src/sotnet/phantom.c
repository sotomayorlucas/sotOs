/*
 * sotOs · sotNet-γ Phase 2/3 · Phantom Internet stub.
 *
 * When a sotbox at Tier 2 (Mirror Phantom) calls sendto, instead of
 * routing to the real network stack the request is diverted here.
 * Phase 2 scaffold: just counters + log line.
 * Phase 3-A: also forwards the event to the sotOs-net-phantom server
 * process via the delegated EP (Path D).  Phase 3-B+ adds scripted
 * persona (synthetic HTTP responses, fake TLS handshakes, etc.).
 */
#include <sotnet/phantom.h>
#include <orch/proto.h>
#include <sel4/sel4.h>
#include <stdio.h>

static uint32_t g_phantom_redirects_total = 0;
static uint32_t g_phantom_bytes_total = 0;

extern seL4_CPtr orch_get_phantom_event_ep(void);

void phantom_record_redirect(uint32_t pid, uint32_t dst_ip_be,
                              uint16_t dst_port_be, uint32_t len) {
    g_phantom_redirects_total++;
    g_phantom_bytes_total += len;
    printf("[phantom] pid=%u tier=2 · would redirect %u.%u.%u.%u:%u (len=%u)\n",
           pid,
           dst_ip_be & 0xFF, (dst_ip_be >> 8) & 0xFF,
           (dst_ip_be >> 16) & 0xFF, (dst_ip_be >> 24) & 0xFF,
           ((dst_port_be & 0xFF) << 8) | ((dst_port_be >> 8) & 0xFF),
           len);

    /* sotNet-γ Phase 3-A · forward to the phantom server. */
    seL4_CPtr ep = orch_get_phantom_event_ep();
    if (ep != 0) {
        seL4_SetMR(0, pid);
        seL4_SetMR(1, dst_ip_be);
        seL4_SetMR(2, dst_port_be);
        seL4_SetMR(3, len);
        seL4_Call(ep,
                  seL4_MessageInfo_new(ORCH_OP_PHANTOM_REDIRECT, 0, 0, 4));
    }
}

uint32_t phantom_get_redirects(void) { return g_phantom_redirects_total; }
uint32_t phantom_get_bytes(void)     { return g_phantom_bytes_total; }
