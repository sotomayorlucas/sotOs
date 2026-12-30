/* sotOs · el contrato esta en include/lucas/egress_policy.h */
#include "lucas/egress_policy.h"
#include <sotnet/dns.h>

#define ALLOW_MAX 16
#define DNS_PORT  ((uint16_t)(53u << 8))

/* Operator net-egress policy (sotctl policy net on/off).  Default OFF: the
 * high-interaction honeypot keeps the interactive SSH attacker synth-only unless
 * the operator explicitly enables real wire. */
static int g_on = 0;
/* 0 = OPEN (dev) · 1 = GUARDED (engagement) */
static int g_guarded = 0;
static struct { uint32_t net_be, mask_be; uint16_t port_be; } g_allow[ALLOW_MAX];
static int g_allow_n = 0;

void lucas_net_policy_set(int on) { g_on = on ? 1 : 0; }
int  lucas_net_policy_get(void) { return g_on; }
void lucas_egress_guarded_set(int on) { g_guarded = on ? 1 : 0; }
int  lucas_egress_guarded_get(void) { return g_guarded; }
void lucas_egress_allow_clear(void) { g_allow_n = 0; }

int lucas_egress_allow_add(uint32_t net_be, uint32_t mask_be, uint16_t port_be)
{
    if (g_allow_n >= ALLOW_MAX) return -1;
    g_allow[g_allow_n].net_be = net_be & mask_be;
    g_allow[g_allow_n].mask_be = mask_be;
    g_allow[g_allow_n].port_be = port_be;
    return g_allow_n++;
}

int lucas_egress_near(uint8_t proto, uint32_t addr_be, uint16_t port_be)
{
    if ((addr_be & 0x00FFFFFFu) != 0x0002000Au) return 0;
    if (proto == EGRESS_ICMP) return 1;
#ifndef MUT_EGRESS_NEAR_DNS
    if (port_be == DNS_PORT) return 0;
#endif
#ifndef MUT_EGRESS_NEAR_RAW
    if (port_be == 0) return 0;
#endif
    return 1;
}

static int allowed(uint32_t addr_be, uint16_t port_be)
{
    for (int i = 0; i < g_allow_n; i++)
        if ((addr_be & g_allow[i].mask_be) == g_allow[i].net_be &&
            (g_allow[i].port_be == 0 || g_allow[i].port_be == port_be))
            return 1;
    return 0;
}

/* La red de quien aloja el señuelo, y no Internet: las privadas, la compartida del proveedor, la del enlace (en una nube,
 * 169.254.169.254 reparte credenciales) y lo que no es de nadie.  10.0.2.0/24 es el cable de QEMU, no una de estas. */
static int inside(uint32_t addr_be)
{
    const uint8_t a = addr_be & 0xFF, b = (addr_be >> 8) & 0xFF;
    if ((addr_be & 0x00FFFFFFu) == 0x0002000Au) return 0;
    return a == 0 || a == 10 || (a == 172 && (b & 0xF0) == 16) || (a == 192 && b == 168) ||
           (a == 169 && b == 254) || (a == 100 && (b & 0xC0) == 64) || a >= 224;
}

int lucas_egress_may_leave(enum lucas_wire who, uint8_t proto, uint32_t addr_be, uint16_t port_be)
{
    if ((addr_be & 0xFFu) == 127) return 0;
#ifndef MUT_EGRESS_OPERATOR_GUARDED
    if (who == EGRESS_OPERATOR) return 1;
#endif
#ifndef MUT_EGRESS_OFF_HOST
    if (lucas_egress_near(proto, addr_be, port_be) && (who || proto == EGRESS_ICMP)) return 1;
#else
    if (lucas_egress_near(proto, addr_be, port_be)) return 1;
#endif
#ifndef MUT_EGRESS_OFF_LEAKS
    if (!who) return 0;
#else
    if (!who) return port_be == DNS_PORT;
#endif
    if (allowed(addr_be, port_be)) return 1;
#ifndef MUT_EGRESS_INSIDE
    if (inside(addr_be)) return 0;
#endif
    if (!g_guarded) return 1;
#ifndef MUT_EGRESS_ANY_RESOLVER
    /* por UDP, y con el tope de lucas/dns_meter.h: por TCP seria un caño sin medir hacia el resolvedor */
    if (port_be == DNS_PORT && proto == EGRESS_UDP && sotnet_dns_is_resolver(addr_be)) return 1;
#else
    if (port_be == DNS_PORT) return 1;
#endif
    return 0;
}
