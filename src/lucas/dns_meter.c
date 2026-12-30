/* sotOs · el contrato esta en include/lucas/dns_meter.h */
#include <lucas/dns_meter.h>

static uint32_t g_left = DNS_METER_BURST, g_queries, g_bytes;
static uint64_t g_last;
static int      g_closed;

enum dns_meter dns_meter_take(uint32_t len, uint64_t now, uint32_t *queries, uint32_t *bytes)
{
    if (now > g_last) {
        const uint64_t more = (now - g_last) * DNS_METER_PER_SEC;
        g_left = more > DNS_METER_BURST - g_left ? DNS_METER_BURST : g_left + (uint32_t)more;
        g_last = now;
    }
#ifndef MUT_DNS_METER_NO_LATCH
    if (g_closed && g_left < DNS_METER_REOPEN) return DNS_CUT;
#endif
    g_closed = 0;
#ifdef MUT_DNS_METER_OFF
    return DNS_PASS;
#endif
    if (len <= g_left) {
        g_left -= len;
        g_queries++;
        g_bytes += len;
        return DNS_PASS;
    }
    g_closed = 1;
    if (queries) *queries = g_queries;
    if (bytes) *bytes = g_bytes;
    g_queries = g_bytes = 0;
    return DNS_CUT_NOW;
}
