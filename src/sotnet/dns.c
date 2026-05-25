/*
 * sotOs · sotNet-ε · DNS deception · phantom A record table.
 *
 * Phase 1 minimal: in-memory honey-domain table.  When a Tier 2
 * sotbox does getaddrinfo (eventually · LUCAS-side socket handler
 * needs wiring in Phase 2), the lookup goes here.  Returns an IP
 * we control (the phantom server's IP) for known IoC domains.
 *
 * Phase 2 will parse actual DNS packets (UDP port 53 traffic) and
 * synthesize replies.
 */
#include <sotnet/dns.h>
#include <string.h>
#include <stdio.h>

/* sotNet-ε Phase 2 · sentinel notify hook · implemented in orch/backends_sotnet.c
 * (which has full seL4 includes).  Declared here as a weak symbol so dns.c
 * compiles without seL4 headers · same pattern as sotfs_ricci_sentinel_notify.
 * DNS-PID-PREWORK · pid threaded so a future sotbox-side interceptor can pass
 * st->fake_pid; today all callers pass 0 (operator / bootstrap). */
void sotnet_dns_sentinel_notify(uint32_t pid, const char *domain, uint32_t ip_be) __attribute__((weak));
void sotnet_dns_sentinel_notify(uint32_t pid, const char *domain, uint32_t ip_be)
{
    (void)pid; (void)domain; (void)ip_be; /* default no-op stub */
}

#define DNS_MAX_HONEY_ENTRIES 16

typedef struct {
    int      in_use;
    char     domain[64];
    uint32_t answer_ip_be;
} dns_honey_entry_t;

static dns_honey_entry_t g_honey[DNS_MAX_HONEY_ENTRIES];
static int g_initialised = 0;

static void dns_seed_honey(void) {
    if (g_initialised) return;
    g_initialised = 1;
    /* Honey domains · operator-planted IoCs.  Sentinel adds these
     * dynamically in Phase 2; Phase 1 seeds a fixed set. */
    struct { const char *d; uint32_t ip; } seeds[] = {
        { "malicious-c2.example.",     0x0F02000A },  /* 10.0.2.15 · phantom server (local) */
        { "ransomware-pay.example.",   0x0F02000A },
        { "data-exfil.example.",       0x0F02000A },
        { "credential-stuff.example.", 0x0F02000A },
    };
    for (size_t i = 0; i < sizeof(seeds)/sizeof(seeds[0]); ++i) {
        g_honey[i].in_use = 1;
        strncpy(g_honey[i].domain, seeds[i].d, sizeof(g_honey[i].domain) - 1);
        g_honey[i].answer_ip_be = seeds[i].ip;
    }
    printf("[dns] sotNet-ε · seeded %zu honey domain entries\n",
           sizeof(seeds)/sizeof(seeds[0]));
}

int dns_lookup(uint32_t pid, const char *domain, uint32_t *out_ip_be) {
    dns_seed_honey();
    for (int i = 0; i < DNS_MAX_HONEY_ENTRIES; ++i) {
        if (g_honey[i].in_use && strcmp(g_honey[i].domain, domain) == 0) {
            *out_ip_be = g_honey[i].answer_ip_be;
            printf("[dns] phantom A record · %s → %u.%u.%u.%u\n",
                   domain,
                   *out_ip_be & 0xFF, (*out_ip_be >> 8) & 0xFF,
                   (*out_ip_be >> 16) & 0xFF, (*out_ip_be >> 24) & 0xFF);
            /* sotNet-ε Phase 2 · audit-log honey-domain lookup via sentinel-ext.
             * Weak hook · no-op when sotnet is linked without lucas backends.
             * DNS-PID-PREWORK · pid forwarded so the sentinel rule can promote
             * the caller to Tier-2 when a real sotbox pid arrives via the
             * future lucas_sys_sendto UDP:53 interceptor. */
            sotnet_dns_sentinel_notify(pid, domain, *out_ip_be);
            return 0;
        }
    }
    return -1;  /* not a honey domain · let real DNS handle */
}

int dns_list(dns_list_entry_t *out, int max) {
    dns_seed_honey();
    int n = 0;
    for (int i = 0; i < DNS_MAX_HONEY_ENTRIES && n < max; ++i) {
        if (g_honey[i].in_use) {
            strncpy(out[n].domain, g_honey[i].domain, sizeof(out[n].domain) - 1);
            out[n].domain[sizeof(out[n].domain) - 1] = '\0';
            out[n].ip_be = g_honey[i].answer_ip_be;
            out[n].pad0  = 0;
            n++;
        }
    }
    return n;
}

int dns_plant(const char *domain, uint32_t ip_be) {
    dns_seed_honey();
    for (int i = 0; i < DNS_MAX_HONEY_ENTRIES; ++i) {
        if (!g_honey[i].in_use) {
            g_honey[i].in_use = 1;
            strncpy(g_honey[i].domain, domain, sizeof(g_honey[i].domain) - 1);
            g_honey[i].answer_ip_be = ip_be;
            printf("[dns] planted · %s → %u.%u.%u.%u\n",
                   domain,
                   ip_be & 0xFF, (ip_be >> 8) & 0xFF,
                   (ip_be >> 16) & 0xFF, (ip_be >> 24) & 0xFF);
            return 0;
        }
    }
    return -1;
}
