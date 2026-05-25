#ifndef SOTNET_DNS_H
#define SOTNET_DNS_H
#include <stdint.h>
/* DNS-PID-PREWORK · pid threaded through dns_lookup so a future sotbox-side
 * interceptor in lucas_sys_sendto (UDP:53) can pass st->fake_pid.  Today all
 * callers pass 0 (operator / bootstrap); the sentinel-side auto-promote rule
 * is dormant until that interceptor lands. */
int dns_lookup(uint32_t pid, const char *domain, uint32_t *out_ip_be);
int dns_plant(const char *domain, uint32_t ip_be);

typedef struct dns_list_entry {
    char     domain[64];
    uint32_t ip_be;
    uint32_t pad0;
} dns_list_entry_t;
int dns_list(dns_list_entry_t *out, int max);

/* sotNet-ε Phase 2 · sentinel notify hook.
 * Declared as a weak symbol so dns.c (which has no seL4 headers) can
 * call it.  The strong override lives in src/orch/backends_sotnet.c
 * next to the other sotnet sentinel hooks · same weak/strong pattern as
 * sotfs_ricci_sentinel_notify.  Called by dns_lookup() on every
 * honey-domain HIT.  DNS-PID-PREWORK · pid plumbed in MR(0). */
void sotnet_dns_sentinel_notify(uint32_t pid, const char *domain, uint32_t ip_be);
#endif
