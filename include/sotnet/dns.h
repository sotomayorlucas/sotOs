#ifndef SOTNET_DNS_H
#define SOTNET_DNS_H
#include <stdint.h>
int dns_lookup(const char *domain, uint32_t *out_ip_be);
int dns_plant(const char *domain, uint32_t ip_be);

typedef struct dns_list_entry {
    char     domain[64];
    uint32_t ip_be;
    uint32_t pad0;
} dns_list_entry_t;
int dns_list(dns_list_entry_t *out, int max);

/* sotNet-ε Phase 2 · sentinel notify hook.
 * Declared as a weak symbol so dns.c (which has no seL4 headers) can
 * call it.  The strong override lives in src/lucas/backends_sotfs.c
 * next to sotfs_ricci_sentinel_notify · same weak/strong pattern.
 * Called by dns_lookup() on every honey-domain HIT. */
void sotnet_dns_sentinel_notify(const char *domain, uint32_t ip_be);
#endif
