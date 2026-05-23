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
#endif
