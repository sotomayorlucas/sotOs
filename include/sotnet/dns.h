#ifndef SOTNET_DNS_H
#define SOTNET_DNS_H
#include <stdint.h>
int dns_lookup(const char *domain, uint32_t *out_ip_be);
int dns_plant(const char *domain, uint32_t ip_be);
#endif
