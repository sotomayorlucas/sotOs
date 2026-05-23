#ifndef NET_PHANTOM_PERSONAE_H
#define NET_PHANTOM_PERSONAE_H
#include <stdint.h>
#include <stddef.h>
void persona_dispatch(uint32_t pid, uint32_t dst_ip_be, uint16_t dst_port_be, uint32_t len);
/* Phase 3-C: returns 0+fills buffers if persona found, -1 otherwise. */
int persona_get_payload(uint32_t dst_ip_be, uint16_t dst_port_be,
                        char *out_banner, size_t banner_max,
                        char *out_body,   size_t body_max);
#endif
