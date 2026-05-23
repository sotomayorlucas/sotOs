#ifndef NET_PHANTOM_PERSONAE_H
#define NET_PHANTOM_PERSONAE_H
#include <stdint.h>
void persona_dispatch(uint32_t pid, uint32_t dst_ip_be, uint16_t dst_port_be, uint32_t len);
#endif
