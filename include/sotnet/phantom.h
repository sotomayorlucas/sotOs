#ifndef SOTNET_PHANTOM_H
#define SOTNET_PHANTOM_H
#include <stdint.h>
void phantom_record_redirect(uint32_t pid, uint32_t dst_ip_be,
                              uint16_t dst_port_be, uint32_t len);
uint32_t phantom_get_redirects(void);
uint32_t phantom_get_bytes(void);
#endif
