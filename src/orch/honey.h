#ifndef SOTOS_ORCH_HONEY_H
#define SOTOS_ORCH_HONEY_H
#include <sel4/sel4.h>
#include <vspace/vspace.h>
#include <stdint.h>
int orch_honey_init(const uint8_t *bgra, uint32_t len, uint32_t w, uint32_t h);
uintptr_t orch_honey_map_view(vspace_t *client_vspace, uintptr_t base,
                              uint32_t *w, uint32_t *h, uint32_t *stride);
uint32_t orch_honey_checksum(void);
int orch_honey_ready(void);
#endif
