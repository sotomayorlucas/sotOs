#ifndef SOTOS_ORCH_SHM_POOL_H
#define SOTOS_ORCH_SHM_POOL_H
#include <sel4/sel4.h>
#include <vspace/vspace.h>
#include <stdint.h>
#include <stddef.h>
#define ORCH_SHM_MAX_POOLS   4
#define ORCH_SHM_MAX_FRAMES  16          /* 16 * 4 KiB = 64 KiB (L13 uses 4) */
int  orch_shm_pool_alloc(size_t size);
uintptr_t orch_shm_pool_map_guest(int id, vspace_t *guest_vspace, uintptr_t base);
uintptr_t orch_shm_pool_map_compositor(int id, seL4_CPtr comp_pd, uintptr_t base);
size_t orch_shm_pool_size(int id);
size_t orch_shm_pool_nframes(int id);
#endif
