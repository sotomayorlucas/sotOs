/* sotOs · orch · Wayland L14b xkb keymap pool — see keymap.h.  A near-clone of canary_screenshot.c: orch owns the blob in frames of its own,
 * each guest gets a read-only view (gm_map_shared). */
#include "keymap.h"
#include "oblob.h"
#include <lucas/gm.h>
#include <stdio.h>
#include <string.h>

#define PAGE_4K 4096u
#define KEYMAP_MAX_FRAMES 32                  /* 128 KiB cap, ample for a us keymap */
#define KEYMAP_ORCH_VIEW_BASE 0x3100000000UL  /* clear of canary's 0x3000000000 */

static struct { int used; uint32_t size, csum; oblob_t blob; uint64_t frames[KEYMAP_MAX_FRAMES]; } g_km;

static uint32_t fnv1a(const uint8_t *p, size_t n){uint32_t h=2166136261u;for(size_t i=0;i<n;i++){h^=p[i];h*=16777619u;}return h;}

int orch_keymap_init(const uint8_t *blob, uint32_t len)
{
    if (g_km.used) return 0;
    if ((len + PAGE_4K - 1) / PAGE_4K > KEYMAP_MAX_FRAMES) { printf("[keymap] %u B too big\n", len); return -1; }
    if (oblob_init(&g_km.blob, g_km.frames, KEYMAP_MAX_FRAMES, KEYMAP_ORCH_VIEW_BASE, len)) {
        printf("[keymap] orch frames/self-map failed\n");
        return -1;
    }
    memcpy((void *)g_km.blob.va, blob, len);
    g_km.used = 1; g_km.size = len;
    g_km.csum = fnv1a((const uint8_t *)g_km.blob.va, len);
    printf("[keymap] init %u B %u frames fnv1a=0x%08x\n", len, (unsigned)g_km.blob.n, g_km.csum);
    return 0;
}

uintptr_t orch_keymap_map_view(lucas_state_t *st, uintptr_t base, uint32_t *size)
{
    if (!g_km.used || !st) return 0;
    if (gm_map_shared(st, g_km.blob.frames, g_km.blob.n, base, sot_CanRead)) {
        printf("[keymap] client view @0x%lx failed\n", base);
        return 0;
    }
    if (size) *size = g_km.size;
    printf("[keymap] view mapped @0x%lx (%zu frames RO)\n", base, g_km.blob.n);
    return base;
}
uint32_t orch_keymap_checksum(void){ return g_km.csum; }
int      orch_keymap_ready(void){ return g_km.used; }
uint32_t orch_keymap_size(void){ return g_km.size; }
