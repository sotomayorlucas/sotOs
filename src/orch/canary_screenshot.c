/* sotOs · orch · Wayland L14a Canary Screenshot pool.
 *
 * The INVERSE of L13's shm_pool.  L13 took a client's own RW pool and exposed a
 * RO copy to the compositor (client draws, compositor scans out).  Here orch
 * OWNS a baked GNOME-desktop frame (the "Canary Screenshot") and maps it
 * READ-ONLY into a hostile client's address space — so a screen-capture /
 * frame-grab attempt reads the installed scene, never the real screen.
 *
 * Originals → orch's OWN PML4, read-write (orch memcpy's the baked asset in).
 * RO copies → hostile client vspace, read-only  (the client reads the install).
 *
 * orch's frames are libsot frames mapped read-write in its own space (oblob.h); each guest view is made by gm_map_shared, one derived
 * read-only capability per frame, because one frame capability maps in at most one place.
 */
#include "canary_screenshot.h"
#include "oblob.h"
#include <lucas/gm.h>
#include <stdio.h>
#include <string.h>

#define PAGE_4K 4096u
#define CANARY_SCREENSHOT_MAX_FRAMES 1024
#define CANARY_SCREENSHOT_ORCH_VIEW_BASE 0x3000000000UL   /* orch self-view window to draw the asset */

static struct { int used; uint32_t w,h,stride,csum; oblob_t blob; uint64_t frames[CANARY_SCREENSHOT_MAX_FRAMES]; } g_canary_screenshot;

static uint32_t fnv1a(const uint8_t *p, size_t n){uint32_t h=2166136261u;for(size_t i=0;i<n;i++){h^=p[i];h*=16777619u;}return h;}

int orch_canary_screenshot_init(const uint8_t *bgra, uint32_t len, uint32_t w, uint32_t h)
{
    if (g_canary_screenshot.used) return 0;
    if ((len + PAGE_4K - 1) / PAGE_4K > CANARY_SCREENSHOT_MAX_FRAMES) { printf("[canary] %u B too big\n", len); return -1; }
    if (oblob_init(&g_canary_screenshot.blob, g_canary_screenshot.frames, CANARY_SCREENSHOT_MAX_FRAMES,
                   CANARY_SCREENSHOT_ORCH_VIEW_BASE, len)) {
        printf("[canary] orch frames/self-map failed\n");
        return -1;
    }
    memcpy((void *)g_canary_screenshot.blob.va, bgra, len);
    g_canary_screenshot.used = 1; g_canary_screenshot.w = w; g_canary_screenshot.h = h; g_canary_screenshot.stride = w * 4;
    g_canary_screenshot.csum = fnv1a((const uint8_t *)g_canary_screenshot.blob.va, len);
    printf("[canary] init %ux%u %u frames fnv1a=0x%08x\n", w, h, (unsigned)g_canary_screenshot.blob.n, g_canary_screenshot.csum);
    return 0;
}

uintptr_t orch_canary_screenshot_map_view(lucas_state_t *st, uintptr_t base, uint32_t *w, uint32_t *h, uint32_t *stride)
{
    if (!g_canary_screenshot.used || !st) return 0;
    if (gm_map_shared(st, g_canary_screenshot.blob.frames, g_canary_screenshot.blob.n, base, sot_CanRead)) {
        printf("[canary] client view @0x%lx failed\n", base);
        return 0;
    }
    if (w)*w=g_canary_screenshot.w;
    if (h)*h=g_canary_screenshot.h;
    if (stride)*stride=g_canary_screenshot.stride;
    printf("[canary] view mapped @0x%lx (%zu frames RO)\n", base, g_canary_screenshot.blob.n);
    return base;
}
uint32_t orch_canary_screenshot_checksum(void){ return g_canary_screenshot.csum; }
int orch_canary_screenshot_ready(void){ return g_canary_screenshot.used; }
