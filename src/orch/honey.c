/* sotOs · orch · Wayland L14a Honey Screenshot pool.
 *
 * The INVERSE of L13's shm_pool.  L13 took a client's own RW pool and exposed a
 * RO copy to the compositor (client draws, compositor scans out).  Here orch
 * OWNS a baked GNOME-desktop frame (the "Honey Screenshot") and maps it
 * READ-ONLY into a hostile client's address space — so a screen-capture /
 * frame-grab attempt reads the planted scene, never the real screen.
 *
 * Originals → orch's OWN PML4, read-write (orch memcpy's the baked asset in).
 * RO copies → hostile client vspace, read-only  (the client reads the plant).
 *
 * Self-map uses sel4utils_map_page into SEL4UTILS_PD_SLOT (the
 * orch_parent_new_pages idiom in spawn.c:163) — orch's g_parent_vspace
 * implements only new_pages/map_pages/get_cap, so vspace_reserve_range_at /
 * orch_parent_vspace_ptr are NOT usable for orch's own space.  Per-view RO caps
 * are minted per-call (vka_cspace_alloc_path + vka_cnode_copy with seL4_CanRead)
 * because one frame cap maps into at most one vspace — exactly shm_pool.c's
 * cap-copy idiom.
 */
#include "honey.h"
#include <stdio.h>
#include <string.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>          /* vka_cnode_copy / vka_cnode_delete */
#include <sel4utils/mapping.h>
#include <sel4utils/vspace.h>
#include <sel4utils/process.h>   /* SEL4UTILS_PD_SLOT */

extern vka_t *orch_vka(void);
#define PAGE_4K 4096u
#define HONEY_MAX_FRAMES 1024
#define HONEY_ORCH_VIEW_BASE 0x3000000000UL   /* orch self-view window to draw the asset */

static struct { int used; size_t nframes; uint32_t w,h,stride,csum; uintptr_t orch_va;
                vka_object_t frames[HONEY_MAX_FRAMES]; } g_honey;

static uint32_t fnv1a(const uint8_t *p, size_t n){uint32_t h=2166136261u;for(size_t i=0;i<n;i++){h^=p[i];h*=16777619u;}return h;}

int orch_honey_init(const uint8_t *bgra, uint32_t len, uint32_t w, uint32_t h)
{
    if (g_honey.used) return 0;
    size_t nframes = (len + PAGE_4K - 1) / PAGE_4K;
    if (nframes > HONEY_MAX_FRAMES) { printf("[honey] %u B too big\n", len); return -1; }
    vka_t *vka = orch_vka();
    for (size_t i = 0; i < nframes; ++i)
        if (vka_alloc_frame(vka, seL4_PageBits, &g_honey.frames[i])) {
            printf("[honey] alloc_frame %zu failed\n", i);
            for (size_t j=0;j<i;++j) vka_free_object(vka,&g_honey.frames[j]); return -1;
        }
    /* Map ORIGINALS RW into orch's OWN PML4 (SEL4UTILS_PD_SLOT) at a fixed bump
     * vaddr, then memcpy the asset. (orch_parent_new_pages idiom — g_parent_vspace
     * has no reserve/map_at_vaddr.) */
    uintptr_t base = HONEY_ORCH_VIEW_BASE;
    for (size_t i = 0; i < nframes; ++i) {
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS]; int npaging = VSPACE_MAP_PAGING_OBJECTS;
        if (sel4utils_map_page(vka, SEL4UTILS_PD_SLOT, g_honey.frames[i].cptr,
                               (void *)(base + i*PAGE_4K), seL4_AllRights, 1, paging, &npaging)) {
            printf("[honey] orch self-map frame %zu @0x%lx failed\n", i, base+i*PAGE_4K);
            for (size_t j=0;j<nframes;++j) vka_free_object(vka,&g_honey.frames[j]); return -1;
        }
    }
    memcpy((void *)base, bgra, len);
    g_honey.used=1; g_honey.nframes=nframes; g_honey.w=w; g_honey.h=h; g_honey.stride=w*4;
    g_honey.orch_va=base;
    g_honey.csum = fnv1a((const uint8_t*)base, len);
    printf("[honey] init %ux%u %u frames fnv1a=0x%08x\n", w, h, (unsigned)nframes, g_honey.csum);
    return 0;
}

uintptr_t orch_honey_map_view(vspace_t *cv, uintptr_t base, uint32_t *w, uint32_t *h, uint32_t *stride)
{
    if (!g_honey.used || !cv) return 0;
    vka_t *vka = orch_vka();
    /* β·static: orch_main is single-threaded — one map_view completes before the next begins,
     * so a shared static view-buffer is safe and avoids a ~120 KiB stack frame at full-res. */
    static seL4_CPtr ro[HONEY_MAX_FRAMES]; static cspacepath_t rop[HONEY_MAX_FRAMES]; size_t made = 0;
    for (size_t i=0;i<g_honey.nframes;++i) {            /* fresh RO copy per view */
        cspacepath_t src; vka_cspace_make_path(vka, g_honey.frames[i].cptr, &src);
        if (vka_cspace_alloc_path(vka,&rop[i]) || vka_cnode_copy(&rop[i],&src,seL4_CanRead)) {
            printf("[honey] view copy %zu failed\n", i);
            for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); }
            return 0;
        }
        ro[i]=rop[i].capPtr; made++;
    }
    reservation_t r = vspace_reserve_range_at(cv,(void*)base,g_honey.nframes*PAGE_4K,seL4_CanRead,1);
    if (!r.res) { printf("[honey] client reserve @0x%lx failed\n", base);
        for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); } return 0; }
    if (vspace_map_pages_at_vaddr(cv, ro, NULL, (void*)base, g_honey.nframes, seL4_PageBits, r)) {
        printf("[honey] client map @0x%lx failed\n", base);
        /* map_pages_at_vaddr may install some pages before failing — unmap the
         * range so no frames dangle in the client vspace, then free caps+reservation. */
        vspace_unmap_pages(cv, (void*)base, g_honey.nframes, seL4_PageBits, NULL);
        vspace_free_reservation(cv, r);
        for (size_t j=0;j<made;++j){ vka_cnode_delete(&rop[j]); vka_cspace_free_path(vka,rop[j]); } return 0; }
    if (w)*w=g_honey.w; if (h)*h=g_honey.h; if (stride)*stride=g_honey.stride;
    printf("[honey] view mapped @0x%lx (%zu frames RO)\n", base, g_honey.nframes);
    return base;
}
uint32_t orch_honey_checksum(void){ return g_honey.csum; }
int orch_honey_ready(void){ return g_honey.used; }
