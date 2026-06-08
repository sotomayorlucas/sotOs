/* sotOs · orch · Wayland L13 shared-memory pixel pool.
 *
 * A single seL4 Page (frame) capability can be mapped into AT MOST ONE
 * address space.  To share one physical frame between two vspaces (the guest
 * client and the compositor) we allocate a SECOND, read-only capability to the
 * same frame (vka_cspace_alloc_path + vka_cnode_copy with seL4_CanRead) and map
 * that copy into the second space.  Both caps back the same physical frame, so
 * the compositor sees the client's pixels with zero copies.
 *
 * Originals  → guest vspace, read-write (the client draws here).
 * RO copies  → compositor PD, read-only  (the compositor scans-out from here).
 *
 * Precedents matched exactly: src/root/procd_shm_map.c (cap-copy + two-PD map),
 * src/orch/fork.c (cap-copy before vspace_map_pages_at_vaddr into a child),
 * src/orch/spawn.c:orch_parent_new_pages (vka_alloc_frame + sel4utils_map_page).
 */
#include "shm_pool.h"
#include <stdio.h>
#include <string.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>          /* vka_cnode_copy */
#include <sel4utils/mapping.h>
#include <sel4utils/vspace.h>

extern vka_t *orch_vka(void);
#define PAGE_4K 4096u

struct shm_pool {
    int          used;
    size_t       size, nframes;
    vka_object_t frames[ORCH_SHM_MAX_FRAMES];   /* originals (RW → guest) */
    seL4_CPtr    copies[ORCH_SHM_MAX_FRAMES];    /* RO copies (→ compositor) */
};
static struct shm_pool g_pools[ORCH_SHM_MAX_POOLS];

/* Delete + free the first `n` RO copy caps made so far (alloc error paths).
 * At alloc time the copies exist but are NOT yet mapped (map_compositor runs
 * later), so a plain cnode_delete + cspace_free reclaims them — no unmap. */
static void shm_free_copies(vka_t *vka, struct shm_pool *p, size_t n)
{
    for (size_t j = 0; j < n; ++j) {
        if (!p->copies[j]) continue;
        cspacepath_t cp;
        vka_cspace_make_path(vka, p->copies[j], &cp);
        vka_cnode_delete(&cp);
        vka_cspace_free_path(vka, cp);
        p->copies[j] = 0;
    }
}

int orch_shm_pool_alloc(size_t size)
{
    if (size == 0) return -1;
    size_t nframes = (size + PAGE_4K - 1) / PAGE_4K;
    if (nframes > ORCH_SHM_MAX_FRAMES) {
        printf("[orch-shm] %zu B (%zu frames) > cap %u\n", size, nframes, ORCH_SHM_MAX_FRAMES);
        return -1;
    }
    int id = -1;
    for (int i = 0; i < ORCH_SHM_MAX_POOLS; ++i) if (!g_pools[i].used) { id = i; break; }
    if (id < 0) { printf("[orch-shm] no free pool slot\n"); return -1; }

    vka_t *vka = orch_vka();
    struct shm_pool *p = &g_pools[id];
    memset(p, 0, sizeof(*p));
    for (size_t i = 0; i < nframes; ++i) {
        if (vka_alloc_frame(vka, seL4_PageBits, &p->frames[i])) {
            printf("[orch-shm] vka_alloc_frame %zu failed\n", i);
            shm_free_copies(vka, p, i);   /* copies[0..i) made so far */
            for (size_t j = 0; j < i; ++j) vka_free_object(vka, &p->frames[j]);
            return -1;
        }
        cspacepath_t src, dst;
        vka_cspace_make_path(vka, p->frames[i].cptr, &src);
        if (vka_cspace_alloc_path(vka, &dst)) {
            printf("[orch-shm] cspace_alloc %zu failed\n", i);
            shm_free_copies(vka, p, i);   /* copies[0..i) */
            for (size_t j = 0; j <= i; ++j) vka_free_object(vka, &p->frames[j]);
            return -1;
        }
        if (vka_cnode_copy(&dst, &src, seL4_CanRead)) {
            printf("[orch-shm] cnode_copy %zu failed\n", i);
            vka_cspace_free_path(vka, dst);
            shm_free_copies(vka, p, i);   /* copies[0..i) */
            for (size_t j = 0; j <= i; ++j) vka_free_object(vka, &p->frames[j]);
            return -1;
        }
        p->copies[i] = dst.capPtr;
    }
    p->used = 1; p->size = size; p->nframes = nframes;
    printf("[orch-shm] pool id=%d size=%zu frames=%zu (orig+RO copy each)\n", id, size, nframes);
    return id;
}

uintptr_t orch_shm_pool_map_guest(int id, vspace_t *gv, uintptr_t base)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used || !gv) return 0;
    struct shm_pool *p = &g_pools[id];
    /* Stride each pool to its own guest window (mirrors map_compositor) so a
     * client with >1 live pool (e.g. a toolkit with two windows, each a wl_shm
     * framebuffer) never re-reserves an occupied guest vaddr. base is the
     * caller's window start; pool id gets ORCH_SHM_MAX_FRAMES*4K. */
    base += (uintptr_t)id * ORCH_SHM_MAX_FRAMES * PAGE_4K;
    reservation_t r = vspace_reserve_range_at(gv, (void *)base, p->nframes * PAGE_4K,
                                              seL4_AllRights, 1);
    if (!r.res) { printf("[orch-shm] guest reserve @0x%lx failed\n", base); return 0; }
    seL4_CPtr caps[ORCH_SHM_MAX_FRAMES];
    for (size_t i = 0; i < p->nframes; ++i) caps[i] = p->frames[i].cptr;
    int err = vspace_map_pages_at_vaddr(gv, caps, NULL, (void *)base, p->nframes, seL4_PageBits, r);
    if (err) { printf("[orch-shm] guest map @0x%lx err=%d\n", base, err); return 0; }
    printf("[orch-shm] pool id=%d -> guest @0x%lx (%zu frames, RW)\n", id, base, p->nframes);
    return base;
}

uintptr_t orch_shm_pool_map_compositor(int id, seL4_CPtr comp_pd, uintptr_t base)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used || comp_pd == 0) return 0;
    struct shm_pool *p = &g_pools[id];
    vka_t *vka = orch_vka();
    /* Stride each pool to its own window so a 2nd create_pool (multi-pool client)
     * never re-maps an occupied compositor vaddr. base is the caller's window
     * start; each pool id gets ORCH_SHM_MAX_FRAMES*4K. Returns the strided vaddr. */
    uintptr_t eff_base = base + (uintptr_t)id * ORCH_SHM_MAX_FRAMES * PAGE_4K;
    base = eff_base;
    for (size_t i = 0; i < p->nframes; ++i) {
        vka_object_t paging[VSPACE_MAP_PAGING_OBJECTS]; int npaging = VSPACE_MAP_PAGING_OBJECTS;
        int err = sel4utils_map_page(vka, comp_pd, p->copies[i], (void *)(base + i*PAGE_4K),
                                     seL4_CanRead, 1, paging, &npaging);
        if (err) { printf("[orch-shm] comp map frame=%zu @0x%lx err=%d\n", i, base+i*PAGE_4K, err); return 0; }
    }
    printf("[orch-shm] pool id=%d -> compositor pd=%lu @0x%lx (%zu frames, RO)\n",
           id, (unsigned long)comp_pd, base, p->nframes);
    return base;
}

size_t orch_shm_pool_size(int id){ return (id>=0&&id<ORCH_SHM_MAX_POOLS&&g_pools[id].used)?g_pools[id].size:0; }
size_t orch_shm_pool_nframes(int id){ return (id>=0&&id<ORCH_SHM_MAX_POOLS&&g_pools[id].used)?g_pools[id].nframes:0; }
