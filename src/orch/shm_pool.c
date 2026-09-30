#include <sot/ipc.h>
/* sotOs · orch · Wayland L13 shared-memory pixel pool.
 *
 * A single seL4 Page (frame) capability can be mapped into AT MOST ONE
 * address space.  To share one physical frame between two vspaces (the guest
 * client and the compositor) we allocate a SECOND, read-only capability to the
 * same frame (vka_cspace_alloc_path + vka_cnode_copy with sot_CanRead) and map
 * that copy into the second space.  Both caps back the same physical frame, so
 * the compositor sees the client's pixels with zero copies.
 *
 * Originals  → guest vspace, read-write (the client draws here).
 * RO copies  → compositor PD, read-only  (the compositor scans-out from here).
 *
 * Precedents matched exactly: src/root/procd_shm_map.c (cap-copy + two-PD map),
 * src/orch/fork.c (cap-copy before vspace_map_pages_at_vaddr into a child),
 * src/orch/spawn.c:orch_parent_new_pages (vka_alloc_frame + sotutils_map_page).
 */
#include "shm_pool.h"
#include <stdio.h>
#include <string.h>
#include <vka/vka.h>
#include <vka/object.h>
#include <vka/capops.h>          /* vka_cnode_copy */
#include <sotutils/mapping.h>
#include <sotutils/vspace.h>
#include <orch/wl_ctl.h>

extern vka_t *orch_vka(void);
#define PAGE_4K 4096u
#define SHM_BUF_WIRE_MAX 8   /* live wl_buffers tracked per pool (M4 refcount) */

/* M4 · pool lifetime/refcount.  A pool's backing (frames + RO copies + the two
 * mappings) must outlive every reference to it.  References, counted in
 * `refcount`, are WAYLAND-PROTOCOL refs only: the wl_shm_pool object (alloc→
 * pool.destroy) and each wl_buffer (create_buffer→buffer.destroy).  These arrive
 * as forwarded wire requests, so libwayland's flush orders them correctly.  The
 * memfd fd is NOT counted — close() is an immediate syscall that races ahead of
 * the BUFFERED wl_buffer.destroy, so it can't gate the free.  refcount starts at
 * 1 at alloc (the pending pool object, released by pool.destroy).  At 0 freed:
 * guest unmap + reservation, compositor unmap, frames + copy caps.  A sotbox
 * exit force-frees its still-referenced pools (orch_shm_pool_free_owner). */
struct shm_pool {
    int          used;
    int          refcount;
    uint32_t     owner;            /* synthetic_pid of the client sotbox */
    size_t       size, nframes;
    vka_object_t frames[ORCH_SHM_MAX_FRAMES];   /* originals (RW → guest) */
    sot_cap_t    copies[ORCH_SHM_MAX_FRAMES];    /* RO copies (→ compositor) */
    /* mapping state for clean teardown */
    vspace_t    *gvs; uintptr_t gbase; reservation_t gres; int gmapped;
    uintptr_t    cbase; int cmapped;   /* §5f · the compositor's own mapping */
    /* wl wire-object ids for refcount events.  Wire ids are per-CONNECTION, so a
     * sotbox with >1 wayland fd would collide on (owner) alone → events keyed on
     * (owner, conn_fd) to disambiguate (a hostile guest could open 2 conns). */
    uint32_t     owner_has_conn;                 /* 1 once attached (conn_fd valid) */
    uint64_t     conn_fd;                        /* the wayland socket fd that owns it */
    uint32_t     pool_wire_id;                   /* wl_shm_pool object id (0 = none) */
    uint32_t     buf_wire_ids[SHM_BUF_WIRE_MAX]; /* live wl_buffer ids */
};
static struct shm_pool g_pools[ORCH_SHM_MAX_POOLS];

static void orch_shm_pool_free(int id);   /* fwd */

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

int orch_shm_pool_alloc(size_t size, uint32_t owner)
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
        if (vka_alloc_frame(vka, sot_PageBits, &p->frames[i])) {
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
        if (vka_cnode_copy(&dst, &src, sot_CanRead)) {
            printf("[orch-shm] cnode_copy %zu failed\n", i);
            vka_cspace_free_path(vka, dst);
            shm_free_copies(vka, p, i);   /* copies[0..i) */
            for (size_t j = 0; j <= i; ++j) vka_free_object(vka, &p->frames[j]);
            return -1;
        }
        p->copies[i] = dst.capPtr;
    }
    p->used = 1; p->size = size; p->nframes = nframes;
    p->refcount = 1;          /* the pending pool object (released by pool.destroy) */
    p->owner = owner;
    printf("[orch-shm] pool id=%d size=%zu frames=%zu owner=%u (orig+RO copy each, rc=1)\n",
           id, size, nframes, owner);
    return id;
}

/* Free frames + RO copies for indices [from,to) (a failed/partial grow range). */
static void shm_free_range(vka_t *vka, struct shm_pool *p, size_t from, size_t to)
{
    for (size_t i = from; i < to; ++i) {
        if (p->copies[i]) {
            cspacepath_t cp; vka_cspace_make_path(vka, p->copies[i], &cp);
            vka_cnode_delete(&cp); vka_cspace_free_path(vka, cp); p->copies[i] = 0;
        }
        vka_free_object(vka, &p->frames[i]);
    }
}

/* Alloc frame + RO copy for each index in [from,to).  On any failure, frees the
 * range it allocated and returns -1 (mirrors the orch_shm_pool_alloc loop). */
static int shm_alloc_range(vka_t *vka, struct shm_pool *p, size_t from, size_t to)
{
    for (size_t i = from; i < to; ++i) {
        if (vka_alloc_frame(vka, sot_PageBits, &p->frames[i])) {
            shm_free_range(vka, p, from, i); return -1;
        }
        cspacepath_t src, dst;
        vka_cspace_make_path(vka, p->frames[i].cptr, &src);
        if (vka_cspace_alloc_path(vka, &dst)) {
            vka_free_object(vka, &p->frames[i]); shm_free_range(vka, p, from, i); return -1;
        }
        if (vka_cnode_copy(&dst, &src, sot_CanRead)) {
            vka_cspace_free_path(vka, dst); vka_free_object(vka, &p->frames[i]);
            shm_free_range(vka, p, from, i); return -1;
        }
        p->copies[i] = dst.capPtr;
    }
    return 0;
}

/* Grow a pool to cover new_size bytes (alloc the extra frames + extend any live
 * mappings).  No-op if it already fits.  A client re-sizes its memfd
 * (libwayland-cursor grows the shared cursor pool per image; a toolkit may
 * ftruncate its framebuffer larger) → the pool must follow or the guest faults
 * past the mapping.  The guest reservation is sized to the actual frames (so
 * teardown is clean + the slot is reusable); since sotutils can't grow a
 * reservation, an already-mapped pool is RE-reserved at the SAME base and
 * remapped — the base is unchanged (guest pointers stay valid) and the frames'
 * physical memory persists across unmap+remap (the guest is blocked in the
 * syscall, so there is no concurrent access).  Returns 0 on success/no-op, -1 on
 * failure (frames added in this call are rolled back). */
int orch_shm_pool_grow(int id, size_t new_size)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used) return -1;
    struct shm_pool *p = &g_pools[id];
    size_t need = (new_size + PAGE_4K - 1) / PAGE_4K;
    if (need <= p->nframes) { if (new_size > p->size) p->size = new_size; return 0; }
    if (need > ORCH_SHM_MAX_FRAMES) {
        printf("[orch-shm] grow id=%d %zu B (%zu frames) > cap %u\n", id, new_size, need, ORCH_SHM_MAX_FRAMES);
        return -1;
    }
    vka_t *vka = orch_vka();
    size_t old = p->nframes;
    if (shm_alloc_range(vka, p, old, need)) {
        printf("[orch-shm] grow id=%d alloc %zu->%zu failed\n", id, old, need);
        return -1;
    }
    /* extend the live GUEST mapping: re-reserve a bigger window at the SAME base. */
    if (p->gmapped && p->gvs) {
        vspace_unmap_pages(p->gvs, (void *)p->gbase, old, sot_PageBits, NULL);
        vspace_free_reservation(p->gvs, p->gres);
        reservation_t r = vspace_reserve_range_at(p->gvs, (void *)p->gbase, need * PAGE_4K,
                                                  sot_AllRights, 1);
        if (!r.res) { printf("[orch-shm] grow re-reserve @0x%lx failed\n", p->gbase);
                      shm_free_range(vka, p, old, need); p->gmapped = 0; return -1; }
        sot_cap_t caps[ORCH_SHM_MAX_FRAMES];
        for (size_t i = 0; i < need; ++i) caps[i] = p->frames[i].cptr;
        int err = vspace_map_pages_at_vaddr(p->gvs, caps, NULL, (void *)p->gbase, need, sot_PageBits, r);
        if (err) { printf("[orch-shm] grow remap @0x%lx err=%d\n", p->gbase, err);
                   vspace_free_reservation(p->gvs, r); shm_free_range(vka, p, old, need); p->gmapped = 0; return -1; }
        p->gres = r;
    }
    /* §5f · extend the COMPOSITOR's mapping by SENDING the new frames. The old
     * ones stay mapped, so only [old, need) travels. This path is easy to
     * overlook -- a pool that grows is the same object, and leaving it here
     * mapping through a PML4 would have kept exactly the cap §5f removes alive
     * for every client that resizes its pool (libwayland-cursor does, on the
     * first pointer motion). A grown pool that the compositor cannot see is
     * refused whole rather than left half mapped. */
    if (p->cmapped) {
        extern sot_cap_t orch_wayland_ctl_ep(void);
        sot_cap_t ctl = orch_wayland_ctl_ep();
        for (size_t i = old; i < need; ++i) {
            uintptr_t want = p->cbase + i * PAGE_4K;
            sot_word_t st = 1, rw = 0; uintptr_t got = 0;
            if (ctl != 0 && i < WL_POOL_SLOTS) {
                sot_msg_t m;
                sot_msg_init(&m, 0);
                sot_msg_put(&m, WL_CTL_POOL_FRAME);
                sot_msg_put(&m, (uint64_t)id);
                sot_msg_put(&m, (uint64_t)i);
                sot_msg_put(&m, (uint64_t)need);
                sot_msg_add_cap(&m, p->copies[i]);
                sot_msg_call(ctl, &m);
                st = (sot_word_t)m.label;
                rw = (sot_word_t)m.len;
                got = rw >= 1 ? (uintptr_t)sot_msg_get(&m, 0) : 0;
            }
            if (st != 0 || rw != WL_CTL_REPLY_WORDS || got != want) {
                printf("[orch-shm] grow id=%d frame %zu REFUSED st=%lu va=0x%lx "
                       "want=0x%lx · pool no longer visible to the compositor\n",
                       id, i, (unsigned long)st, (unsigned long)got,
                       (unsigned long)want);
                p->cmapped = 0;
                break;
            }
        }
    }
    p->nframes = need; p->size = new_size;
    printf("[orch-shm] pool id=%d grew %zu->%zu frames (%zu B)\n", id, old, need, new_size);
    return 0;
}

uintptr_t orch_shm_pool_map_guest(int id, vspace_t *gv, uintptr_t base, size_t want_size)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used || !gv) return 0;
    struct shm_pool *p = &g_pools[id];
    /* The guest's mmap length is the source of truth: grow the pool to cover it
     * (libwayland-cursor mmaps the cursor pool larger than its first fallocate). */
    size_t need = (want_size + PAGE_4K - 1) / PAGE_4K;
    if (need > p->nframes && orch_shm_pool_grow(id, want_size)) return 0;
    /* Idempotent re-map: a client may mmap the SAME pool more than once (munmap is
     * a no-op so the mapping stays live).  grow() above already extended it, so
     * return the existing window instead of re-reserving an occupied vaddr (which
     * floods "guest reserve failed" and makes cursor images fail to load). */
    if (p->gmapped && p->gvs == gv) return p->gbase;
    /* Stride each pool to its own guest window (mirrors map_compositor) so a
     * client with >1 live pool never re-reserves an occupied guest vaddr.  The
     * reservation is sized to the actual frames so teardown frees it cleanly and
     * the strided slot is reusable by a later pool; a grow re-reserves bigger. */
    base += (uintptr_t)id * ORCH_SHM_MAX_FRAMES * PAGE_4K;
    reservation_t r = vspace_reserve_range_at(gv, (void *)base, p->nframes * PAGE_4K,
                                              sot_AllRights, 1);
    if (!r.res) { printf("[orch-shm] guest reserve @0x%lx failed\n", base); return 0; }
    sot_cap_t caps[ORCH_SHM_MAX_FRAMES];
    for (size_t i = 0; i < p->nframes; ++i) caps[i] = p->frames[i].cptr;
    int err = vspace_map_pages_at_vaddr(gv, caps, NULL, (void *)base, p->nframes, sot_PageBits, r);
    if (err) { printf("[orch-shm] guest map @0x%lx err=%d\n", base, err); vspace_free_reservation(gv, r); return 0; }
    p->gvs = gv; p->gbase = base; p->gres = r; p->gmapped = 1;   /* M4 · for clean free */
    return base;
}

/* §5f step 2 · SEND the frames instead of mapping them.
 *
 * The old function took the compositor's PML4 and called sotutils_map_page into
 * someone else's address space. That cap -- the power to map anything anywhere
 * in the compositor, which seL4 x86 has no narrower form of -- is the whole of
 * §5f. Here orch sends each RO frame cap over the endpoint it already holds and
 * the compositor maps it itself.
 *
 * orch KEEPS its copy, because an IPC cap transfer derives rather than moves.
 * That is what makes teardown work without a second protocol: the compositor's
 * cap is a child of ours, so orch_shm_pool_free's revoke on our copy deletes
 * theirs and unmaps it, with no cooperation required from a component that is
 * holding a client's buffer.
 *
 * One frame per message because a receiver has ONE capability receive slot; a
 * 250-frame pool is 250 calls, which is microseconds and happens once per pool.
 *
 * The returned vaddr is computed, not reported back: it is a pure function of
 * the pool id (wl_ctl.h), the compositor derives the same value, and the point
 * is that orch no longer knows anything about that address space beyond the
 * contract. Returns 0 on any failure -- the caller then forwards create_pool
 * raw, which the compositor already handles as an unmappable pool. */
uintptr_t orch_shm_pool_send_to_compositor(int id, sot_cap_t wl_ep)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used || wl_ep == 0) return 0;
    struct shm_pool *p = &g_pools[id];
    if (id >= WL_MAX_POOLS || p->nframes > WL_POOL_SLOTS) {
        printf("[orch-shm] pool id=%d nframes=%zu exceeds the compositor window\n",
               id, p->nframes);
        return 0;
    }
    for (size_t i = 0; i < p->nframes; ++i) {
        sot_msg_t m;
        sot_msg_init(&m, 0);
        sot_msg_put(&m, WL_CTL_POOL_FRAME);
        sot_msg_put(&m, (uint64_t)id);
        sot_msg_put(&m, (uint64_t)i);
        sot_msg_put(&m, (uint64_t)p->nframes);
        sot_msg_add_cap(&m, p->copies[i]);
        sot_msg_call(wl_ep, &m);
        sot_word_t st  = (sot_word_t)m.label;
        sot_word_t rw  = (sot_word_t)m.len;
        uintptr_t got = rw >= 1 ? (uintptr_t)sot_msg_get(&m, 0) : 0;
        uintptr_t want = WL_POOL_VA(id) + (uintptr_t)i * PAGE_4K;
        /* The label alone is not enough. If the cap fails to transfer the
         * message becomes an ordinary wire frame to the compositor, and MR0=1
         * reads there as wl_display.sync -- which replies label 0. That is how
         * a transfer that delivered nothing reported every frame accepted.
         * The echoed vaddr is what makes the difference visible. */
        if (st != 0 || rw != WL_CTL_REPLY_WORDS || got != want) {
            printf("[orch-shm] pool id=%d frame %zu/%zu REFUSED st=%lu words=%lu "
                   "va=0x%lx want=0x%lx\n",
                   id, i, p->nframes, (unsigned long)st, (unsigned long)rw,
                   (unsigned long)got, (unsigned long)want);
            return 0;
        }
    }
    p->cbase = WL_POOL_VA(id); p->cmapped = 1;
    printf("[orch-shm] pool id=%d · %zu frame cap(s) sent · compositor maps @0x%lx\n",
           id, p->nframes, (unsigned long)p->cbase);
    return p->cbase;
}

size_t orch_shm_pool_size(int id){ return (id>=0&&id<ORCH_SHM_MAX_POOLS&&g_pools[id].used)?g_pools[id].size:0; }
size_t orch_shm_pool_nframes(int id){ return (id>=0&&id<ORCH_SHM_MAX_POOLS&&g_pools[id].used)?g_pools[id].nframes:0; }

/* M4 · release ALL of a pool's backing: guest unmap + reservation, compositor
 * unmap, original frames, RO copy caps.  Called only when refcount hits 0 (or
 * forced at owner teardown).  Idempotent via the `used` guard. */
static void orch_shm_pool_free(int id)
{
    sot_msg_t _m = {0};
    uint64_t _lbl_r = 0, _len_r = 0;
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used) return;
    struct shm_pool *p = &g_pools[id];
    vka_t *vka = orch_vka();
    /* 1) guest: unmap the RW originals (NULL vka = unmap only, don't free the
     *    frame objects — we free them below) + drop the reservation. */
    if (p->gmapped && p->gvs) {
        vspace_unmap_pages(p->gvs, (void *)p->gbase, p->nframes, sot_PageBits, NULL);
        vspace_free_reservation(p->gvs, p->gres);
    }
    /* 2a) §5f · THE COMPOSITOR HAS TO DELETE ITS OWN CAPS, and this is not a
     *     nicety. An IPC cap transfer creates a sibling, not a child, so nothing
     *     orch can revoke reaches the caps it handed over. Measured with this
     *     call missing: the frames stayed live for the kernel, the untyped's
     *     watermark never rewound, and the SECOND pool of the boot failed with
     *     "Untyped Retype: Insufficient memory" -- nine commits into a run that
     *     normally does 256. Freeing the originals while the compositor still
     *     maps them would also be a use-after-free of physical memory, which is
     *     the worse half of the same mistake.
     *
     *     Synchronous on purpose: the frames must not go back to the allocator
     *     until the compositor says its mappings are gone. orch already Calls
     *     this endpoint on every wire message, so no new liveness dependency. */
    extern sot_cap_t orch_wayland_ctl_ep(void);
    sot_cap_t ctl = orch_wayland_ctl_ep();
    if (p->cmapped && ctl != 0) {
        sot_msg_init(&_m, 0);
        sot_msg_set(&_m, 0, (uint64_t)(WL_CTL_POOL_DROP));
        sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)id));
        sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)p->nframes));
        _m.label = 0;
        _m.len = 3;
        sot_msg_call(ctl, &_m);
        _lbl_r = _m.label; _len_r = _m.len;
        sot_word_t st = _lbl_r;
        if (st != 0 || _len_r != WL_CTL_REPLY_WORDS)
            printf("[orch-shm] pool id=%d · compositor DROP refused st=%lu · "
                   "its mappings outlive the frames\n", id, (unsigned long)st);
    }

    /* 2) compositor: unmap the RO copies (raw sotutils_map_page mappings), then
     *    delete the copy caps + free their cslots. */
    for (size_t i = 0; i < p->nframes; ++i) {
        if (!p->copies[i]) continue;
        cspacepath_t cp;
        vka_cspace_make_path(vka, p->copies[i], &cp);
        /* REVOKE, not just unmap+delete. Since §5f the compositor holds its own
         * cap to this frame, derived from ours by the IPC transfer, and it is
         * that cap -- not p->copies[i] -- that carries the compositor's mapping.
         * Revoke deletes the children, and deleting a mapped frame cap unmaps
         * it, so the compositor's window is torn down by the kernel without
         * asking a component holding a client's buffer to cooperate. cpd != 0
         * marks a pool that went out the OLD way (the send failed and the PD
         * path ran), which still needs its own unmap. */
        vka_cnode_delete(&cp);
        vka_cspace_free_path(vka, cp);
        p->copies[i] = 0;
    }
    /* 3) free the original frame objects (already unmapped from the guest). */
    for (size_t i = 0; i < p->nframes; ++i) vka_free_object(vka, &p->frames[i]);
    printf("[orch-shm] pool id=%d freed (owner=%u nframes=%zu)\n",
           id, p->owner, p->nframes);
    memset(p, 0, sizeof(*p));   /* used = 0 */
}

static void shm_unref(int id, const char *why)
{
    (void)why;   /* call-site reason; the free path logs its own line */
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used) return;
    struct shm_pool *p = &g_pools[id];
    if (p->refcount > 0) p->refcount--;
    if (p->refcount <= 0) orch_shm_pool_free(id);
}

/* create_pool seen: bind the wl_shm_pool wire id to this pool.  No refcount
 * change — alloc's rc=1 already represents the pool object (released by
 * pool.destroy); this just records the wire id for the destroy/create_buffer
 * events that follow. */
void orch_shm_pool_attach(int id, uint32_t owner, uint64_t conn_fd, uint32_t pool_wire_id)
{
    if (id < 0 || id >= ORCH_SHM_MAX_POOLS || !g_pools[id].used) return;
    struct shm_pool *p = &g_pools[id];
    p->owner = owner;
    p->conn_fd = conn_fd;
    p->owner_has_conn = 1;
    p->pool_wire_id = pool_wire_id;
}

/* Force-free every pool owned by a sotbox that is being torn down (its objects
 * may still be "live" — exit-with-live-objects).  Run while the guest vspace is
 * still valid (early in sotbox_destroy). */
void orch_shm_pool_free_owner(uint32_t owner)
{
    for (int i = 0; i < ORCH_SHM_MAX_POOLS; ++i)
        if (g_pools[i].used && g_pools[i].owner == owner) {
            printf("[orch-shm] pool id=%d force-free on owner=%u teardown (rc=%d)\n",
                   i, owner, g_pools[i].refcount);
            orch_shm_pool_free(i);
        }
}

/* Observe a forwarded wl request and maintain the buffer/pool refcount.
 * Matches ONLY tracked wire-ids keyed by (owner, conn_fd) — wire ids are
 * per-connection, so a sotbox with >1 wayland fd can't cross-collide (and
 * wl_surface/xdg ids never match a tracked pool/buffer id within a connection).
 * obj=request target, opcode, new_id=arg0 (for create_buffer). */
void orch_shm_pool_wire_event(uint32_t owner, uint64_t conn_fd, uint32_t obj, uint32_t opcode, uint32_t new_id)
{
    if (obj == 0) return;
    for (int i = 0; i < ORCH_SHM_MAX_POOLS; ++i) {
        struct shm_pool *p = &g_pools[i];
        if (!p->used || !p->owner_has_conn || p->owner != owner || p->conn_fd != conn_fd) continue;
        if (p->pool_wire_id && p->pool_wire_id == obj) {
            if (opcode == 0) {            /* wl_shm_pool.create_buffer(new_id,...) */
                int stored = 0;
                for (int b = 0; b < SHM_BUF_WIRE_MAX; ++b)
                    if (p->buf_wire_ids[b] == 0) { p->buf_wire_ids[b] = new_id; stored = 1; break; }
                /* Only count a ref we can later DROP — if the tracking table is
                 * full the buffer is untracked, so counting it would pin the pool
                 * until teardown (its destroy can't find the id to decrement). */
                if (stored) p->refcount++;   /* ref B */
                else printf("[orch-shm] pool id=%d buf table full · buffer %u untracked\n", i, new_id);
            } else if (opcode == 1) {     /* wl_shm_pool.destroy */
                p->pool_wire_id = 0;
                shm_unref(i, "pool.destroy");   /* drop ref C (may free) */
            }
            return;
        }
        for (int b = 0; b < SHM_BUF_WIRE_MAX; ++b) {
            if (p->buf_wire_ids[b] && p->buf_wire_ids[b] == obj) {
                if (opcode == 0) {        /* wl_buffer.destroy */
                    p->buf_wire_ids[b] = 0;
                    shm_unref(i, "buffer.destroy");   /* drop ref B (may free) */
                }
                return;
            }
        }
    }
}
