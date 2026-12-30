/* lucas/gm.h · guest memory: the ONE interface through which orch's guest handlers reach a sotbox's address space and kernel objects, natively
 * (M3).  A sotbox's memory is its arena (orch/arena.h): a libsot guest (sot/guest.h) whose slots, untyped, page records and reservations
 * the functions below use.  Nothing here asks a library what is mapped where: the guest's address space is a table orch keeps
 * (sot/space.h), and every change is made to the kernel and to the table together or not at all. */
#ifndef LUCAS_GM_H
#define LUCAS_GM_H

#include <lucas/state.h>
#include <lucas/cpu_profile.h>
#include <lucas/gmtypes.h>
#include <lucas/gt.h>
#include <orch/arena.h>
#include <sot/guest.h>
#include <sot/types.h>
#include <string.h>
#include <stdio.h>

extern sot_mem_t *orch_native(void);
extern sot_cap_t orch_get_fault_ep(void);


#define GM_PEEK_BASE   0x6d0000000000ULL       /* orch's window onto guest frames: GM_PEEK_N pages of orch's own space */
#define GM_PEEK_N      64
#define GM_SCRATCH_VA  (GM_PEEK_BASE + (uint64_t)GM_PEEK_N * 4096)   /* one more page: staging for writes, reads and zeroing */

static inline sot_guest_t *gm_g(lucas_state_t *st) { return &st->arena->guest; }

/* Rights: the kernel's mask is R=1 W=2 X=4.  A legacy rights word has no X: a page is executable unless the mapping asks for NX. */
static inline uint32_t gm__mask(sot_CapRights_t r)
{
    return (sot_CapRights_get_capAllowRead(r) ? SOT_R : 0) | (sot_CapRights_get_capAllowWrite(r) ? SOT_W : 0) | SOT_X;
}

static inline uint32_t gm__mask_attrs(sot_CapRights_t r, sot_X86_VMAttributes attrs)
{
    uint32_t m = gm__mask(r);
    return (attrs & sot_X86_ExecuteNever) ? (m & ~(uint32_t)SOT_X) : m;
}

/* The guest's address space gets its VSpace capability once the VSpace object exists. */
static inline void gm_bind_vspace(lucas_state_t *st, sot_cap_t vspace) { gm_g(st)->space->vs = vspace; }

/* ---- what is mapped where ---- */

/* The frame capability mapped at va in the guest, or 0. */
static inline sot_cap_t gm_frame(lucas_state_t *st, uintptr_t va)
{
    struct sot_pg *p = sot_space_find(gm_g(st)->space, va & ~4095ULL);
    return p ? (sot_cap_t)p->frame : 0;
}

/* Claim [va, va + bytes) in the guest with `rights`; .res == NULL if the range is taken. */
static inline gm_res_t gm_reserve(lucas_state_t *st, uintptr_t va, size_t bytes, sot_CapRights_t rights, int cacheable)
{
    gm_res_t r = { 0 };
    (void)cacheable;                           /* the kernel does not distinguish cached from uncached mappings */
    if (sot_vareserve_at_r(&gm_g(st)->space->va, va, bytes, gm__mask(rights)) == 0)
        r.res = (void *)va;
    return r;
}

static inline void gm_unreserve(lucas_state_t *st, gm_res_t res)
{
    if (res.res) (void)sot_vareserve_free(&gm_g(st)->space->va, (uint64_t)res.res);
}

static inline uint32_t gm__res_rights(lucas_state_t *st, uintptr_t va)
{
    const sot_va_range_t *r = sot_vareserve_find(&gm_g(st)->space->va, va);
    return r && r->rights ? r->rights : (SOT_R | SOT_W | SOT_X);
}

/* Fresh zeroed pages under the reservation: n pages at va, the reservation's rights, all or nothing. 0 or -1. */
static inline int gm_new_pages(lucas_state_t *st, uintptr_t va, size_t n, gm_res_t res)
{
    (void)res;
    return sot_guest_pages(gm_g(st), va, n, gm__res_rights(st, va));
}

/* Map frames we already own (caps[i], slots of orch's CNode) at va.. under the reservation. All or nothing. 0 or -1. */
static inline int gm_map_pages(lucas_state_t *st, sot_cap_t *caps, uintptr_t va, size_t n, gm_res_t res)
{
    sot_guest_t *g = gm_g(st);
    uint32_t rights = gm__res_rights(st, va);
    size_t i;
    (void)res;
    for (i = 0; i < n; i++)
        if (sot_space_map_frame(g->space, caps[i], va + i * 4096, rights) != 0)
            goto undo;
    return 0;
undo:
    while (i-- > 0)
        (void)sot_space_unmap_page(g->space, va + i * 4096, 0);
    return -1;
}

/* Unmap n pages at va.  free_frames != 0: the frames go to the guest's recycle list (zeroed) or are deleted.  Otherwise the frames are
 * left to whoever owns them (a view's derived capabilities: gm_unmap_shared). */
static inline void gm_unmap_pages(lucas_state_t *st, uintptr_t va, size_t n, int free_frames)
{
    sot_guest_t *g = gm_g(st);
    for (size_t i = 0; i < n; i++) {
        if (free_frames) (void)sot_guest_unmap(g, va + i * 4096, GM_SCRATCH_VA);
        else             (void)sot_space_unmap_page(g->space, va + i * 4096, 0);
    }
}

/* munmap's reclaim: unmap n pages at va, zero each frame and hand it to the guest's recycle list (or delete it if the list is full).
 * Returns how many pages were released. */
static inline size_t gm_release_pages(lucas_state_t *st, uintptr_t va, size_t n)
{
    sot_guest_t *g = gm_g(st);
    size_t done = 0;
    for (size_t i = 0; i < n; i++)
        if (sot_guest_unmap(g, va + i * 4096, GM_SCRATCH_VA) == 0) done++;
    return done;
}

/* ---- orch's window onto the guest's frames ---- */
static uint64_t g_gm_peek_tmp[GM_PEEK_N];
static unsigned char g_gm_peek_used[GM_PEEK_N];

/* Map one of the guest's frames into orch (read-write); returns the pointer, or NULL. Release with gm_unpeek. */
static inline void *gm_peek_r(lucas_state_t *st, sot_cap_t frame, uint64_t rights)
{
    sot_mem_t *nm = orch_native();
    (void)st;
    if (!nm) return NULL;
    for (unsigned i = 0; i < GM_PEEK_N; i++) {
        if (g_gm_peek_used[i]) continue;
        if (sot_peek_frame_r(nm, frame, GM_PEEK_BASE + (uint64_t)i * 4096, &g_gm_peek_tmp[i], rights) != 0) return NULL;
        g_gm_peek_used[i] = 1;
        return (void *)(uintptr_t)(GM_PEEK_BASE + (uint64_t)i * 4096);
    }
    return NULL;
}

static inline void *gm_peek(lucas_state_t *st, sot_cap_t frame) { return gm_peek_r(st, frame, SOT_R | SOT_W); }

/* Read-only window: works on frames whose capability cannot be widened to write (shared, read-only mappings). */
static inline void *gm_peek_ro(lucas_state_t *st, sot_cap_t frame) { return gm_peek_r(st, frame, SOT_R); }

static inline void gm_unpeek(lucas_state_t *st, void *local)
{
    unsigned i = (unsigned)(((uint64_t)(uintptr_t)local - GM_PEEK_BASE) / 4096);
    (void)st;
    if (i >= GM_PEEK_N || !g_gm_peek_used[i]) return;
    sot_unpeek_frame(orch_native(), GM_PEEK_BASE + (uint64_t)i * 4096, g_gm_peek_tmp[i]);
    g_gm_peek_used[i] = 0;
}

/* Write len bytes just below *sp in the guest's stack, moving *sp down. 0 or -1 (a page of the range is not mapped). */
static inline int gm_stack_write(lucas_state_t *st, void *buf, size_t len, uintptr_t *sp)
{
    uintptr_t at = *sp - len;
    if (sot_guest_write(gm_g(st), at, buf, len, GM_SCRATCH_VA) != 0) return -1;
    *sp = at;
    return 0;
}

/* ---- slots and kernel objects of the guest ---- */

/* A free slot of the guest's arena range (where the capabilities orch makes for this sotbox live). 0 or -1. */
static inline int gm_slot_alloc(lucas_state_t *st, sot_cap_t *slot)
{
    uint64_t s;
    if (sot_slots_alloc(&gm_g(st)->mem.slots, &s) != 0) return -1;
    *slot = (sot_cap_t)s;
    return 0;
}

/* Give a slot back (whatever capability it held is deleted first: a slot handed out again must be empty). */
static inline void gm_slot_free(lucas_state_t *st, sot_cap_t slot)
{
    (void)SOT_OBJ_FN(SOT_OBJ_DELETE, slot, 0, 0, 0);
    (void)sot_slots_free(&gm_g(st)->mem.slots, slot);
}

/* Delete whatever capability is in `slot` (an empty slot is a harmless no-op). */
static inline void gm_cap_delete(lucas_state_t *st, sot_cap_t slot) { (void)st; (void)SOT_OBJ_FN(SOT_OBJ_DELETE, slot, 0, 0, 0); }

/* Park the reply capability of the call being served in `slot` (so it can be answered later, from another thread). 0 or the error. */
static inline int gm_save_caller(lucas_state_t *st, sot_cap_t slot)
{
    (void)st;
    int64_t rc = SOT_OBJ_FN(SOT_OBJ_SAVE_CALLER, slot, 0, 0, 0);
    return rc < 0 ? (int)-rc : 0;
}

static inline int gm__new(lucas_state_t *st, uint64_t type, gm_obj_t *o)
{
    uint64_t s;
    if (sot_obj_new(&gm_g(st)->mem, type, 1, &s) != 0) return -1;
    o->cptr = (sot_cap_t)s;
    return 0;
}
static inline int gm_alloc_frame(lucas_state_t *st, gm_obj_t *o) { return gm__new(st, SOT_T_FRAME, o); }
static inline int gm_alloc_tcb(lucas_state_t *st, gm_obj_t *o)   { return gm__new(st, SOT_T_TCB, o); }
static inline int gm_alloc_ep(lucas_state_t *st, gm_obj_t *o)    { return gm__new(st, SOT_T_ENDPOINT, o); }
static inline int gm_alloc_ntf(lucas_state_t *st, gm_obj_t *o)   { return gm__new(st, SOT_T_NOTIFICATION, o); }
static inline void gm_free_obj(lucas_state_t *st, gm_obj_t *o)   { gm_slot_free(st, o->cptr); o->cptr = 0; }

/* The physical address of a frame (what a DMA engine needs; also diagnostics). .error != 0 if it is not a frame. */
typedef struct { int error; uintptr_t paddr; } gm_paddr_t;
static inline gm_paddr_t gm_paddr(sot_cap_t frame)
{
    gm_paddr_t r = { 0, 0 };
    int64_t rc = SOT_OBJ_FN(SOT_OBJ_FRAME_ADDR, frame, 0, 0, 0);
    if (rc < 0) r.error = 1; else r.paddr = (uintptr_t)rc;
    return r;
}

/* Map the frame `frame` at va in the guest with these rights: mprotect when the page is mapped, a new mapping when it is not (the
 * re-arming of a recycled image's writable segments, a frame we hold). 0 or -1. */
static inline int gm_map_frame(lucas_state_t *st, sot_cap_t frame, uintptr_t va, sot_CapRights_t rights, sot_X86_VMAttributes attrs)
{
    sot_guest_t *g = gm_g(st);
    uint32_t m = gm__mask_attrs(rights, attrs);
    if (sot_space_find(g->space, va & ~4095ULL))
        return sot_space_protect_page(g->space, va & ~4095ULL, m);
    return sot_space_map_frame(g->space, frame, va & ~4095ULL, m);
}

/* Change what the page at va allows (mprotect). 0 or -1. */
static inline int gm_remap(lucas_state_t *st, uintptr_t va, sot_CapRights_t rights, sot_X86_VMAttributes attrs)
{
    return sot_space_protect_page(gm_g(st)->space, va & ~4095ULL, gm__mask_attrs(rights, attrs));
}

/* Unmap a frame we hold from wherever the kernel has it mapped (the page records are not touched: for orch's own scratch frames). */
static inline int gm_unmap_frame(sot_cap_t frame) { return SOT_OBJ_FN(SOT_OBJ_UNMAP_FRAME, frame, 0, 0, 0) < 0 ? -1 : 0; }

/* PROT_NONE on the page at va: out of the page table, still ours, and written down as such.  Without the note, giving it back the
 * rights it had was «nothing to change» and the page never returned: the program faulted on it forever (S-053). */
static inline void gm_hide_page(lucas_state_t *st, uintptr_t va)
{
    struct sot_pg *p = sot_space_find(gm_g(st)->space, va & ~4095ULL);
    if (!p) return;
    (void)gm_unmap_frame((sot_cap_t)p->frame);
    p->rights = 0;
}

/* Map the frame `frame` into the guest outside any reservation (its IPC buffer): recorded like any page. 0 or -1. */
static inline int gm_map_raw(lucas_state_t *st, sot_cap_t frame, void *va, sot_CapRights_t rights, int cacheable)
{
    (void)cacheable;
    return sot_space_map_frame(gm_g(st)->space, frame, (uint64_t)(uintptr_t)va, gm__mask(rights));
}

/* ---- images and stacks ---- */

/* Load an ELF image's PT_LOAD segments into the guest at their file addresses; returns the entry point or NULL. */
static inline void *gm_elf_load(lucas_state_t *st, const void *elf_bytes, size_t elf_size)
{
    struct sot_elf_plan plan;
    const uint8_t *img = (const uint8_t *)elf_bytes;
    if (sot_elf_parse_flags(img, elf_size, &plan, SOT_ELF_ALLOW_WX) != 0) return NULL;
    if (sot_guest_elf_load(gm_g(st), img, &plan, GM_SCRATCH_VA) != 0) return NULL;
    return (void *)(uintptr_t)plan.entry;
}

/* A fresh stack of `pages` pages in the guest (one guard page below it); returns its top, or NULL. */
static inline void *gm_new_stack(lucas_state_t *st, size_t pages)
{
    sot_guest_t *g = gm_g(st);
    uint64_t at;
    if (g->space->va.cursor == 0) g->space->va.cursor = 0x10000000ULL;     /* where the guest's first-fit allocator starts */
    if (sot_vareserve_bump(&g->space->va, 0x7ffffffff000ULL, (pages + 1) * 4096, SOT_R | SOT_W | SOT_X, &at) != 0) return NULL;
    if (sot_guest_pages(g, at + 4096, pages, SOT_R | SOT_W | SOT_X) != 0) {
        (void)sot_vareserve_free(&g->space->va, at);
        return NULL;
    }
    return (void *)(uintptr_t)(at + 4096 + pages * 4096);
}

/* ---- fork: moving a parent's pages into a child ---- */

/* Copy the page at va from `parent` to `child` (a fresh page in the child, contents copied). Returns 0 copied, 1 skipped (nothing mapped in
 * the parent, or the child already has it), -1 error.  The child's page is mapped read-write-execute: narrow it afterwards with gm_remap
 * when the parent's protection was tighter. */
static inline int gm_fork_page(lucas_state_t *parent, lucas_state_t *child, uintptr_t va)
{
    sot_cap_t p_frame = gm_frame(parent, va);
    if (!p_frame) return 1;
    if (gm_frame(child, va)) return 1;
    gm_res_t res = gm_reserve(child, va, 4096, sot_ReadWrite, 1);
    if (res.res == NULL) {
        printf("[fork] reserve_at(0x%lx) failed\n", (unsigned long)va);
        return -1;
    }
    if (gm_new_pages(child, va, 1, res)) {
        printf("[fork] new page at 0x%lx failed\n", (unsigned long)va);
        gm_unreserve(child, res);
        return -1;
    }
    sot_cap_t c_frame = gm_frame(child, va);
    void *p_local = gm_peek(parent, p_frame);
    if (!c_frame || !p_local) {
        printf("[fork] peek of the page at 0x%lx failed\n", (unsigned long)va);
        if (p_local) gm_unpeek(parent, p_local);
        return -1;
    }
    void *c_local = gm_peek(parent, c_frame);
    if (!c_local) {
        printf("[fork] peek of the child's page at 0x%lx failed\n", (unsigned long)va);
        gm_unpeek(parent, p_local);
        return -1;
    }
    memcpy(c_local, p_local, 4096);
    gm_unpeek(parent, c_local);
    gm_unpeek(parent, p_local);
    gm_unreserve(child, res);          /* the mapping persists; only the reservation record goes */
    return 0;
}

/* Share the parent's page at va read-only with the child, without a new frame (a derived capability of the parent's frame). 0 shared, 1 skipped. */
static inline int gm_share_page_ro(lucas_state_t *parent, lucas_state_t *child, uintptr_t va)
{
    sot_cap_t p_frame = gm_frame(parent, va);
    sot_guest_t *cg = gm_g(child);
    uint64_t slot;
    if (!p_frame) return 1;
    if (sot_slots_alloc(&cg->mem.slots, &slot) != 0) return 1;
    if (SOT_OBJ_FN(SOT_OBJ_COPY, p_frame, slot, SOT_R | SOT_X, 0) < 0) {
        (void)sot_slots_free(&cg->mem.slots, slot);
        return 1;
    }
    if (sot_space_map_frame(cg->space, slot, va, SOT_R | SOT_X) != 0) {
        gm_slot_free(child, slot);
        return 1;
    }
    return 0;
}

/* ---- views of frames orch owns ---- */

/* Give the guest a view of frames orch owns (frames[i] are slots in orch's CNode): `n` pages at va, each through a derived capability that
 * carries only the rights mask `m` (SOT_R|SOT_W|SOT_X; one capability maps in one place, so every view needs its own).  The derived caps live in the guest's arena and go
 * with it.  All or nothing.  0 or -1. */
static inline int gm_map_shared(lucas_state_t *st, const uint64_t *frames, size_t n, uintptr_t va, uint32_t m)
{
    sot_guest_t *g = gm_g(st);
    size_t i;

    if (n == 0) return -1;
    for (i = 0; i < n; i++) {
        uint64_t slot;
        if (sot_slots_alloc(&g->mem.slots, &slot) != 0) goto undo;
        if (SOT_OBJ_FN(SOT_OBJ_COPY, frames[i], slot, m, 0) < 0) { (void)sot_slots_free(&g->mem.slots, slot); goto undo; }
        if (sot_space_map_frame(g->space, slot, va + i * 4096, m) != 0) { gm_slot_free(st, slot); goto undo; }
    }
    return 0;
undo:
    while (i-- > 0) {
        uint64_t f;
        if (sot_space_unmap_page(g->space, va + i * 4096, &f) == 0)
            gm_slot_free(st, f);
    }
    return -1;
}

/* Take down a view made by gm_map_shared: unmap the `n` pages at va and delete the derived capabilities (the frames themselves are orch's and
 * stay). Pages that are not mapped are skipped. */
static inline void gm_unmap_shared(lucas_state_t *st, uintptr_t va, size_t n)
{
    sot_guest_t *g = gm_g(st);
    for (size_t i = 0; i < n; i++) {
        uint64_t f;
        if (sot_space_unmap_page(g->space, va + i * 4096, &f) == 0)
            gm_slot_free(st, f);
    }
}

/* ---- a sotbox's CNode and threads ---- */

/* The one capability a sotbox holds on the fault endpoint, narrowed to what the kernel needs: Write (to send its faults) and Grant (so the
 * handler can reply and resume it).  NOT Read: a holder could dequeue another sotbox's faults, because the endpoint serves every box. */
#ifdef SOTOS_FAULT_EP_WRITE_ONLY
/* TEST MUTANT · Write-only: every sotbox MUST die on its first syscall; a gate green against this build is not looking at fault delivery. */
#define GM_FAULT_EP_RIGHTS SOT_W
#else
#define GM_FAULT_EP_RIGHTS (SOT_W | SOT_GRANT)
#endif

#define GM_CNODE_BITS     4                    /* the client CNode: 16 slots; slot 0 is null, slot 1 holds the badged fault endpoint */
#define GM_FAULT_EP_SLOT  1

/* A new sotbox's CNode with its badged fault endpoint (badge = slot_index + 1, so the fault loop knows whose fault it is).
 * Fills st->fault_ep (the badged copy in orch's CSpace) and st->client_cnode.  0, or an error. */
static inline int gm_client_cnode_new(lucas_state_t *st, const char *tag)
{
    sot_cap_t shared_ep = orch_get_fault_ep();
    sot_cap_t badged;
    gm_obj_t cn;
    struct sot_cnode_op op;

    if (!shared_ep) {
        printf("[%s] shared fault EP not set · call orch_bootstrap_init first\n", tag);
        return -1;
    }
    if (gm_slot_alloc(st, &badged) != 0) {
        printf("[%s] no slot for the badged EP\n", tag);
        return -1;
    }
    if (SOT_OBJ_FN(SOT_OBJ_COPY, shared_ep, badged, GM_FAULT_EP_RIGHTS, (uint64_t)(st->slot_index + 1)) < 0) {
        printf("[%s] badged EP mint (badge=%lu) failed\n", tag, (unsigned long)(st->slot_index + 1));
        gm_slot_free(st, badged);
        return -1;
    }
    st->fault_ep = badged;
    if (gm__new(st, SOT_T_CNODE, &cn) != 0) { printf("[%s] cnode alloc failed\n", tag); return -1; }
    st->client_cnode = cn.cptr;
    op.dst_cnode = cn.cptr; op.dst_idx = GM_FAULT_EP_SLOT; op.src_cnode = SOT_CNODE_SELF; op.src_idx = badged;
    op.rights = GM_FAULT_EP_RIGHTS; op.badge = SOT_KEEP_BADGE;
    if (SOT_OBJ_FN(SOT_OBJ_CNODE_COPY, (uint64_t)&op, 0, 0, 0) < 0) { printf("[%s] badged EP copy into the client CNode failed\n", tag); return -1; }
    return 0;
}

/* A thread for the sotbox `st`, in ITS CNode and address space: a private IPC buffer frame mapped at ipc_vaddr, a TCB configured to deliver
 * its faults to the badged endpoint in slot 1, at orch's own priority.  The thread is NOT started and NOT yet flagged Linux-ABI: the
 * caller sets registers and flags first (and must refuse to resume it if the flag fails: that flag IS the containment).
 * 0 and the two objects, or a negative stage code with nothing leaked: -1 IPC frame alloc, -2 IPC buffer map, -3 TCB alloc, -4 TCB configure. */
static inline int gm_thread_create(lucas_state_t *st, uintptr_t ipc_vaddr, gm_obj_t *tcb_out, gm_obj_t *ipc_out)
{
    gm_obj_t ipc, tcb;
    struct sot_tcb_cfg cfg;

    if (gm_alloc_frame(st, &ipc)) return -1;
    if (sot_space_map_frame(gm_g(st)->space, ipc.cptr, ipc_vaddr, SOT_R | SOT_W) != 0) {
        gm_free_obj(st, &ipc);
        return -2;
    }
    if (gm_alloc_tcb(st, &tcb)) {
        (void)sot_space_unmap_page(gm_g(st)->space, ipc_vaddr, 0);
        gm_free_obj(st, &ipc);
        return -3;
    }
    memset(&cfg, 0, sizeof cfg);
    cfg.mask = SOT_CFG_SPACE | SOT_CFG_PRIO | SOT_CFG_IPCBUF | SOT_CFG_CPUPROF;
    cfg.cnode = st->client_cnode;
    cfg.vspace = st->client_vspace;
    cfg.fault = GM_FAULT_EP_SLOT;
    cfg.flags = SOT_TCB_SOTFAULT | (st->hide_vm ? SOT_TCB_VTSC : 0);   /* its faults reach the handler in the fault-frame layout; a box with no hypervisor to show gets the virtual clock */
    cfg.cpu_profile = (uint64_t)(uintptr_t)lucas_cpu_profile(st->hide_vm);   /* ...and EVERY box gets the processor its own persona declares (lucas/cpu_profile.h) */
    cfg.prio = 20;                                /* orch's own priority, so Yield rotates */
    cfg.ipcbuf = ipc_vaddr;
    if (SOT_OBJ_FN(SOT_OBJ_TCB_CONFIGURE, tcb.cptr, (uint64_t)&cfg, 0, 0) < 0) {
        printf("[gm] TCB configure failed\n");
        (void)sot_space_unmap_page(gm_g(st)->space, ipc_vaddr, 0);
        gm_free_obj(st, &ipc);
        gm_free_obj(st, &tcb);
        return -4;
    }
    *tcb_out = tcb;
    *ipc_out = ipc;
    return 0;
}

/* The guest's VSpace object (the root of its address space, with a pool of `pages` table pages), from its arena, bound to its page table. */
static inline int gm_vspace_new(lucas_state_t *st, uint64_t pages)
{
    uint64_t s;
    if (sot_obj_new(&gm_g(st)->mem, SOT_T_VSPACE, pages, &s) != 0) return -1;
    (void)SOT_OBJ_FN(SOT_OBJ_VS_ALLOW_WX, s, 1, 0, 0);       /* a sotbox maps writable+executable pages: guests expect it */
    st->client_vspace = (sot_cap_t)s;
    gm_bind_vspace(st, (sot_cap_t)s);
    return 0;
}

/* Empty the sotbox's address space for a new image (execve).  reclaim != 0: the pages are unmapped, zeroed and recycled and the VSpace object
 * is KEPT (st->client_vspace stays: the new image reuses it).  reclaim == 0: the records are simply forgotten and the sotbox gets no VSpace
 * (st->client_vspace = 0: the caller makes a new one); that is for an address space it does not own (a vfork child's borrowed one) or one
 * whose frames others still map (a TEXT owner with a live sharer): their memory goes with the arena at teardown. */
static inline void gm_space_reset(lucas_state_t *st, int reclaim)
{
    sot_guest_t *g = gm_g(st);
    uint64_t vs = g->own.vs;
    int own = (g->space == &g->own);

    if (reclaim && own) {
        for (size_t i = 0; i < g->own.cap; i++) {
            uint64_t key = g->own.tab[i].key;
            if (key == 0 || key == SOT_PG_DEAD) continue;
            (void)sot_guest_unmap(g, (key - 1) << 12, GM_SCRATCH_VA);
        }
    } else {
        vs = 0;
        st->client_vspace = 0;
    }
    g->space = &g->own;
    sot_space_init(&g->own, vs, g->own.tab, g->own.cap, g->own.va.r, g->own.va.cap);
}

#endif
