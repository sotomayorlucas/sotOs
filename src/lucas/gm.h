/* lucas/gm.h · guest memory: the ONE interface through which orch's guest handlers reach a sotbox's address space (M3).
 *
 * Step 1 of the move off allocman/vka/vspace: every call site speaks gm_*, and this header implements gm_* on what is there today,
 * so the move is a pure refactor the gates can vouch for.  Step 2 re-implements these few functions on libsot (sot/guest.h,
 * sot/space.h) in one place and the legacy types leave the tree. */
#ifndef LUCAS_GM_H
#define LUCAS_GM_H

#include <lucas/state.h>
#include <sotutils/vspace.h>
#include <sotutils/mapping.h>
#include <sotutils/helpers.h>
#include <elf/elf.h>
#include <sotutils/elf.h>
#include <vka/capops.h>
#include <sotutils/api.h>
#include <simple/simple.h>
#include <string.h>
#include <stdio.h>

typedef reservation_t gm_res_t;
typedef vka_object_t   gm_obj_t;			/* .cptr is the capability's slot */				/* `.res == NULL` means "no reservation" (a failed gm_reserve) */

/* The frame capability mapped at va in the guest, or sot_CapNull. */
static inline sot_cap_t gm_frame(lucas_state_t *st, uintptr_t va)
{
    return vspace_get_cap(&st->client_vspace_abs, (void *)va);
}

/* Claim [va, va + bytes) in the guest with `rights`; .res == NULL if the range is taken. */
static inline gm_res_t gm_reserve(lucas_state_t *st, uintptr_t va, size_t bytes, sot_CapRights_t rights, int cacheable)
{
    return vspace_reserve_range_at(&st->client_vspace_abs, (void *)va, bytes, rights, cacheable);
}

static inline void gm_unreserve(lucas_state_t *st, gm_res_t res)
{
    vspace_free_reservation(&st->client_vspace_abs, res);
}

/* Fresh zeroed pages under the reservation `res`. 0 or an error. */
static inline int gm_new_pages(lucas_state_t *st, uintptr_t va, size_t n, gm_res_t res)
{
    return vspace_new_pages_at_vaddr(&st->client_vspace_abs, (void *)va, n, sot_PageBits, res);
}

/* Map frames we already own (caps[i]) at va.. under `res`. 0 or an error. */
static inline int gm_map_pages(lucas_state_t *st, sot_cap_t *caps, uintptr_t va, size_t n, gm_res_t res)
{
    return vspace_map_pages_at_vaddr(&st->client_vspace_abs, caps, NULL, (void *)va, n, sot_PageBits, res);
}

/* Unmap n pages at va; free_frames != 0 also gives the frames back to the allocator. */
static inline void gm_unmap_pages(lucas_state_t *st, uintptr_t va, size_t n, int free_frames)
{
    vspace_unmap_pages(&st->client_vspace_abs, (void *)va, n, sot_PageBits, free_frames ? st->vka : NULL);
}

/* orch's own window onto one of the guest's frames: map it into orch, read or write through the pointer, unpeek. */
static inline void *gm_peek(lucas_state_t *st, sot_cap_t frame)
{
    return sotutils_dup_and_map(st->vka, st->parent_vspace, frame, sot_PageBits);
}

static inline void gm_unpeek(lucas_state_t *st, void *local)
{
    sotutils_unmap_dup(st->vka, st->parent_vspace, local, sot_PageBits);
}

/* Write len bytes at the top of the guest's stack, moving *sp down (sotutils_stack_write's job). 0 or an error. */
static inline int gm_stack_write(lucas_state_t *st, void *buf, size_t len, uintptr_t *sp)
{
    return sotutils_stack_write(st->parent_vspace, &st->client_vspace_abs, st->vka, buf, len, sp);
}

/* A free slot of the guest's arena (where the capabilities orch makes for this sotbox live), and its return. */
static inline int gm_slot_alloc(lucas_state_t *st, sot_cap_t *slot)
{
    return vka_cspace_alloc(st->vka, slot);
}

static inline void gm_slot_free(lucas_state_t *st, sot_cap_t slot)
{
    vka_cspace_free(st->vka, slot);
}

/* Park the reply capability of the call being served in `slot` (so it can be answered later, from another thread). 0 or the error. */
static inline int gm_save_caller(lucas_state_t *st, sot_cap_t slot)
{
    cspacepath_t p;

    vka_cspace_make_path(st->vka, slot, &p);
    return sot_CNode_SaveCaller(p.root, p.capPtr, p.capDepth);
}

/* Delete whatever capability is in `slot` (an empty slot is a harmless no-op). */
static inline void gm_cap_delete(lucas_state_t *st, sot_cap_t slot)
{
    cspacepath_t p;

    vka_cspace_make_path(st->vka, slot, &p);
    sot_CNode_Delete(p.root, p.capPtr, p.capDepth);
}

/* Kernel objects of the guest, from its arena. 0 or an error. */
static inline int gm_alloc_frame(lucas_state_t *st, gm_obj_t *o) { return vka_alloc_frame(st->vka, sot_PageBits, o); }
static inline int gm_alloc_tcb(lucas_state_t *st, gm_obj_t *o)   { return vka_alloc_tcb(st->vka, o); }
static inline int gm_alloc_ep(lucas_state_t *st, gm_obj_t *o)    { return vka_alloc_endpoint(st->vka, o); }
static inline int gm_alloc_ntf(lucas_state_t *st, gm_obj_t *o)   { return vka_alloc_notification(st->vka, o); }
static inline void gm_free_obj(lucas_state_t *st, gm_obj_t *o)   { vka_free_object(st->vka, o); }

/* Map a frame we own into the guest's address space, outside the page records (its IPC buffer, a TLS page...). 0 or an error. */
static inline int gm_map_raw(lucas_state_t *st, sot_cap_t frame, void *va, sot_CapRights_t rights, int cacheable)
{
    return sotutils_map_page_leaky(st->vka, st->client_vspace, frame, va, rights, cacheable);
}

/* ---- fork: moving a parent's pages into a child ---- */

/* Copy the page at va from `parent` to `child` (a fresh page in the child, contents copied). Returns 0 copied, 1 skipped (nothing
 * mapped in the parent, or the child already has it), -1 error. The child's page is mapped read-write: narrow it afterwards with
 * gm_remap when the parent's protection was tighter. */
static inline int gm_fork_page(lucas_state_t *parent, lucas_state_t *child, uintptr_t va)
{
    sot_cap_t p_frame = gm_frame(parent, va);
    if (!lucas_is_real_frame(p_frame)) return 1;
    if (lucas_is_real_frame(gm_frame(child, va))) return 1;
    gm_res_t res = gm_reserve(child, va, 4096, sot_ReadWrite, 1);
    if (res.res == NULL) {
        printf("[fork] reserve_at(0x%lx) failed\n", (unsigned long)va);
        return -1;
    }
    int err = gm_new_pages(child, va, 1, res);
    if (err) {
        printf("[fork] new_pages_at(0x%lx) failed err=%d\n", (unsigned long)va, err);
        gm_unreserve(child, res);
        return -1;
    }
    sot_cap_t c_frame = gm_frame(child, va);
    if (!c_frame) {
        printf("[fork] child get_cap(0x%lx) NULL after map\n", (unsigned long)va);
        return -1;
    }
    void *p_local = gm_peek(parent, p_frame);
    if (!p_local) {
        printf("[fork] dup_and_map parent frame 0x%lx failed\n", (unsigned long)va);
        return -1;
    }
    void *c_local = gm_peek(parent, c_frame);
    if (!c_local) {
        printf("[fork] dup_and_map child frame 0x%lx failed\n", (unsigned long)va);
        gm_unpeek(parent, p_local);
        return -1;
    }
    memcpy(c_local, p_local, 4096);
    gm_unpeek(parent, c_local);
    gm_unpeek(parent, p_local);
    gm_unreserve(child, res);          /* the mapping persists; only the bookkeeping node goes */
    return 0;
}

/* Change what the page at va in `st` allows (the mprotect idiom: the same frame mapped again over itself). 0 or an error. */
static inline int gm_remap(lucas_state_t *st, uintptr_t va, sot_CapRights_t rights, sot_X86_VMAttributes attrs)
{
    sot_cap_t frame = gm_frame(st, va);
    if (!frame) return -1;
    return sot_X86_Page_Map(frame, st->client_vspace, (sot_word_t)va, rights, attrs);
}

/* Share the parent's page at va read-only with the child, without a new frame. 0 shared, 1 skipped. */
static inline int gm_share_page_ro(lucas_state_t *parent, lucas_state_t *child, uintptr_t va)
{
    sot_cap_t p_frame = gm_frame(parent, va);
    if (!p_frame) return 1;
    gm_res_t res = gm_reserve(child, va, 4096, sot_CanRead, 1);
    if (res.res == NULL) return 1;
    sot_cap_t tmp_cptr;
    if (gm_slot_alloc(child, &tmp_cptr) != 0) {
        gm_unreserve(child, res);
        return 1;
    }
    cspacepath_t src_path, dst_path;
    vka_cspace_make_path(parent->vka, p_frame, &src_path);
    vka_cspace_make_path(child->vka, tmp_cptr, &dst_path);
    if (vka_cnode_copy(&dst_path, &src_path, sot_CanRead) != 0) {
        gm_slot_free(child, tmp_cptr);
        gm_unreserve(child, res);
        return 1;
    }
    sot_cap_t caps[1] = { tmp_cptr };
    int err = gm_map_pages(child, caps, va, 1, res);
    if (err != 0) {
        vka_cnode_delete(&dst_path);
        gm_slot_free(child, tmp_cptr);
        gm_unreserve(child, res);
        return 1;
    }
    gm_unreserve(child, res);          /* the cap-copy mapping stays; the cslot is reclaimed with the child */
    return 0;
}

/* THE ONE CAP A SOTBOX HOLDS, narrowed to the least the kernel accepts: Write + GrantReply (Write so it can send its faults, GrantReply so
 * the handler can reply and resume it).  It is NOT Read (a holder could dequeue another sotbox's faults: the endpoint serves every box)
 * and NOT Grant (it could transfer caps across it).  Argument order is sot_CapRights_new(grantReply, grant, read, write). */
#ifdef SOTOS_FAULT_EP_WRITE_ONLY
/* TEST MUTANT · Write-only: every sotbox MUST die on its first syscall; a gate green against this build is not looking at fault delivery. */
#define LUCAS_FAULT_EP_RIGHTS sot_CapRights_new(0, 0, 0, 1)
#else
#define LUCAS_FAULT_EP_RIGHTS sot_CapRights_new(1, 0, 0, 1)
#endif

/* The client CNode: 4 bits = 16 slots; slot 0 is null, slot 1 holds the badged fault endpoint. */
#define GM_CNODE_BITS     4
#define GM_FAULT_EP_SLOT  1

extern sot_cap_t orch_get_fault_ep(void);

/* A new sotbox's CNode with its badged fault endpoint (badge = slot_index + 1, so the fault loop knows whose fault it is).
 * Fills st->fault_ep (the badged copy in orch's CSpace), st->client_cnode and st->client_cnode_obj.  0, or an error. */
static inline int gm_client_cnode_new(lucas_state_t *st, const char *tag)
{
    int err;
    sot_cap_t shared_ep = orch_get_fault_ep();
    if (!shared_ep) {
        printf("[%s] shared fault EP not set · call orch_bootstrap_init first\n", tag);
        return -1;
    }
    cspacepath_t shared_ep_path;
    vka_cspace_make_path(st->vka, shared_ep, &shared_ep_path);

    sot_cap_t badged_slot = 0;
    err = gm_slot_alloc(st, &badged_slot);
    if (err || !badged_slot) {
        printf("[%s] cspace_alloc for the badged EP slot failed (%d)\n", tag, err);
        return err ? err : -1;
    }
    cspacepath_t badged_path;
    vka_cspace_make_path(st->vka, badged_slot, &badged_path);
    err = vka_cnode_mint(&badged_path, &shared_ep_path, LUCAS_FAULT_EP_RIGHTS, (sot_word_t)(st->slot_index + 1));
    if (err) {
        printf("[%s] badged EP mint (badge=%lu) failed (%d)\n", tag, (unsigned long)(st->slot_index + 1), err);
        gm_slot_free(st, badged_slot);
        return err;
    }
    st->fault_ep = badged_slot;

    vka_object_t cnode_obj;
    err = vka_alloc_cnode_object(st->vka, GM_CNODE_BITS, &cnode_obj);
    if (err) { printf("[%s] cnode alloc failed (%d)\n", tag, err); return err; }
    st->client_cnode = cnode_obj.cptr;
    st->client_cnode_obj = cnode_obj;           /* P2a · captured for teardown */

    /* resolve orch's own CNode through simple: root task and orch child keep it at different slots */
    sot_cap_t cnode_cap = simple_get_init_cap(st->simple, sot_CapInitThreadCNode);
    err = sot_CNode_Copy(st->client_cnode, GM_FAULT_EP_SLOT, GM_CNODE_BITS, cnode_cap, badged_slot, sot_WordBits, LUCAS_FAULT_EP_RIGHTS);
    if (err) { printf("[%s] badged EP copy into the client CNode failed (%d)\n", tag, err); return err; }
    return 0;
}

/* A thread for the sotbox `st`, in ITS CNode and address space: a private IPC buffer frame mapped at ipc_vaddr, a TCB configured to
 * deliver its faults to the badged endpoint in slot 1, at orch's own priority (so Yield rotates).  The thread is NOT started and NOT yet
 * flagged Linux-ABI: the caller sets registers and flags first (and must refuse to resume it if the flag fails: that flag IS the
 * containment).  0 and the two objects, or a negative stage code with nothing leaked:
 *   -1 IPC frame alloc, -2 IPC buffer map, -3 TCB alloc, -4 TCB configure. */
static inline int gm_thread_create(lucas_state_t *st, uintptr_t ipc_vaddr, gm_obj_t *tcb_out, gm_obj_t *ipc_out)
{
    gm_obj_t ipc, tcb;
    if (gm_alloc_frame(st, &ipc)) return -1;
    if (gm_map_raw(st, ipc.cptr, (void *)ipc_vaddr, sot_ReadWrite, 1)) {
        gm_free_obj(st, &ipc);
        return -2;
    }
    if (gm_alloc_tcb(st, &tcb)) {
        gm_free_obj(st, &ipc);
        return -3;
    }
    sot_word_t cspace_root_data = api_make_guard_skip_word(sot_WordBits - GM_CNODE_BITS);
    int err = sot_TCB_Configure(tcb.cptr, GM_FAULT_EP_SLOT, st->client_cnode, cspace_root_data,
                                st->client_vspace, sot_NilData, ipc_vaddr, ipc.cptr);
    if (err) {
        printf("[gm] TCB_Configure failed (%d)\n", err);
        gm_free_obj(st, &ipc);
        gm_free_obj(st, &tcb);
        return -4;
    }
    err = sot_TCB_SetPriority(tcb.cptr, simple_get_init_cap(st->simple, sot_CapInitThreadTCB), sot_MaxPrio);
    if (err)
        printf("[gm] SetPriority failed (%d) · non-fatal, continuing\n", err);
    *tcb_out = tcb;
    *ipc_out = ipc;
    return 0;
}

/* Load an ELF image's PT_LOAD segments into the guest at their file addresses; returns the entry point or NULL. */
static inline void *gm_elf_load(lucas_state_t *st, elf_t *elf)
{
    return sotutils_elf_load(&st->client_vspace_abs, st->parent_vspace, st->vka, st->vka, elf);
}

/* A fresh stack of `pages` pages in the guest; returns its top (the address just above the last byte), or NULL. */
static inline void *gm_new_stack(lucas_state_t *st, size_t pages)
{
    return vspace_new_sized_stack(&st->client_vspace_abs, pages);
}

/* Map the frame `frame` (one we own) at va in the guest with these rights, over whatever it had: mprotect, and the re-arming of
 * a recycled image's writable segments.  0 or an error. */
static inline int gm_map_frame(lucas_state_t *st, sot_cap_t frame, uintptr_t va, sot_CapRights_t rights, sot_X86_VMAttributes attrs)
{
    return sot_X86_Page_Map(frame, st->client_vspace, (sot_word_t)va, rights, attrs);
}

/* Unmap `frame` from wherever it is mapped. */
static inline int gm_unmap_frame(sot_cap_t frame) { return sot_X86_Page_Unmap(frame); }

/* The physical address of a frame (what a DMA engine needs; also diagnostics). .error != 0 if it is not a frame. */
typedef sot_X86_Page_GetAddress_t gm_paddr_t;
static inline gm_paddr_t gm_paddr(sot_cap_t frame) { return sot_X86_Page_GetAddress(frame); }

/* Give the guest a view of frames orch owns (frames[i] are slots in orch's CNode): `n` pages at va, each through a derived capability that
 * carries only `rights` (one capability maps in one place, so every view needs its own).  The derived caps live in the guest's arena and go
 * with it.  All or nothing.  0 or -1. */
#define GM_SHARED_MAX 2048
static inline int gm_map_shared(lucas_state_t *st, const uint64_t *frames, size_t n, uintptr_t va, sot_CapRights_t rights)
{
    static sot_cap_t copies[GM_SHARED_MAX];            /* orch's main thread is single: one view is made at a time */
    size_t made = 0;

    if (n == 0 || n > GM_SHARED_MAX) return -1;
    for (size_t i = 0; i < n; i++) {
        sot_cap_t slot;
        cspacepath_t src, dst;
        if (gm_slot_alloc(st, &slot) != 0) goto undo;
        vka_cspace_make_path(st->vka, frames[i], &src);
        vka_cspace_make_path(st->vka, slot, &dst);
        if (vka_cnode_copy(&dst, &src, rights) != 0) { gm_slot_free(st, slot); goto undo; }
        copies[i] = slot;
        made++;
    }
    {
        gm_res_t res = gm_reserve(st, va, n * 4096, rights, 1);
        if (res.res == NULL) goto undo;
        if (gm_map_pages(st, copies, va, n, res) != 0) {
            gm_unmap_pages(st, va, n, 0);              /* some pages may have been installed before the failure */
            gm_unreserve(st, res);
            goto undo;
        }
        gm_unreserve(st, res);                         /* the mapping persists; only the bookkeeping node goes */
    }
    return 0;
undo:
    for (size_t j = 0; j < made; j++) {
        gm_cap_delete(st, copies[j]);
        gm_slot_free(st, copies[j]);
    }
    return -1;
}

/* Take down a view made by gm_map_shared: unmap the `n` pages at va and delete the derived capabilities (the frames themselves are orch's and
 * stay). Pages that are not mapped are skipped. */
static inline void gm_unmap_shared(lucas_state_t *st, uintptr_t va, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        sot_cap_t cap = gm_frame(st, va + i * 4096);
        if (!lucas_is_real_frame(cap)) continue;
        gm_unmap_pages(st, va + i * 4096, 1, 0);
        gm_cap_delete(st, cap);
        gm_slot_free(st, cap);
    }
}

#endif
