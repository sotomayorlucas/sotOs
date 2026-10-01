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

/* Park the reply capability of the call being served in `slot` (so it can be answered later, from another thread). 0 or an error. */
static inline int gm_save_caller(lucas_state_t *st, sot_cap_t slot)
{
    cspacepath_t p;

    vka_cspace_make_path(st->vka, slot, &p);
    return sot_CNode_SaveCaller(p.root, p.capPtr, p.capDepth) == sot_NoError ? 0 : -1;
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

#endif
