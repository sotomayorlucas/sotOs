/* sot/mem.h · frames and mappings for libsot (M3). Replaces vka_alloc_frame / vspace_new_pages_at_vaddr / vspace_unmap_pages.
 * Sits on sot/slots.h and sot/vareserve.h plus two kernel calls (RETYPE2, MAP/UNMAP/DELETE).  SOT_OBJ_FN is the kernel entry
 * (default sot_obj); the host tests replace it with a model, so the failure paths run without a kernel. */
#ifndef SOT_MEM_H
#define SOT_MEM_H

#include <sot/slots.h>
#include <sot/vareserve.h>
#include <sotk/abi.h>

#ifndef SOT_OBJ_FN
#include "../../libsot/sot.h"
#define SOT_OBJ_FN sot_obj
#endif

typedef struct {
	sot_slots_t	slots;		/* free slots of our own CNode */
	sot_vareserve_t	va;		/* address ranges we have handed out */
	uint64_t	ut;		/* untyped (or arena) slot frames are made from */
} sot_mem_t;

/* One zeroed page into a fresh slot of our CNode. 0 and *slot, or -1 (nothing leaked). */
static inline int
sot_frame_new(sot_mem_t *m, uint64_t *slot)
{
	struct sot_retype rt;
	uint64_t s;

	if (sot_slots_alloc(&m->slots, &s) != 0)
		return -1;
	rt.src = m->ut;
	rt.type = SOT_T_FRAME;
	rt.pages = 1;
	rt.dst_cnode = SOT_CNODE_SELF;
	rt.dst_idx = s;
	if (SOT_OBJ_FN(SOT_OBJ_RETYPE2, (uint64_t)&rt, 0, 0, 0) < 0) {
		(void)sot_slots_free(&m->slots, s);
		return -1;
	}
	*slot = s;
	return 0;
}

/* Drop the capability and give the slot back. */
static inline void
sot_frame_drop(sot_mem_t *m, uint64_t slot)
{
	(void)SOT_OBJ_FN(SOT_OBJ_DELETE, slot, 0, 0, 0);
	(void)sot_slots_free(&m->slots, slot);
}

/* `pages` fresh pages at `va` in the space `vs` (a VSpace slot, or SOT_CNODE_SELF for our own), all or nothing: on any failure
 * everything made so far is unmapped, deleted and its slots and the address range are given back. The address range is
 * tracked in m->va, so one sot_mem_t describes ONE address space: keep one per target space. `slots_out` receives the frame slots. */
static inline int
sot_map_new_in(sot_mem_t *m, uint64_t vs, uint64_t va, uint64_t pages, uint64_t rights, uint64_t *slots_out)
{
	uint64_t i;

	if (pages == 0 || sot_vareserve_at(&m->va, va, pages * SOT_VA_PAGE) != 0)
		return -1;
	for (i = 0; i < pages; i++) {
		if (sot_frame_new(m, &slots_out[i]) != 0)
			goto undo;
		if (SOT_OBJ_FN(SOT_OBJ_MAP, slots_out[i], va + i * SOT_VA_PAGE, rights, vs) < 0) {
			sot_frame_drop(m, slots_out[i]);
			goto undo;
		}
	}
	return 0;
undo:
	while (i-- > 0) {
		(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, va + i * SOT_VA_PAGE, vs, 0, 0);
		sot_frame_drop(m, slots_out[i]);
	}
	(void)sot_vareserve_free(&m->va, va);
	return -1;
}

static inline int
sot_map_new(sot_mem_t *m, uint64_t va, uint64_t pages, uint64_t rights, uint64_t *slots_out)
{
	return sot_map_new_in(m, SOT_CNODE_SELF, va, pages, rights, slots_out);
}

/* Undo a successful sot_map_new_in. */
static inline void
sot_unmap_free_in(sot_mem_t *m, uint64_t vs, uint64_t va, uint64_t pages, const uint64_t *slots)
{
	for (uint64_t i = 0; i < pages; i++) {
		(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, va + i * SOT_VA_PAGE, vs, 0, 0);
		sot_frame_drop(m, slots[i]);
	}
	(void)sot_vareserve_free(&m->va, va);
}

static inline void
sot_unmap_free(sot_mem_t *m, uint64_t va, uint64_t pages, const uint64_t *slots)
{
	sot_unmap_free_in(m, SOT_CNODE_SELF, va, pages, slots);
}

/* One page of DEVICE memory at physical address `paddr` (page aligned, not RAM), through the DevMem capability `devmem`.
 * 0 and *slot, or -1 (nothing leaked). Map it with SOT_OBJ_MAP like any frame. */
static inline int
sot_devframe_new(sot_mem_t *m, uint64_t devmem, uint64_t paddr, uint64_t *slot)
{
	uint64_t s;

	if (sot_slots_alloc(&m->slots, &s) != 0)
		return -1;
	if (SOT_OBJ_FN(SOT_OBJ_DEVFRAME, devmem, paddr, 1, s) < 0) {
		(void)sot_slots_free(&m->slots, s);
		return -1;
	}
	*slot = s;
	return 0;
}

/* One kernel object of `type` (SOT_T_*, `pages` pages) from the arena/untyped m->ut, into a fresh slot of our CNode. 0 and *slot, or -1. */
static inline int
sot_obj_new(sot_mem_t *m, uint64_t type, uint64_t pages, uint64_t *slot)
{
	struct sot_retype rt;
	uint64_t s;

	if (sot_slots_alloc(&m->slots, &s) != 0)
		return -1;
	rt.src = m->ut;
	rt.type = type;
	rt.pages = pages;
	rt.dst_cnode = SOT_CNODE_SELF;
	rt.dst_idx = s;
	if (SOT_OBJ_FN(SOT_OBJ_RETYPE2, (uint64_t)&rt, 0, 0, 0) < 0) {
		(void)sot_slots_free(&m->slots, s);
		return -1;
	}
	*slot = s;
	return 0;
}

#endif
