/* Frames for orch's own drivers: a fresh page mapped in orch's space, its physical address (what a DMA engine needs), and
 * derived copies of a frame capability. All on libsot (orch_native()). */
#ifndef ORCH_OFRAME_H
#define ORCH_OFRAME_H

#include <stdint.h>
#include <sot/mem.h>

extern sot_mem_t *orch_native(void);

/* The physical address of the frame in slot `frame`, or 0. */
static inline uintptr_t
orch_frame_paddr(uint64_t frame)
{
	int64_t rc = SOT_OBJ_FN(SOT_OBJ_FRAME_ADDR, frame, 0, 0, 0);

	return rc < 0 ? 0 : (uintptr_t)rc;
}

/* `pages` zeroed pages at `va` in orch's space, read-write. Returns va, or NULL (nothing left behind). slots_out[pages] receives the
 * frame slots; paddr_out[pages] (may be NULL) their physical addresses. */
static inline void *
orch_pages_at(uintptr_t va, unsigned pages, uint64_t *slots_out, uintptr_t *paddr_out)
{
	sot_mem_t *nm = orch_native();

	if (nm == NULL || sot_map_new(nm, va, pages, SOT_R | SOT_W, slots_out) != 0)
		return NULL;
	if (paddr_out != NULL)
		for (unsigned i = 0; i < pages; i++)
			paddr_out[i] = orch_frame_paddr(slots_out[i]);
	return (void *)va;
}

/* One page; *pa_out its physical address. */
static inline void *
orch_page_at(uintptr_t va, uintptr_t *pa_out)
{
	uint64_t slot;

	return orch_pages_at(va, 1, &slot, pa_out);
}

/* A derived copy of capability `src` with `rights` in a fresh slot (*dst). 0, or -1. */
static inline int
orch_cap_copy(uint64_t src, uint64_t rights, uint64_t *dst)
{
	sot_mem_t *nm = orch_native();
	uint64_t t;

	if (nm == NULL || sot_slots_alloc(&nm->slots, &t) != 0)
		return -1;
	if (SOT_OBJ_FN(SOT_OBJ_COPY, src, t, rights, 0) < 0) {
		(void)sot_slots_free(&nm->slots, t);
		return -1;
	}
	*dst = t;
	return 0;
}

/* A badged copy of capability `src` with `rights` in a fresh slot (*dst). 0, or -1. */
static inline int
orch_cap_mint(uint64_t src, uint64_t rights, uint64_t badge, uint64_t *dst)
{
	sot_mem_t *nm = orch_native();
	uint64_t t;

	if (nm == NULL || sot_slots_alloc(&nm->slots, &t) != 0)
		return -1;
	if (SOT_OBJ_FN(SOT_OBJ_COPY, src, t, rights, badge) < 0) {
		(void)sot_slots_free(&nm->slots, t);
		return -1;
	}
	*dst = t;
	return 0;
}

/* The reply to the Call we last received, as a capability in a fresh slot (*slot). 0, or -1. */
static inline int
orch_save_caller(uint64_t *slot)
{
	sot_mem_t *nm = orch_native();
	uint64_t t;

	if (nm == NULL || sot_slots_alloc(&nm->slots, &t) != 0)
		return -1;
	if (SOT_OBJ_FN(SOT_OBJ_SAVE_CALLER, t, 0, 0, 0) < 0) {
		(void)sot_slots_free(&nm->slots, t);
		return -1;
	}
	*slot = t;
	return 0;
}

/* Delete the capability in `slot` and give the slot back. */
static inline void
orch_slot_drop(uint64_t slot)
{
	sot_mem_t *nm = orch_native();

	if (nm != NULL)
		sot_frame_drop(nm, slot);
}

#endif
