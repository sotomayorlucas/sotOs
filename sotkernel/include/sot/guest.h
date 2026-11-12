/* sot/guest.h · the memory of one guest (a sotbox), natively (M3). Replaces, for orch's guest handlers, the custom vka that arena.c
 * builds, the vspace_t of libsotvspace and sotutils_dup_and_map / sotutils_unmap_dup.
 *   mem      the guest's arena: its untyped, and a contiguous range of orch's CNode slots (sot/mem.h)
 *   space    the guest's address space: what is mapped where (sot/space.h)
 *   recycle  frames given back by munmap, zeroed, handed out again before the arena's untyped is touched (the untyped watermark
 *            can never roll back, so reuse is what bounds a churning guest)
 * "Peeking" is how orch reads or writes a guest's memory: the guest's frames are mapped, through derived capabilities, at a scratch
 * window of orch's own space for as long as the access takes. */
#ifndef SOT_GUEST_H
#define SOT_GUEST_H

#include <sot/space.h>
#include <sot/elf.h>

#ifndef SOT_FRAME_PTR
#define SOT_FRAME_PTR(va) ((uint8_t *)(uintptr_t)(va))
#endif

#define SOT_GUEST_RECYCLE 2048

typedef struct {
	sot_mem_t	mem;
	sot_space_t	own;		/* this guest's own address space (storage) */
	sot_space_t	*space;		/* the one its page operations use: &own, or a parent's when the address space is borrowed (vfork) */
	uint64_t	recycle[SOT_GUEST_RECYCLE];
	int		nrecycle;
	uint32_t	fresh, reused;		/* frames retyped from the untyped / taken from the recycle list */
} sot_guest_t;

/* ---- peeking ---- */

/* Map the frame in slot `frame` into OUR space at `scratch_va` through a derived capability (*tmp). 0, or -1 (nothing left behind). */
static inline int
sot_peek_frame_r(sot_mem_t *m, uint64_t frame, uint64_t scratch_va, uint64_t *tmp, uint64_t rights)
{
	uint64_t t;

	if (sot_slots_alloc(&m->slots, &t) != 0)
		return -1;
	if (SOT_OBJ_FN(SOT_OBJ_COPY, frame, t, rights, 0) < 0) {
		(void)sot_slots_free(&m->slots, t);
		return -1;
	}
	if (SOT_OBJ_FN(SOT_OBJ_MAP, t, scratch_va, rights, SOT_CNODE_SELF) < 0) {
		sot_frame_drop(m, t);
		return -1;
	}
	*tmp = t;
	return 0;
}

static inline int
sot_peek_frame(sot_mem_t *m, uint64_t frame, uint64_t scratch_va, uint64_t *tmp)
{
	return sot_peek_frame_r(m, frame, scratch_va, tmp, SOT_R | SOT_W);
}

static inline void
sot_unpeek_frame(sot_mem_t *m, uint64_t scratch_va, uint64_t tmp)
{
	(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, scratch_va, SOT_CNODE_SELF, 0, 0);
	sot_frame_drop(m, tmp);
}

/* The guest's pages [va, va + len) mapped consecutively at scratch_va.. in our space; *ptr is where `va` itself appears. All pages
 * of the range must be mapped in the guest. tmp[] (at least (len + 4095) / 4096 + 1 entries) is what sot_guest_unpeek needs. */
static inline int
sot_guest_peek(sot_guest_t *g, uint64_t va, uint64_t len, uint64_t scratch_va, uint64_t *tmp, uint64_t *npages, uint8_t **ptr)
{
	uint64_t first = va & ~4095ULL, last = (va + len + 4095) & ~4095ULL, n = 0;

	for (uint64_t p = first; p < last; p += 4096, n++) {
		struct sot_pg *pg = sot_space_find(g->space, p);

		if (!pg || sot_peek_frame(&g->mem, pg->frame, scratch_va + n * 4096, &tmp[n]) != 0) {
			while (n-- > 0)
				sot_unpeek_frame(&g->mem, scratch_va + n * 4096, tmp[n]);
			return -1;
		}
	}
	*npages = n;
	*ptr = SOT_FRAME_PTR(scratch_va) + (va - first);
	return 0;
}

static inline void
sot_guest_unpeek(sot_guest_t *g, uint64_t scratch_va, const uint64_t *tmp, uint64_t npages)
{
	for (uint64_t i = 0; i < npages; i++)
		sot_unpeek_frame(&g->mem, scratch_va + i * 4096, tmp[i]);
}

/* ---- pages ---- */

/* A zeroed page at `va`: a recycled frame if there is one, else a fresh one. 0, or -1 (nothing changed). */
static inline int
sot_guest_page(sot_guest_t *g, uint64_t va, uint32_t rights)
{
	if (g->nrecycle > 0) {
		uint64_t f = g->recycle[g->nrecycle - 1];

		if (sot_space_map_frame(g->space, f, va, rights) != 0)
			return -1;
		g->nrecycle--;
		g->reused++;
		return 0;
	}
	if (sot_space_new_page(g->space, &g->mem, va, rights, 0) != 0)
		return -1;
	g->fresh++;
	return 0;
}

/* Take the page at va away. The frame goes on the recycle list after being zeroed (needs `scratch_va`, a free page of ours; pass 0
 * when the page is known untouched), or, if the list is full or zeroing is impossible, is deleted (its memory returns with the arena). */
static inline int
sot_guest_unmap(sot_guest_t *g, uint64_t va, uint64_t scratch_va)
{
	uint64_t f, tmp;
	int clean = 0;

	if (sot_space_unmap_page(g->space, va, &f) != 0)
		return -1;
	if (g->nrecycle < SOT_GUEST_RECYCLE) {
		if (scratch_va == 0) {
			clean = 1;
		} else if (sot_peek_frame(&g->mem, f, scratch_va, &tmp) == 0) {
			uint8_t *p = SOT_FRAME_PTR(scratch_va);

			for (int i = 0; i < 4096; i++)
				p[i] = 0;
			sot_unpeek_frame(&g->mem, scratch_va, tmp);
			clean = 1;
		}
	}
	if (clean)
		g->recycle[g->nrecycle++] = f;
	else
		sot_frame_drop(&g->mem, f);
	return 0;
}

/* `pages` consecutive pages at va, all or nothing. */
static inline int
sot_guest_pages(sot_guest_t *g, uint64_t va, uint64_t pages, uint32_t rights)
{
	uint64_t i;

	for (i = 0; i < pages; i++)
		if (sot_guest_page(g, va + i * 4096, rights) != 0)
			goto undo;
	return 0;
undo:
	while (i-- > 0)
		(void)sot_guest_unmap(g, va + i * 4096, 0);		/* untouched pages: no need to zero */
	return -1;
}

static inline int
sot_guest_unmap_pages(sot_guest_t *g, uint64_t va, uint64_t pages, uint64_t scratch_va)
{
	int rc = 0;

	for (uint64_t i = 0; i < pages; i++)
		if (sot_guest_unmap(g, va + i * 4096, scratch_va) != 0)
			rc = -1;
	return rc;
}

/* ---- copying bytes in and out of a guest ---- */

/* Copy `len` bytes from orch's `buf` to the guest's `va` (all pages of the range must be mapped in the guest), through a window of orch's
 * own space at `scratch_va` (one free page). 0, or -1 (some pages may already have been written). */
static inline int
sot_guest_write(sot_guest_t *g, uint64_t va, const void *buf, size_t len, uint64_t scratch_va)
{
	const uint8_t *src = buf;

	while (len > 0) {
		uint64_t page = va & ~4095ULL, off = va - page, n = 4096 - off, tmp;
		struct sot_pg *pg = sot_space_find(g->space, page);
		uint8_t *dst;

		if (n > len)
			n = len;
		if (!pg || sot_peek_frame(&g->mem, pg->frame, scratch_va, &tmp) != 0)
			return -1;
		dst = SOT_FRAME_PTR(scratch_va) + off;
		for (uint64_t i = 0; i < n; i++)
			dst[i] = src[i];
		sot_unpeek_frame(&g->mem, scratch_va, tmp);
		src += n;
		va += n;
		len -= n;
	}
	return 0;
}

/* The same, the other way: the guest's bytes into orch's `buf`. */
static inline int
sot_guest_read(sot_guest_t *g, uint64_t va, void *buf, size_t len, uint64_t scratch_va)
{
	uint8_t *dst = buf;

	while (len > 0) {
		uint64_t page = va & ~4095ULL, off = va - page, n = 4096 - off, tmp;
		struct sot_pg *pg = sot_space_find(g->space, page);
		const uint8_t *src;

		if (n > len)
			n = len;
		if (!pg || sot_peek_frame(&g->mem, pg->frame, scratch_va, &tmp) != 0)
			return -1;
		src = SOT_FRAME_PTR(scratch_va) + off;
		for (uint64_t i = 0; i < n; i++)
			dst[i] = src[i];
		sot_unpeek_frame(&g->mem, scratch_va, tmp);
		dst += n;
		va += n;
		len -= n;
	}
	return 0;
}

/* Load a parsed ELF into the guest: each segment's range is reserved with its rights, its pages are made (zeroed) and mapped with those
 * rights, and the file bytes are copied in through the window at scratch_va.  All or nothing. */
static inline int
sot_guest_elf_load(sot_guest_t *g, const uint8_t *img, const struct sot_elf_plan *pl, uint64_t scratch_va)
{
	unsigned s, mapped = 0, reserved = 0;
	uint64_t k = 0;

	for (s = 0; s < pl->nseg; s++) {
		if (sot_vareserve_at_r(&g->space->va, pl->seg[s].va, pl->seg[s].pages * 4096, pl->seg[s].rights) != 0)
			goto undo;
		reserved++;
	}
	for (s = 0; s < pl->nseg; s++) {
		const struct sot_elf_seg *e = &pl->seg[s];

		for (k = 0; k < e->pages; k++)
			if (sot_guest_page(g, e->va + k * 4096, e->rights) != 0)
				goto undo_pages;
		if (e->filesz && sot_guest_write(g, e->dst, img + e->off, e->filesz, scratch_va) != 0)
			goto undo_pages;
		mapped++;				/* only a segment that is entirely mapped AND written counts as done */
	}
	return 0;
undo_pages:
	/* segment `mapped` is mapped up to page k-1 (and may be partly written); the segments before it are whole and written.  Their pages
	 * hold file bytes, so they are zeroed on the way out (scratch_va): the recycle list promises zeroed frames. */
	for (uint64_t j = 0; j < k; j++)
		(void)sot_guest_unmap(g, pl->seg[mapped].va + j * 4096, scratch_va);
	while (mapped-- > 0)
		for (uint64_t j = 0; j < pl->seg[mapped].pages; j++)
			(void)sot_guest_unmap(g, pl->seg[mapped].va + j * 4096, scratch_va);
undo:
	while (reserved-- > 0)
		(void)sot_vareserve_free(&g->space->va, pl->seg[reserved].va);
	return -1;
}

#endif
