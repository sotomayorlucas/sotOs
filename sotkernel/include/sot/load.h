/* sot/load.h · load a parsed ELF plan into a child (M4). Replaces sotutils_elf_load.
 * Per page: a fresh zeroed frame, mapped in OUR space at a scratch address to copy the file bytes in, unmapped there, then mapped
 * in the child with the segment's rights through the SAME capability (a frame is mapped in one place at a time; the child's mapping
 * is the one that stays).  All or nothing: on any failure the child's pages are unmapped, every frame is deleted, slots and
 * the child's address ranges are given back.  `frames` (cap entries) receives the frame slots so the owner can free them when
 * the child dies. */
#ifndef SOT_LOAD_H
#define SOT_LOAD_H

#include <sot/elf.h>
#include <sot/proc.h>

#ifndef SOT_FRAME_PTR
#define SOT_FRAME_PTR(va) ((uint8_t *)(uintptr_t)(va))
#endif

static inline void
sot_load__undo(sot_mem_t *m, sot_proc_t *p, const struct sot_elf_plan *pl, unsigned reserved, const uint64_t *frames, uint64_t nframes,
    const uint64_t *fva)
{
	for (uint64_t i = 0; i < nframes; i++) {
		(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, fva[i], p->vspace, 0, 0);
		sot_frame_drop(m, frames[i]);
	}
	for (unsigned s = 0; s < reserved; s++)
		(void)sot_vareserve_free(&p->va, pl->seg[s].va);
}

/* 0 on success (*nframes = pages loaded), -1 on failure (nothing leaked).  `fva` (cap entries) is scratch: the child address of each frame. */
static inline int
sot_elf_load(sot_mem_t *m, sot_proc_t *p, const uint8_t *img, const struct sot_elf_plan *pl, uint64_t scratch_va,
    uint64_t *frames, uint64_t *fva, uint64_t cap, uint64_t *nframes)
{
	uint64_t n = 0, total = 0;
	unsigned reserved = 0, s;

	*nframes = 0;
	for (s = 0; s < pl->nseg; s++)
		total += pl->seg[s].pages;
	if (total > cap)
		return -1;
	for (s = 0; s < pl->nseg; s++) {
		if (sot_vareserve_at(&p->va, pl->seg[s].va, pl->seg[s].pages * SOT_VA_PAGE) != 0)
			goto fail;
		reserved++;
	}
	for (s = 0; s < pl->nseg; s++) {
		const struct sot_elf_seg *g = &pl->seg[s];

		for (uint64_t k = 0; k < g->pages; k++) {
			uint64_t page_va = g->va + k * SOT_VA_PAGE, lo, hi;
			uint8_t *dst;

			if (sot_frame_new(m, &frames[n]) != 0)
				goto fail;
			if (SOT_OBJ_FN(SOT_OBJ_MAP, frames[n], scratch_va, SOT_R | SOT_W, SOT_CNODE_SELF) < 0) {
				sot_frame_drop(m, frames[n]);
				goto fail;
			}
			dst = SOT_FRAME_PTR(scratch_va);
			lo = g->dst > page_va ? g->dst : page_va;			/* file bytes that land in this page */
			hi = g->dst + g->filesz < page_va + SOT_VA_PAGE ? g->dst + g->filesz : page_va + SOT_VA_PAGE;
			for (uint64_t a = lo; a < hi; a++)
				dst[a - page_va] = img[g->off + (a - g->dst)];
			(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, scratch_va, SOT_CNODE_SELF, 0, 0);
			if (SOT_OBJ_FN(SOT_OBJ_MAP, frames[n], page_va, g->rights, p->vspace) < 0) {
				sot_frame_drop(m, frames[n]);
				goto fail;
			}
			fva[n] = page_va;
			n++;
		}
	}
	*nframes = n;
	return 0;
fail:
	sot_load__undo(m, p, pl, reserved, frames, n, fva);
	return -1;
}

/* Free what sot_elf_load made (the child must be dead or its pages are pulled from under it). */
static inline void
sot_elf_unload(sot_mem_t *m, sot_proc_t *p, const struct sot_elf_plan *pl, const uint64_t *frames, const uint64_t *fva, uint64_t nframes)
{
	sot_load__undo(m, p, pl, pl->nseg, frames, nframes, fva);
}

#endif
