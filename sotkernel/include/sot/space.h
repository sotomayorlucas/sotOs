/* sot/space.h · an address space we manage on behalf of a guest (M3). Replaces the vspace_t bookkeeping tree of libsotvspace.
 * It records, page by page, which frame is mapped where with which rights, so a guest's mmap/munmap/mprotect/fork can be answered
 * without asking the kernel, and every change is made atomically (kernel call and record move together, or neither does).
 * Storage is caller-provided (no heap): an open-addressing table keyed by page number, plus the address-range reservations. */
#ifndef SOT_SPACE_H
#define SOT_SPACE_H

#include <sot/mem.h>

struct sot_pg {
	uint64_t	key;		/* (va >> 12) + 1; 0 = empty, ~0 = deleted (tombstone) */
	uint64_t	frame;		/* slot of the frame capability in OUR CNode */
	uint32_t	rights;		/* SOT_R | SOT_W | SOT_X */
};

typedef struct {
	uint64_t	vs;		/* VSpace slot (or SOT_CNODE_SELF for our own space) */
	struct sot_pg	*tab;
	size_t		cap;		/* power of two */
	size_t		n, dead;	/* live records, tombstones */
	sot_vareserve_t	va;
} sot_space_t;

#define SOT_PG_DEAD (~0ULL)

static inline void
sot_space_init(sot_space_t *s, uint64_t vs, struct sot_pg *tab, size_t cap, sot_va_range_t *vr, size_t vr_cap)
{
	for (size_t i = 0; i < cap; i++)
		tab[i].key = 0;
	s->vs = vs;
	s->tab = tab;
	s->cap = cap;
	s->n = s->dead = 0;
	sot_vareserve_init(&s->va, vr, vr_cap);
}

static inline size_t
sot_space__h(const sot_space_t *s, uint64_t key)
{
	return (size_t)((key * 0x9E3779B97F4A7C15ULL) >> 20) & (s->cap - 1);
}

static inline struct sot_pg *
sot_space_find(const sot_space_t *s, uint64_t va)
{
	uint64_t key = (va >> 12) + 1;
	size_t i = sot_space__h(s, key);

	for (size_t probes = 0; probes < s->cap; probes++, i = (i + 1) & (s->cap - 1)) {
		if (s->tab[i].key == 0)
			return 0;
		if (s->tab[i].key == key)
			return &s->tab[i];
	}
	return 0;
}

/* Record frame -> va. 0, or -1 if va is already recorded or the table is full (keeps one slot in four free so probes terminate). */
static inline int
sot_space__insert(sot_space_t *s, uint64_t va, uint64_t frame, uint32_t rights)
{
	uint64_t key = (va >> 12) + 1;
	size_t i = sot_space__h(s, key), tomb = (size_t)-1;

	if ((s->n + s->dead + 1) * 4 > s->cap * 3)
		return -1;
	for (size_t probes = 0; probes < s->cap; probes++, i = (i + 1) & (s->cap - 1)) {
		if (s->tab[i].key == key)
			return -1;
		if (s->tab[i].key == SOT_PG_DEAD && tomb == (size_t)-1)
			tomb = i;
		if (s->tab[i].key == 0) {
			if (tomb != (size_t)-1) {
				i = tomb;
				s->dead--;
			}
			s->tab[i].key = key;
			s->tab[i].frame = frame;
			s->tab[i].rights = rights;
			s->n++;
			return 0;
		}
	}
	return -1;
}

static inline void
sot_space__remove(sot_space_t *s, struct sot_pg *p)
{
	p->key = SOT_PG_DEAD;
	s->n--;
	s->dead++;
}

/* Map the frame we own (slot `frame`) at `va` with `rights` and record it. All or nothing. */
static inline int
sot_space_map_frame(sot_space_t *s, uint64_t frame, uint64_t va, uint32_t rights)
{
	if ((va & 4095) || sot_space_find(s, va))
		return -1;
	if ((s->n + s->dead + 1) * 4 > s->cap * 3)
		return -1;
	if (SOT_OBJ_FN(SOT_OBJ_MAP, frame, va, rights, s->vs) < 0)
		return -1;
	if (sot_space__insert(s, va, frame, rights) != 0) {
		(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, va, s->vs, 0, 0);	/* cannot happen after the check above; stay consistent anyway */
		return -1;
	}
	return 0;
}

/* A fresh zeroed page from `m` at `va`. */
static inline int
sot_space_new_page(sot_space_t *s, sot_mem_t *m, uint64_t va, uint32_t rights, uint64_t *frame_out)
{
	uint64_t f;

	if (sot_frame_new(m, &f) != 0)
		return -1;
	if (sot_space_map_frame(s, f, va, rights) != 0) {
		sot_frame_drop(m, f);
		return -1;
	}
	if (frame_out)
		*frame_out = f;
	return 0;
}

/* Unmap the page at va and forget it; the frame is NOT deleted (the caller recycles or drops it). 0 and *frame, or -1 if not mapped. */
static inline int
sot_space_unmap_page(sot_space_t *s, uint64_t va, uint64_t *frame_out)
{
	struct sot_pg *p = sot_space_find(s, va);

	if (!p)
		return -1;
	(void)SOT_OBJ_FN(SOT_OBJ_UNMAP, va, s->vs, 0, 0);
	if (frame_out)
		*frame_out = p->frame;
	sot_space__remove(s, p);
	return 0;
}

/* Change the rights of a mapped page (mprotect): the same frame is mapped again over itself. 0, or -1 (and nothing changed). */
static inline int
sot_space_protect_page(sot_space_t *s, uint64_t va, uint32_t rights)
{
	struct sot_pg *p = sot_space_find(s, va);

	if (!p)
		return -1;
	if (p->rights == rights)
		return 0;
	if (SOT_OBJ_FN(SOT_OBJ_MAP, p->frame, va, rights | SOT_MAP_REMAP, s->vs) < 0)
		return -1;
	p->rights = rights;
	return 0;
}

#endif
