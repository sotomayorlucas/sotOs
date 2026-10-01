/* sot/vareserve.h · virtual-address reservations for libsot (M3). Replaces vspace_reserve_range_at / vspace_free_reservation.
 * Pure logic over a caller-provided table of sorted, disjoint [start, end) ranges; no heap, no syscalls. */
#ifndef SOT_VARESERVE_H
#define SOT_VARESERVE_H

#include <stddef.h>
#include <stdint.h>

#define SOT_VA_PAGE 4096ULL

typedef struct { uint64_t start, end; uint32_t rights; } sot_va_range_t;	/* rights: what the reserver intends to map there (0 = unspecified) */

typedef struct {
	sot_va_range_t	*r;		/* sorted by start, disjoint */
	size_t		n, cap;
	uint64_t	cursor;		/* where sot_vareserve_bump starts looking: just past the last range it handed out */
} sot_vareserve_t;

static inline void
sot_vareserve_init(sot_vareserve_t *v, sot_va_range_t *storage, size_t cap)
{
	v->r = storage;
	v->n = 0;
	v->cap = cap;
	v->cursor = 0;
}

/* Reserve [va, va + bytes). 0 on success; -1 if unaligned, empty, wrapping, overlapping or the table is full. */
static inline int
sot_vareserve_at_r(sot_vareserve_t *v, uint64_t va, uint64_t bytes, uint32_t rights)
{
	uint64_t end = va + bytes;
	size_t i, j;

	if (bytes == 0 || (va | bytes) & (SOT_VA_PAGE - 1) || end <= va || v->n >= v->cap)
		return -1;
	for (i = 0; i < v->n && v->r[i].end <= va; i++)
		;
	if (i < v->n && v->r[i].start < end)
		return -1;			/* overlaps the next range */
	for (j = v->n; j > i; j--)
		v->r[j] = v->r[j - 1];
	v->r[i].start = va;
	v->r[i].end = end;
	v->r[i].rights = rights;
	v->n++;
	return 0;
}

static inline int
sot_vareserve_at(sot_vareserve_t *v, uint64_t va, uint64_t bytes)
{
	return sot_vareserve_at_r(v, va, bytes, 0);
}

/* The reservation that covers `va`, or NULL. */
static inline const sot_va_range_t *
sot_vareserve_find(const sot_vareserve_t *v, uint64_t va)
{
	for (size_t i = 0; i < v->n; i++)
		if (va >= v->r[i].start && va < v->r[i].end)
			return &v->r[i];
	return 0;
}

/* Release the reservation that starts exactly at va. 0 on success, -1 if there is none. */
static inline int
sot_vareserve_free(sot_vareserve_t *v, uint64_t va)
{
	for (size_t i = 0; i < v->n; i++) {
		if (v->r[i].start == va) {
			for (size_t j = i + 1; j < v->n; j++)
				v->r[j - 1] = v->r[j];
			v->n--;
			return 0;
		}
	}
	return -1;
}

/* First-fit search in [lo, hi) for a free, page-aligned hole of `bytes`, then reserve it. 0 and *out on success. */
static inline int
sot_vareserve_any(sot_vareserve_t *v, uint64_t lo, uint64_t hi, uint64_t bytes, uint64_t *out)
{
	uint64_t cand = (lo + SOT_VA_PAGE - 1) & ~(SOT_VA_PAGE - 1);

	if (bytes == 0 || bytes & (SOT_VA_PAGE - 1))
		return -1;
	for (size_t i = 0; i <= v->n; i++) {
		uint64_t gap_end = i < v->n ? v->r[i].start : hi;

		if (gap_end > hi)
			gap_end = hi;
		if (cand + bytes > cand && cand + bytes <= gap_end) {
			if (sot_vareserve_at(v, cand, bytes) != 0)
				return -1;
			*out = cand;
			return 0;
		}
		if (i < v->n && v->r[i].end > cand)
			cand = v->r[i].end;
	}
	return -1;
}

/* First fit from the cursor upward, below `hi`: reserve `bytes` and move the cursor past it.  The allocation order a mmap-style allocator
 * wants (new ranges come after the last one, holes below are reused only after the cursor is set back). 0 and *out, or -1. */
static inline int
sot_vareserve_bump(sot_vareserve_t *v, uint64_t hi, uint64_t bytes, uint32_t rights, uint64_t *out)
{
	uint64_t at;

	if (sot_vareserve_any(v, v->cursor, hi, bytes, &at) != 0)		/* any() reserves the range it finds */
		return -1;
	for (size_t i = 0; i < v->n; i++)
		if (v->r[i].start == at) { v->r[i].rights = rights; break; }
	v->cursor = at + bytes;
	*out = at;
	return 0;
}

#endif
