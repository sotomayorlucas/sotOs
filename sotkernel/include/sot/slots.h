/* sot/slots.h · CNode slot allocator for libsot (M3). Replaces vka_cspace_alloc/free.
 * Pure logic, no syscalls: a bump range plus a LIFO free list kept inside a caller-provided array,
 * so it can run before any heap exists (the root task) and be tested on the host. */
#ifndef SOT_SLOTS_H
#define SOT_SLOTS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
	uint64_t	first;		/* first slot of the range */
	uint64_t	next;		/* first never-handed-out slot */
	uint64_t	end;		/* one past the last slot of the range */
	uint64_t	*freelist;	/* recycled slots, caller-owned storage */
	size_t		nfree, cap;
} sot_slots_t;

static inline void
sot_slots_init(sot_slots_t *s, uint64_t first, uint64_t end, uint64_t *freelist, size_t cap)
{
	s->first = first;
	s->next = first;
	s->end = end;
	s->freelist = freelist;
	s->nfree = 0;
	s->cap = cap;
}

/* 0 on success (slot in *out), -1 when the range and the free list are both exhausted. */
static inline int
sot_slots_alloc(sot_slots_t *s, uint64_t *out)
{
	if (s->nfree > 0) {
		*out = s->freelist[--s->nfree];
		return 0;
	}
	if (s->next >= s->end)
		return -1;
	*out = s->next++;
	return 0;
}

/* 0 on success; -1 for a slot outside the range, one never handed out, or a full free list.
 * A double free is NOT detected cheaply here: callers own that (the host test pins the contract). */
static inline int
sot_slots_free(sot_slots_t *s, uint64_t slot)
{
	if (slot < s->first || slot >= s->next || slot >= s->end || s->nfree >= s->cap)
		return -1;
	s->freelist[s->nfree++] = slot;
	return 0;
}

static inline uint64_t
sot_slots_live(const sot_slots_t *s)
{
	return (s->next - s->first) - s->nfree;
}

#endif
