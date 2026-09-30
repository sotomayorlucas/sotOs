/*
 * kern.h -- the F2 object model: objects inside arenas, capabilities, sleepers, run queue and
 * per-CPU shootdown mailboxes.  Every operation mirrors spec/arena_spec.py one to one; the
 * differential fuzzer (spec/difftest.py) runs both on the same sequence and compares the state.
 *
 * No allocation, no recursion: every table is fixed and every walk is an iterative loop.
 */
#ifndef SOTK_KERN_H
#define SOTK_KERN_H

#include <stdint.h>

#include "arena.h"

#define PAGE		4096ULL
#ifndef MEM_PAGES
#define MEM_PAGES	64
#endif
#ifndef MAX_CAPS
#define MAX_CAPS	2048		/* live capabilities in the whole kernel; every operation on them is O(1) or O(result) */
#endif
#ifndef MAX_SLEEP
#define MAX_SLEEP	256		/* per arena */
#endif
#ifndef MAX_RUNQ
#define MAX_RUNQ	1024
#endif
#ifndef MAX_MBOX
#define MAX_MBOX	256		/* per CPU */
#endif
#ifndef MAX_CPU
#define MAX_CPU		8
#endif

enum obj_type {
	T_NONE = 0, T_FRAME = 1, T_CNODE, T_TCB, T_ENDPOINT, T_PORTAL, T_NOTIFICATION, T_VSPACE, T_MAX
};

/* A handle names an object by (arena, offset, epoch); it is never a pointer (I3). */
struct handle {
	uint32_t	h_arena;	/* 0 = none */
	uint64_t	h_off;
	uint64_t	h_epoch;
};

/* One entry per PAGE of untyped memory: the object that STARTS at that page, if any.  An object is at least a page, so
 * there is no per-arena object table to size: lookup by offset is an array index, and an arena's objects are found by
 * walking from its base (retype is a bump allocator: they are contiguous, in order). */
struct kobj {
	uint8_t		k_type;		/* enum obj_type; T_NONE = no object starts at this page */
	uint8_t		k_fresh;	/* not written since retype (Z) */
	uint64_t	k_off;
	uint64_t	k_size;
	struct handle	k_blocked;	/* tcb: endpoint it sleeps on, h_arena==0 if none */
};

/* A capability id is (seq << CAP_BITS) | index, seq >= 1: lookup is one array access, and the id of a freed slot's next
 * occupant differs (seq moves), so a stale id never resolves.  64 bits: a 32-bit counter would wrap.  MAX_CAPS is a power of
 * two so the split is a mask and a shift. */
#define CAP_BITS	__builtin_ctz(MAX_CAPS)
#define CAP_IDX(cid)	((unsigned)((cid) & (MAX_CAPS - 1)))
_Static_assert((MAX_CAPS & (MAX_CAPS - 1)) == 0 && MAX_CAPS >= 2, "MAX_CAPS is a power of two");
struct kcap {
	uint64_t	kc_id;		/* 0 = slot unused (then kc_next chains the free list) */
	struct handle	kc_h;
	uint8_t		kc_rights;
	uint64_t	kc_parent;	/* id of the capability this one was derived from, 0 = none */
	uint32_t	kc_child;	/* derivation tree: first child (slot index + 1, 0 = none) */
	uint32_t	kc_next, kc_prev;	/* siblings; for a free slot kc_next is the free list */
	uint32_t	kc_anext, kc_aprev;	/* every capability into an arena is on that arena's chain */
};

struct kstate {
	struct kobj	ks_pobj[MEM_PAGES];
	struct handle	ks_sleep[ARENA_MAX][MAX_SLEEP];
	unsigned	ks_nsleep[ARENA_MAX];
	struct kcap	ks_cap[MAX_CAPS];
	uint32_t	ks_capfree;	/* free list of capability slots (index + 1, 0 = empty) */
	uint32_t	ks_acap[ARENA_MAX];	/* per arena: chain of the capabilities into it */
	uint64_t	ks_nextcid;	/* capabilities ever made; the sequence part of the next id */
	uint32_t	ks_narena;	/* arenas created so far; ids are 1..ks_narena */
	uint64_t	ks_nextfree;	/* untyped watermark, in pages */
	char		ks_page[MEM_PAGES];	/* 'D' dirty | 'Z' clean */
	uint32_t	ks_mbox[MAX_CPU][MAX_MBOX];
	unsigned	ks_nmbox[MAX_CPU];
	struct handle	ks_runq[MAX_RUNQ];
	unsigned	ks_nrunq;
	unsigned	ks_ncpu;
};

extern struct kstate kst;

void		k_init(unsigned ncpu);
int64_t		k_arena_create(uint64_t npages);			/* aid, or -1 */
int64_t		k_retype(uint32_t aid, unsigned type, uint64_t npages);	/* cid, or -1 */
int64_t		k_derive(uint64_t cid, unsigned rights);		/* cid, or -1 */
void		k_revoke(uint64_t cid);
void		k_delete(uint64_t cid);					/* remove ONE capability; its children now hang from its parent */
void		k_touch(uint64_t cid);
void		k_sleep_on(uint64_t thread_cid, uint64_t ep_cid);
void		k_wake_all(uint32_t aid);
void		k_enter_kernel(unsigned cpu, uint32_t aid);
int		k_schedule(struct handle *out);				/* 1 = thread, 0 = none */
void		k_arena_kill(uint32_t aid);
void		k_ipi_handler(unsigned cpu);
void		k_arena_reap(uint32_t aid);
struct kobj	*k_lookup(uint64_t cid);				/* I5: NULL unless the cap resolves */
struct kcap	*k_cap(uint64_t cid);					/* the slot of a live capability id, NULL otherwise (no I5 check) */
struct kobj	*k_obj_first(uint32_t aid);				/* an arena's objects, in order; NULL when it has none */
struct kobj	*k_obj_next(uint32_t aid, const struct kobj *);

#endif /* SOTK_KERN_H */
