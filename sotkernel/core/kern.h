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
#ifndef MAX_OBJS
#define MAX_OBJS	64		/* per arena */
#endif
#ifndef MAX_CAPS
#define MAX_CAPS	2048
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
	T_NONE = 0, T_FRAME = 1, T_CNODE, T_TCB, T_ENDPOINT, T_PORTAL, T_NOTIFICATION, T_MAX
};

/* A handle names an object by (arena, offset, epoch); it is never a pointer (I3). */
struct handle {
	uint32_t	h_arena;	/* 0 = none */
	uint64_t	h_off;
	uint64_t	h_epoch;
};

struct kobj {
	uint8_t		k_type;		/* enum obj_type; T_NONE = slot unused */
	uint8_t		k_fresh;	/* not written since retype (Z) */
	uint64_t	k_off;
	uint64_t	k_size;
	struct handle	k_blocked;	/* tcb: endpoint it sleeps on, h_arena==0 if none */
};

struct kcap {
	uint64_t	kc_id;		/* 0 = slot unused.  64 bits: a 32-bit counter wraps after 2^32 caps and a
				 * new cap would alias an old one's id */
	struct handle	kc_h;
	uint8_t		kc_rights;
	uint64_t	kc_parent;	/* 0 = none */
};

struct kstate {
	struct kobj	ks_obj[ARENA_MAX][MAX_OBJS];
	unsigned	ks_nobj[ARENA_MAX];
	struct handle	ks_sleep[ARENA_MAX][MAX_SLEEP];
	unsigned	ks_nsleep[ARENA_MAX];
	struct kcap	ks_cap[MAX_CAPS];
	uint64_t	ks_nextcid;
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
void		k_touch(uint64_t cid);
void		k_sleep_on(uint64_t thread_cid, uint64_t ep_cid);
void		k_wake_all(uint32_t aid);
void		k_enter_kernel(unsigned cpu, uint32_t aid);
int		k_schedule(struct handle *out);				/* 1 = thread, 0 = none */
void		k_arena_kill(uint32_t aid);
void		k_ipi_handler(unsigned cpu);
void		k_arena_reap(uint32_t aid);
struct kobj	*k_lookup(uint64_t cid);				/* I5: NULL unless the cap resolves */

#endif /* SOTK_KERN_H */
