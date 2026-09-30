/*
 * kern.c -- see kern.h.  Behaviour is pinned by spec/arena_spec.py; when the two disagree, one of
 * them is wrong and the differential fuzzer says which step.
 *
 * Every operation is O(1) or O(size of its result): capability ids carry their table index, the derivation tree is a
 * child/sibling list, each arena chains its capabilities, and objects are found by page number.  The tables are still
 * fixed arrays and every walk is an iterative loop bounded by a table size (no allocation, no recursion).
 */
#include <stdint.h>
#include "kstring.h"

#include "arena.h"
#include "kassert.h"
#include "kern.h"
#include "overflow.h"

struct kstate kst;

void
k_init(unsigned ncpu)
{
	KASSERT(ncpu >= 1 && ncpu <= MAX_CPU);
	memset(&kst, 0, sizeof(kst));
	memset(arena_tab, 0, sizeof(arena_tab));
	memset(kst.ks_page, 'D', sizeof(kst.ks_page));
	for (unsigned i = 0; i < MAX_CAPS; i++)			/* every slot free; the list hands them out in index order */
		kst.ks_cap[i].kc_next = i + 1 < MAX_CAPS ? i + 2 : 0;
	kst.ks_capfree = 1;
	kst.ks_nextcid = 1;					/* ids start at seq 1, so an id is never 0 */
	kst.ks_ncpu = ncpu;
}

struct kcap *
k_cap(uint64_t cid)
{
	struct kcap *c;

	if (cid == 0)
		return NULL;
	c = &kst.ks_cap[CAP_IDX(cid)];
	return c->kc_id == cid ? c : NULL;
}

static struct kobj *
obj_at(uint32_t aid, uint64_t off)
{
	struct kobj *o;

	(void)aid;
	if (off % PAGE != 0 || off / PAGE >= MEM_PAGES)
		return NULL;
	o = &kst.ks_pobj[off / PAGE];
	return (o->k_type != T_NONE && o->k_off == off) ? o : NULL;
}

struct kobj *
k_obj_first(uint32_t aid)
{
	const struct arena *a;

	if (aid == 0 || aid > kst.ks_narena)
		return NULL;
	a = &arena_tab[aid];
	return a->a_mark > a->a_base ? obj_at(aid, a->a_base) : NULL;
}

struct kobj *
k_obj_next(uint32_t aid, const struct kobj *o)
{
	const struct arena *a;
	uint64_t next;

	if (aid == 0 || aid > kst.ks_narena || o == NULL)
		return NULL;
	a = &arena_tab[aid];
	if (ck_add(o->k_off, o->k_size, &next) || next >= a->a_mark)
		return NULL;
	return obj_at(aid, next);
}

static unsigned
cap_index(const struct kcap *c)
{
	return (unsigned)(c - kst.ks_cap);
}

static struct kcap *
cap_alloc(void)
{
	struct kcap *c;

	if (kst.ks_capfree == 0)
		return NULL;
	c = &kst.ks_cap[kst.ks_capfree - 1];
	kst.ks_capfree = c->kc_next;
	c->kc_next = 0;
	return c;
}

/* Give a capability a fresh id, put it on its arena's chain, and (if it has a parent) on the parent's child list. */
static void
cap_link(struct kcap *c, const struct handle *h, uint8_t rights, struct kcap *parent)
{
	unsigned idx = cap_index(c);
	uint32_t *head = &kst.ks_acap[h->h_arena];

	c->kc_id = (kst.ks_nextcid++ << CAP_BITS) | idx;
	c->kc_h = *h;
	c->kc_rights = rights;
	c->kc_child = 0;
	c->kc_anext = *head;					/* arena chain */
	c->kc_aprev = 0;
	if (*head != 0)
		kst.ks_cap[*head - 1].kc_aprev = idx + 1;
	*head = idx + 1;
	c->kc_parent = 0;
	c->kc_prev = c->kc_next = 0;
	if (parent != NULL) {
		c->kc_parent = parent->kc_id;
		c->kc_next = parent->kc_child;
		if (parent->kc_child != 0)
			kst.ks_cap[parent->kc_child - 1].kc_prev = idx + 1;
		parent->kc_child = idx + 1;
	}
}

/* Take a live capability out of its child list (or make it a root), leaving its own children alone. */
static void
cap_detach(struct kcap *c)
{
	if (c->kc_parent != 0) {
		struct kcap *p = k_cap(c->kc_parent);

		if (c->kc_prev != 0)
			kst.ks_cap[c->kc_prev - 1].kc_next = c->kc_next;
		else if (p != NULL)
			p->kc_child = c->kc_next;
		if (c->kc_next != 0)
			kst.ks_cap[c->kc_next - 1].kc_prev = c->kc_prev;
	}
	c->kc_parent = 0;
	c->kc_prev = c->kc_next = 0;
}

/* Free a live capability's slot: off its arena chain, onto the free list.  The caller has dealt with the tree. */
static void
cap_free(struct kcap *c)
{
	unsigned idx = cap_index(c);

	if (c->kc_aprev != 0)
		kst.ks_cap[c->kc_aprev - 1].kc_anext = c->kc_anext;
	else
		kst.ks_acap[c->kc_h.h_arena] = c->kc_anext;
	if (c->kc_anext != 0)
		kst.ks_cap[c->kc_anext - 1].kc_aprev = c->kc_aprev;
	c->kc_id = 0;
	c->kc_parent = 0;
	c->kc_child = 0;
	c->kc_anext = c->kc_aprev = c->kc_prev = 0;
	c->kc_next = kst.ks_capfree;
	kst.ks_capfree = idx + 1;
}

struct kobj *
k_lookup(uint64_t cid)
{
	struct kcap *c = k_cap(cid);
	struct arena *a;

	if (c == NULL || c->kc_h.h_arena == 0 || c->kc_h.h_arena > kst.ks_narena)
		return NULL;
	a = &arena_tab[c->kc_h.h_arena];
	if (a->a_state != A_LIVE || c->kc_h.h_epoch != a->a_epoch)
		return NULL;
	return obj_at(c->kc_h.h_arena, c->kc_h.h_off);
}

int64_t
k_arena_create(uint64_t npages)
{
	uint64_t size, end, base;

	if (npages == 0 || npages > MEM_PAGES)
		return -1;
	if (ck_mul(npages, PAGE, &size))
		return -1;
	/* a FREE arena of the same size starts a new life; its memory is dirty (zero-on-retype) */
	for (uint32_t id = 1; id <= kst.ks_narena; id++) {
		struct arena *a = &arena_tab[id];

		if (a->a_state == A_FREE && a->a_end - a->a_base == size && arena_reuse(a) == 0) {
			kst.ks_nsleep[id] = 0;
			return id;
		}
	}
	if (kst.ks_narena + 1 >= ARENA_MAX || kst.ks_nextfree + npages > MEM_PAGES)	/* only a NEW arena needs fresh memory */
		return -1;
	base = kst.ks_nextfree * PAGE;
	if (ck_add(base, size, &end) || arena_init(&arena_tab[kst.ks_narena + 1], base, size))
		return -1;
	kst.ks_nextfree += npages;
	kst.ks_nsleep[kst.ks_narena + 1] = 0;		/* do not rely on the slot being pristine */
	kst.ks_acap[kst.ks_narena + 1] = 0;
	return ++kst.ks_narena;
}

int64_t
k_retype(uint32_t aid, unsigned type, uint64_t npages)
{
	struct arena *a;
	struct kobj *o;
	struct kcap *c;
	struct handle h;
	uint64_t size, off;

	if (aid == 0 || aid > kst.ks_narena || type == T_NONE || type >= T_MAX || npages == 0)
		return -1;
	a = &arena_tab[aid];
	if (a->a_state != A_LIVE || ck_mul(npages, PAGE, &size))
		return -1;
	if (kst.ks_nextcid >= ((uint64_t)INT64_MAX >> CAP_BITS) - 1 || kst.ks_capfree == 0)
		return -1;
	if (arena_retype(a, size, PAGE, &off))
		return -1;
	for (uint64_t p = off / PAGE; p < (off + size) / PAGE; p++)
#ifndef MUT_RETYPE_NO_ZERO
		kst.ks_page[p] = 'Z';
#else
		(void)p;
#endif
	o = &kst.ks_pobj[off / PAGE];
	o->k_type = (uint8_t)type;
	o->k_fresh = 1;
	o->k_off = off;
	o->k_size = size;
	memset(&o->k_blocked, 0, sizeof(o->k_blocked));
	h.h_arena = aid;
	h.h_off = off;
	h.h_epoch = a->a_epoch;
	c = cap_alloc();
	cap_link(c, &h, 7, NULL);
	return (int64_t)c->kc_id;
}

int64_t
k_derive(uint64_t cid, unsigned rights)
{
	struct kcap *p = k_cap(cid), *n;
	struct handle h;
	uint8_t r;

	if (p == NULL || k_lookup(cid) == NULL || kst.ks_nextcid >= ((uint64_t)INT64_MAX >> CAP_BITS) - 1 || kst.ks_capfree == 0)
		return -1;
	h = p->kc_h;
	r = (uint8_t)(p->kc_rights & rights);
	n = cap_alloc();
	cap_link(n, &h, r, p);
	return (int64_t)n->kc_id;
}

/*
 * Delete every capability derived (transitively) from `cid`; `cid` itself stays.  Post-order over the child lists with
 * no stack: descend to a leaf, free it, step back to its parent.  At most two visits per deleted capability.
 */
void
k_revoke(uint64_t cid)
{
	struct kcap *c = k_cap(cid), *n;

	if (c == NULL)
		return;
#ifdef MUT_REVOKE_SKIP
	if (c->kc_child != 0 && kst.ks_cap[c->kc_child - 1].kc_id % 2) {	/* a defect: an odd child survives, orphaned */
		struct kcap *skip = &kst.ks_cap[c->kc_child - 1];

		c->kc_child = skip->kc_next;		/* off the list but keeps its parent pointer: revoke missed it */
		if (skip->kc_next != 0)
			kst.ks_cap[skip->kc_next - 1].kc_prev = 0;
		skip->kc_next = skip->kc_prev = 0;
	}
#endif
	n = c;
	for (unsigned steps = 0; steps < 2 * MAX_CAPS + 2; steps++) {
		struct kcap *parent;

		if (n->kc_child != 0) {
			n = &kst.ks_cap[n->kc_child - 1];
			continue;
		}
		if (n == c)
			break;
		parent = k_cap(n->kc_parent);
		KASSERT(parent != NULL);
		cap_detach(n);
		cap_free(n);
		n = parent;
	}
}

/* Remove ONE capability.  Its children are not deleted: they become children of its parent (roots, if it had none),
 * so a later revoke of an ancestor still reaches them. */
void
k_delete(uint64_t cid)
{
	struct kcap *c = k_cap(cid), *p;

	if (c == NULL)
		return;
	p = k_cap(c->kc_parent);
#ifdef MUT_DELETE_ORPHANS
	p = NULL;					/* a defect: the children become roots instead of the parent's children */
#endif
	for (unsigned steps = 0; steps < MAX_CAPS && c->kc_child != 0; steps++) {
		struct kcap *ch = &kst.ks_cap[c->kc_child - 1];
		unsigned cidx = cap_index(ch);

		cap_detach(ch);				/* takes it off c's child list (it is the head) */
		if (p != NULL) {
			ch->kc_parent = p->kc_id;
			ch->kc_next = p->kc_child;
			if (p->kc_child != 0)
				kst.ks_cap[p->kc_child - 1].kc_prev = cidx + 1;
			p->kc_child = cidx + 1;
		}
	}
	cap_detach(c);
	cap_free(c);
}

void
k_touch(uint64_t cid)
{
	struct kobj *o = k_lookup(cid);

	if (o == NULL)
		return;
	o->k_fresh = 0;
	for (uint64_t p = o->k_off / PAGE; p < (o->k_off + o->k_size) / PAGE; p++)
		kst.ks_page[p] = 'D';
}

void
k_sleep_on(uint64_t thread_cid, uint64_t ep_cid)
{
	struct kobj *t = k_lookup(thread_cid), *e = k_lookup(ep_cid);
	struct kcap *tc = k_cap(thread_cid), *ec = k_cap(ep_cid);
	uint32_t home;

	if (t == NULL || e == NULL || t->k_type != T_TCB || e->k_type != T_ENDPOINT ||
	    t->k_blocked.h_arena != 0)
		return;
	home = tc->kc_h.h_arena;		/* queued in the thread's OWN arena (I4) */
	if (kst.ks_nsleep[home] >= MAX_SLEEP)
		return;
	t->k_blocked = ec->kc_h;
	kst.ks_sleep[home][kst.ks_nsleep[home]++] = tc->kc_h;
}

void
k_wake_all(uint32_t aid)
{
	if (aid == 0 || aid > kst.ks_narena)
		return;
	for (unsigned i = 0; i < kst.ks_nsleep[aid]; i++) {
		struct handle h = kst.ks_sleep[aid][i];
		struct arena *ha;
		struct kobj *o;

		if (h.h_arena == 0 || h.h_arena > kst.ks_narena)
			continue;
		ha = &arena_tab[h.h_arena];
		if (ha->a_state != A_LIVE || ha->a_epoch != h.h_epoch)
			continue;		/* stale entry: dropped, never resumed */
		if ((o = obj_at(h.h_arena, h.h_off)) == NULL || kst.ks_nrunq >= MAX_RUNQ)
			continue;
		memset(&o->k_blocked, 0, sizeof(o->k_blocked));
		kst.ks_runq[kst.ks_nrunq++] = h;
	}
	kst.ks_nsleep[aid] = 0;
}

void
k_enter_kernel(unsigned cpu, uint32_t aid)
{
	if (aid == 0 || aid > kst.ks_narena || cpu >= kst.ks_ncpu)
		return;
	arena_enter(&arena_tab[aid], cpu);
}

int
k_schedule(struct handle *out)
{
	while (kst.ks_nrunq > 0) {
		struct handle h = kst.ks_runq[0];
		struct arena *a;

		memmove(&kst.ks_runq[0], &kst.ks_runq[1], (kst.ks_nrunq - 1) * sizeof(h));
		kst.ks_nrunq--;
		a = (h.h_arena != 0 && h.h_arena <= kst.ks_narena) ? &arena_tab[h.h_arena] : NULL;
		if (a != NULL && a->a_state == A_LIVE && a->a_epoch == h.h_epoch) {
			*out = h;
			return 1;
		}
	}
	return 0;
}

void
k_arena_kill(uint32_t aid)
{
	struct arena *a;

	if (aid == 0 || aid > kst.ks_narena || arena_tab[aid].a_state != A_LIVE)
		return;
	a = &arena_tab[aid];
#ifndef MUT_KILL_NO_EPOCH
	arena_kill(a);
#else
	a->a_state = A_DYING;
	a->a_acks = 0;
#endif
	for (unsigned c = 0; c < kst.ks_ncpu; c++)	/* publish; never wait (I6) */
		if ((a->a_cpus >> c) & 1 && kst.ks_nmbox[c] < MAX_MBOX)
			kst.ks_mbox[c][kst.ks_nmbox[c]++] = aid;
}

void
k_ipi_handler(unsigned cpu)
{
	if (cpu >= kst.ks_ncpu)
		return;
	for (unsigned i = 0; i < kst.ks_nmbox[cpu]; i++)
		arena_ack(&arena_tab[kst.ks_mbox[cpu][i]], cpu);
	kst.ks_nmbox[cpu] = 0;
}

void
k_arena_reap(uint32_t aid)
{
	struct arena *a;
	uint64_t first, last;

	if (aid == 0 || aid > kst.ks_narena || arena_tab[aid].a_state != A_DYING)
		return;
	a = &arena_tab[aid];
	first = a->a_base / PAGE;
	last = a->a_mark / PAGE;			/* arena_reap resets the watermark: read it first */
#ifdef MUT_REAP_NO_ACK
	a->a_acks = a->a_cpus;
#endif
	if (arena_reap(a) == 0) {
		kst.ks_nsleep[aid] = 0;
		for (uint64_t p = first; p < last; p++)
			memset(&kst.ks_pobj[p], 0, sizeof(kst.ks_pobj[p]));
#ifndef MUT_REAP_KEEP_CAPS
		/* every cap into the dead arena is stale (the epoch moved) and can never resolve again: give the
		 * slots back, or a create/kill loop fills the table (found by the SMP stress test).  All of them are on
		 * the arena's chain, and a derivation tree lives entirely inside one arena, so no tree link outlives this. */
		for (unsigned steps = 0; steps < MAX_CAPS && kst.ks_acap[aid] != 0; steps++) {
			struct kcap *c = &kst.ks_cap[kst.ks_acap[aid] - 1];

			c->kc_parent = 0;			/* parent, if any, is on this chain too and goes with it */
			c->kc_prev = c->kc_next = 0;
			c->kc_child = 0;
			cap_free(c);
		}
#endif
	}
}
