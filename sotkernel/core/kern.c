/*
 * kern.c -- see kern.h.  Behaviour is pinned by spec/arena_spec.py; when the two disagree, one of
 * them is wrong and the differential fuzzer says which step.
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
	kst.ks_nextcid = 1;
	kst.ks_ncpu = ncpu;
}

static struct kcap *
cap_find(uint64_t cid)
{
	if (cid == 0)
		return NULL;
	for (unsigned i = 0; i < MAX_CAPS; i++)
		if (kst.ks_cap[i].kc_id == cid)
			return &kst.ks_cap[i];
	return NULL;
}

static struct kobj *
obj_at(uint32_t aid, uint64_t off)
{
	for (unsigned i = 0; i < kst.ks_nobj[aid]; i++)
		if (kst.ks_obj[aid][i].k_type != T_NONE && kst.ks_obj[aid][i].k_off == off)
			return &kst.ks_obj[aid][i];
	return NULL;
}

static struct kcap *
cap_alloc(void)
{
	for (unsigned i = 0; i < MAX_CAPS; i++)
		if (kst.ks_cap[i].kc_id == 0)
			return &kst.ks_cap[i];
	return NULL;
}

struct kobj *
k_lookup(uint64_t cid)
{
	struct kcap *c = cap_find(cid);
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
			kst.ks_nobj[id] = 0;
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
	kst.ks_nobj[kst.ks_narena + 1] = 0;		/* do not rely on the slot being pristine */
	kst.ks_nsleep[kst.ks_narena + 1] = 0;
	return ++kst.ks_narena;
}

int64_t
k_retype(uint32_t aid, unsigned type, uint64_t npages)
{
	struct arena *a;
	struct kobj *o;
	struct kcap *c;
	uint64_t size, off;

	if (aid == 0 || aid > kst.ks_narena || type == T_NONE || type >= T_MAX || npages == 0)
		return -1;
	a = &arena_tab[aid];
	if (a->a_state != A_LIVE || ck_mul(npages, PAGE, &size))
		return -1;
	if (kst.ks_nobj[aid] >= MAX_OBJS || kst.ks_nextcid >= INT64_MAX || (c = cap_alloc()) == NULL)
		return -1;
	if (arena_retype(a, size, PAGE, &off))
		return -1;
	for (uint64_t p = off / PAGE; p < (off + size) / PAGE; p++)
#ifndef MUT_RETYPE_NO_ZERO
		kst.ks_page[p] = 'Z';
#else
		(void)p;
#endif
	o = &kst.ks_obj[aid][kst.ks_nobj[aid]++];
	o->k_type = (uint8_t)type;
	o->k_fresh = 1;
	o->k_off = off;
	o->k_size = size;
	memset(&o->k_blocked, 0, sizeof(o->k_blocked));
	c->kc_id = kst.ks_nextcid++;
	c->kc_h.h_arena = aid;
	c->kc_h.h_off = off;
	c->kc_h.h_epoch = a->a_epoch;
	c->kc_rights = 7;
	c->kc_parent = 0;
	return c->kc_id;
}

int64_t
k_derive(uint64_t cid, unsigned rights)
{
	struct kcap *p = cap_find(cid), *n;

	if (p == NULL || k_lookup(cid) == NULL || kst.ks_nextcid >= INT64_MAX || (n = cap_alloc()) == NULL)
		return -1;
	n->kc_id = kst.ks_nextcid++;
	n->kc_h = p->kc_h;
	n->kc_rights = (uint8_t)(p->kc_rights & rights);
	n->kc_parent = cid;
	return n->kc_id;
}

/*
 * Delete every cap derived (transitively) from `cid`; `cid` itself stays.  Slots are reused, so the
 * parent of a cap may sit anywhere in the table: mark to a fixpoint (a cap is doomed if its
 * parent is `cid` or doomed), then delete.  Iterative, at most MAX_CAPS passes.
 */
static int
doomed_parent(const char *doomed, uint64_t pid)
{
	for (unsigned i = 0; i < MAX_CAPS; i++)
		if (kst.ks_cap[i].kc_id == pid)
			return doomed[i];
	return 0;
}

void
k_revoke(uint64_t cid)
{
	static char doomed[MAX_CAPS];
	int again;

	if (cap_find(cid) == NULL)
		return;
	memset(doomed, 0, sizeof(doomed));
	do {
		again = 0;
		for (unsigned i = 0; i < MAX_CAPS; i++) {
			struct kcap *c = &kst.ks_cap[i];

			if (c->kc_id == 0 || doomed[i] || c->kc_parent == 0)
				continue;
#ifdef MUT_REVOKE_SKIP
			if (c->kc_parent == cid && c->kc_id % 2)
				continue;
#endif
			if (c->kc_parent == cid || doomed_parent(doomed, c->kc_parent)) {
				doomed[i] = 1;
				again = 1;
			}
		}
	} while (again);
	for (unsigned i = 0; i < MAX_CAPS; i++)
		if (doomed[i])
			kst.ks_cap[i].kc_id = 0;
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
	struct kcap *tc = cap_find(thread_cid), *ec = cap_find(ep_cid);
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

	if (aid == 0 || aid > kst.ks_narena || arena_tab[aid].a_state != A_DYING)
		return;
	a = &arena_tab[aid];
#ifdef MUT_REAP_NO_ACK
	a->a_acks = a->a_cpus;
#endif
	if (arena_reap(a) == 0) {
		kst.ks_nobj[aid] = 0;
		kst.ks_nsleep[aid] = 0;
#ifndef MUT_REAP_KEEP_CAPS
		/* every cap into the dead arena is stale (the epoch moved) and can never resolve again: give the
		 * slots back, or a create/kill loop fills the table (found by the SMP stress test) */
		for (unsigned i = 0; i < MAX_CAPS; i++)
			if (kst.ks_cap[i].kc_id != 0 && kst.ks_cap[i].kc_h.h_arena == aid)
				kst.ks_cap[i].kc_id = 0;
#endif
	}
}
