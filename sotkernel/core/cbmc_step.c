/*
 * cbmc_step.c -- L1 inductive step for kern.c (roadmap F2).
 *
 * For each operation OP: start from a SYMBOLIC state that satisfies the well-formedness invariant
 * wf(), run the operation once with fully symbolic arguments (valid and invalid), and assert that
 * wf() still holds.  Together with "k_init() establishes wf()" (OP=99) this is an induction over
 * the operation sequence: the invariant holds in every reachable state, at ANY depth, for tables of
 * the size given by -D.  It is a bounded proof only in the table sizes, not in the number of steps.
 *
 * wf() contains the spec's invariants I1, I2, I4, I5, I6, Z, cdt plus the strengthening a state must
 * satisfy for the invariant to be inductive (counters in range, arenas disjoint, mailbox entries only
 * for DYING arenas, ...).  Each strengthening is documented where it is asserted.
 */
#include <stddef.h>
#include <stdint.h>

#include "kassert.h"
#include "kern.h"
#include "kstring.h"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);

void
panic(const char *fmt, ...)
{
	(void)fmt;
	__CPROVER_assert(0, "panic: a KASSERT failed");
	__CPROVER_assume(0);
}

#ifndef PART
#define PART 0
#endif
/* Property groups: the post-state is checked one group per solver run (PART=1..4, 0 = all) so each
 * SAT call is small and the runs can go in parallel.  The pre-state ASSUMES the whole invariant. */
#define G_ARENA	1
#define G_OBJ	2
#define G_QUEUE	3
#define G_CAP	4

#define REQG(grp, cond, msg)						\
	do {								\
		if (assume)						\
			__CPROVER_assume(cond);				\
		else if (PART == 0 || PART == (grp))			\
			__CPROVER_assert(cond, msg);			\
	} while (0)
#define REQ(cond, msg)	REQG(cur_grp, cond, msg)

static int
add_ok(uint64_t x, uint64_t y, uint64_t *r)
{
	return !__builtin_add_overflow(x, y, r);
}

static int cur_grp = G_ARENA;
static char start[MEM_PAGES], seen[MAX_CAPS];

/* assume != 0: constrain the state to satisfy wf();  assume == 0: assert that it does. */
static void
wf(int assume)
{
	cur_grp = G_ARENA;
	REQ(kst.ks_ncpu >= 1 && kst.ks_ncpu <= MAX_CPU, "ncpu in range");
	REQ(kst.ks_narena < ARENA_MAX, "arena count in range");
	REQ(kst.ks_nextfree <= MEM_PAGES, "untyped watermark in range");
	REQ(kst.ks_nrunq <= MAX_RUNQ, "runq count");
	for (unsigned p = 0; p < MEM_PAGES; p++)
		REQ(kst.ks_page[p] == 'D' || kst.ks_page[p] == 'Z', "page state is D or Z");

	memset(start, 0, sizeof(start));
	for (uint32_t id = 1; id <= kst.ks_narena; id++) {
		const struct arena *a = &arena_tab[id];

		cur_grp = G_ARENA;
		REQ(a->a_state <= A_FREE, "arena state is an enum value");
		REQ(a->a_base % PAGE == 0 && a->a_end % PAGE == 0 && a->a_mark % PAGE == 0, "arena page aligned");
		REQ(a->a_base < a->a_end && a->a_end <= kst.ks_nextfree * PAGE, "arena inside the untyped range");
		REQ(a->a_base <= a->a_mark && a->a_mark <= a->a_end, "I1");
		REQ(a->a_epoch >= 1, "epoch starts at 1");
		REQ(a->a_cpus < (1ULL << kst.ks_ncpu), "cpus within ncpu");
		REQ((a->a_acks & ~a->a_cpus) == 0, "acks are a subset of the frozen cpus");
		REQ(kst.ks_nsleep[id] <= MAX_SLEEP && kst.ks_acap[id] <= MAX_CAPS, "per-arena counters");
		if (a->a_state == A_LIVE)
			REQ(a->a_acks == 0, "LIVE arena has no acks");
		if (a->a_state == A_FREE) {
			REQ(kst.ks_nsleep[id] == 0 && kst.ks_acap[id] == 0, "FREE arena is empty");
			REQ(a->a_mark == a->a_base, "FREE arena watermark reset");
			REQ(a->a_acks == a->a_cpus, "I6 FREE only when every frozen CPU acked");
		}
		for (uint32_t j = id + 1; j <= kst.ks_narena; j++)		/* untyped memory is not shared */
			REQ(a->a_end <= arena_tab[j].a_base || arena_tab[j].a_end <= a->a_base, "arenas are disjoint");

		cur_grp = G_OBJ;
		/* The objects of an arena are a partition of [base, mark) into runs that each START at a page whose ks_pobj entry
		 * says so (retype is a bump allocator).  Walk them; remember which pages start one. */
		if (assume || PART == 0 || PART == G_OBJ) {
			uint64_t pos = a->a_base;
			unsigned steps;

			for (steps = 0; steps <= MEM_PAGES && pos < a->a_mark; steps++) {
				const struct kobj *o;
				uint64_t oend;

				REQ(pos / PAGE < MEM_PAGES, "object page in range");
				if (pos / PAGE >= MEM_PAGES)
					break;
				o = &kst.ks_pobj[pos / PAGE];
				start[pos / PAGE] = 1;
				REQ(o->k_type > T_NONE && o->k_type < T_MAX, "I2 header: an object starts at every step of the walk");
				REQ(o->k_off == pos, "the object knows its own offset");
				REQ(o->k_size > 0 && o->k_size % PAGE == 0, "object page aligned");
				REQ(add_ok(o->k_off, o->k_size, &oend), "object end does not overflow");
				REQ(oend <= a->a_mark, "I2 inside [base,mark)");
				REQ(o->k_fresh <= 1, "fresh is a flag");
				if (o->k_fresh && oend <= a->a_mark)
					for (uint64_t pg = o->k_off / PAGE; pg < oend / PAGE && pg < MEM_PAGES; pg++)
						REQ(kst.ks_page[pg] == 'Z', "Z fresh object has clean pages");
				if (o->k_blocked.h_arena != 0)
					REQ(o->k_type == T_TCB && o->k_blocked.h_arena <= kst.ks_narena, "blocked_on is a tcb's handle");
				if (!(o->k_size > 0 && oend > pos))
					break;
				pos = oend;
			}
			REQ(pos >= a->a_mark, "I2 the objects cover [base,mark) exactly (no gap, no overlap)");
		}
		cur_grp = G_QUEUE;
		for (unsigned i = 0; (assume || PART == 0 || PART == G_QUEUE) && i < kst.ks_nsleep[id]; i++) {
			const struct handle *h = &kst.ks_sleep[id][i];

			REQ(h->h_arena == id, "I4 no sleeper queue holds another arena's thread");
			REQ(h->h_epoch <= a->a_epoch, "sleeper epoch <= arena epoch");
		}
	}
	cur_grp = G_OBJ;
	for (unsigned p = 0; (assume || PART == 0 || PART == G_OBJ) && p < MEM_PAGES; p++)
		REQ(start[p] || kst.ks_pobj[p].k_type == T_NONE, "no object header outside the walked objects");
	cur_grp = G_QUEUE;
	for (unsigned i = 0; (assume || PART == 0 || PART == G_QUEUE) && i < kst.ks_nrunq; i++) {
		const struct handle *h = &kst.ks_runq[i];

		REQ(h->h_arena >= 1 && h->h_arena <= kst.ks_narena, "runq handle names an arena");
		REQ(h->h_epoch <= arena_tab[h->h_arena].a_epoch, "runq epoch <= arena epoch");
	}
	for (unsigned c = 0; (assume || PART == 0 || PART == G_QUEUE) && c < kst.ks_ncpu; c++) {
		REQ(kst.ks_nmbox[c] <= MAX_MBOX, "mailbox count");
		for (unsigned i = 0; i < kst.ks_nmbox[c]; i++) {
			uint32_t aid = kst.ks_mbox[c][i];

			REQ(aid >= 1 && aid <= kst.ks_narena, "mailbox names an arena");
			/* posted by kill for a frozen CPU that has not acked yet, and only then */
			REQ(arena_tab[aid].a_state == A_DYING, "mailbox entry only for a DYING arena");
			REQ((arena_tab[aid].a_cpus >> c) & 1, "mailbox entry only for a frozen CPU");
			REQ(!((arena_tab[aid].a_acks >> c) & 1), "mailbox entry only before the ack");
		}
	}
	cur_grp = G_CAP;
	REQ(kst.ks_capfree <= MAX_CAPS && kst.ks_nextcid >= 1, "free list head in range");
	/* the free list: exactly the slots whose id is 0, each once, ending in 0 */
	memset(seen, 0, sizeof(seen));
	if (assume || PART == 0 || PART == G_CAP) {
		unsigned steps;
		uint32_t k = kst.ks_capfree;

		for (steps = 0; steps <= MAX_CAPS && k != 0; steps++) {
			REQ(k <= MAX_CAPS, "free list link in range");
			if (k > MAX_CAPS)
				break;
			REQ(kst.ks_cap[k - 1].kc_id == 0, "free list holds only free slots");
			REQ(!seen[k - 1], "free list has no cycle");
			if (seen[k - 1])
				break;
			seen[k - 1] = 1;
			k = kst.ks_cap[k - 1].kc_next;
		}
		REQ(k == 0, "free list ends");
		for (unsigned i = 0; i < MAX_CAPS; i++)
			REQ(kst.ks_cap[i].kc_id != 0 || seen[i], "every free slot is on the free list (no slot leaks)");
	}
	for (unsigned i = 0; (assume || PART == 0 || PART == G_CAP) && i < MAX_CAPS; i++) {
		const struct kcap *c = &kst.ks_cap[i];
		const struct arena *a;

		if (c->kc_id == 0)
			continue;
		REQ(CAP_IDX(c->kc_id) == i, "a capability id carries its slot index");
		REQ((c->kc_id >> CAP_BITS) >= 1 && (c->kc_id >> CAP_BITS) < kst.ks_nextcid, "cap id sequence below the counter");
		REQ(c->kc_rights <= 7, "rights fit in 3 bits");
		REQ(c->kc_h.h_arena >= 1 && c->kc_h.h_arena <= kst.ks_narena, "cap names an arena (I3: a handle, not a pointer)");
		if (c->kc_h.h_arena < 1 || c->kc_h.h_arena > kst.ks_narena)
			continue;
		a = &arena_tab[c->kc_h.h_arena];
		REQ(c->kc_h.h_off % PAGE == 0, "cap offset aligned");
		REQ(c->kc_h.h_epoch >= 1 && c->kc_h.h_epoch <= a->a_epoch, "cap epoch <= arena epoch");
		if (a->a_state != A_LIVE && a->a_epoch != EPOCH_MAX)
			REQ(c->kc_h.h_epoch < a->a_epoch, "I5 a dead arena's epoch is newer than every cap into it");
		REQ(a->a_state != A_FREE, "zero-leak: no cap slot is held by a FREE arena");
		if (a->a_state == A_LIVE && c->kc_h.h_epoch == a->a_epoch) {
			REQ(c->kc_h.h_off / PAGE < MEM_PAGES, "cap offset in range");
			if (c->kc_h.h_off / PAGE < MEM_PAGES)
				REQ(kst.ks_pobj[c->kc_h.h_off / PAGE].k_type != T_NONE && kst.ks_pobj[c->kc_h.h_off / PAGE].k_off == c->kc_h.h_off,
				    "a current cap names an existing object");
		}
		/* the arena chain: this capability is on it, and every element agrees */
		{
			unsigned steps, hit = 0;
			uint32_t k = kst.ks_acap[c->kc_h.h_arena], prev = 0;

			for (steps = 0; steps <= MAX_CAPS && k != 0; steps++) {
				const struct kcap *e;

				REQ(k <= MAX_CAPS, "chain link in range");
				if (k > MAX_CAPS)
					break;
				e = &kst.ks_cap[k - 1];
				REQ(e->kc_id != 0 && e->kc_h.h_arena == c->kc_h.h_arena, "chain holds live caps of this arena");
				REQ(e->kc_aprev == prev, "chain is doubly linked");
				hit |= k == i + 1;
				prev = k;
				k = e->kc_anext;
			}
			REQ(k == 0, "chain ends");
			REQ(hit, "every live cap is on its arena's chain");
		}
		if (c->kc_parent != 0) {
			const struct kcap *p = k_cap(c->kc_parent);

			REQ(p != NULL, "cdt no orphan: the parent of a live cap is live");
			if (p != NULL) {
				unsigned steps, hit = 0;
				uint32_t k = p->kc_child;

				REQ(c->kc_parent < c->kc_id, "cdt parents are older");
				REQ((c->kc_rights & ~p->kc_rights) == 0, "cdt rights <= parent");
				REQ(p->kc_h.h_arena == c->kc_h.h_arena && p->kc_h.h_off == c->kc_h.h_off &&
				    p->kc_h.h_epoch == c->kc_h.h_epoch, "a derived cap names its parent's object");
				for (steps = 0; steps <= MAX_CAPS && k != 0; steps++) {	/* it is on its parent's child list */
					REQ(k <= MAX_CAPS, "child link in range");
					if (k > MAX_CAPS)
						break;
					hit |= k == i + 1;
					k = kst.ks_cap[k - 1].kc_next;
				}
				REQ(hit, "cdt a live cap is on its parent's child list");
			}
		}
		/* its own child list: live children that name it as their parent, doubly linked, no cycle */
		{
			unsigned steps;
			uint32_t k = c->kc_child, prev = 0;

			for (steps = 0; steps <= MAX_CAPS && k != 0; steps++) {
				const struct kcap *e;

				REQ(k <= MAX_CAPS, "child link in range");
				if (k > MAX_CAPS)
					break;
				e = &kst.ks_cap[k - 1];
				REQ(e->kc_id != 0 && e->kc_parent == c->kc_id, "the children of a cap name it as their parent");
				REQ(e->kc_prev == prev, "child list is doubly linked");
				prev = k;
				k = e->kc_next;
			}
			REQ(k == 0, "child list ends");
		}
		if (!assume && (PART == 0 || PART == G_CAP)) {	/* the spec's I5, stated on the lookup itself */
			if (a->a_state != A_LIVE)
				__CPROVER_assert(k_lookup(c->kc_id) == NULL, "I5 a cap into a non-LIVE arena does not resolve");
		}
	}
	/* each arena's chain, from its head: live caps of that arena, doubly linked, ending (also covers a chain no live cap reaches) */
	for (uint32_t id = 1; (assume || PART == 0 || PART == G_CAP) && id <= kst.ks_narena; id++) {
		unsigned steps;
		uint32_t k = kst.ks_acap[id], prev = 0;

		for (steps = 0; steps <= MAX_CAPS && k != 0; steps++) {
			const struct kcap *e;

			REQ(k <= MAX_CAPS, "chain link in range");
			if (k > MAX_CAPS)
				break;
			e = &kst.ks_cap[k - 1];
			REQ(e->kc_id != 0 && e->kc_h.h_arena == id, "chain holds live caps of this arena");
			REQ(e->kc_aprev == prev, "chain is doubly linked");
			prev = k;
			k = e->kc_anext;
		}
		REQ(k == 0, "chain ends");
	}
}

int
main(void)
{
	struct handle h;
	uint32_t aid = nondet_u32();
	uint64_t a = nondet_u64(), b = nondet_u64(), n = nondet_u64(), r = nondet_u64();

#if OP == 99
	k_init(nondet_u32() % (MAX_CPU + 1) ? 1 : 2);		/* any legal ncpu */
	wf(0);
#else
	__CPROVER_havoc_object(&kst);
	__CPROVER_havoc_object(arena_tab);
	wf(1);
#if OP == 0
	(void)k_arena_create(n);
#elif OP == 1
	(void)k_retype(aid, (unsigned)r, n);
#elif OP == 2
	(void)k_derive(a, (unsigned)r);
#elif OP == 3
	k_revoke(a);
	/* Postcondition, not a state invariant: after revoke(cid) nothing is derived from cid.  wf() makes
	 * every parent live and older than its child, so if no DIRECT child remains no descendant can. */
	if (PART == 0 || PART == G_CAP)
		for (unsigned i = 0; i < MAX_CAPS; i++)
			__CPROVER_assert((uint64_t)a == 0 /* 0 = "no parent", not a cap */ || kst.ks_cap[i].kc_id == 0 ||
			    kst.ks_cap[i].kc_parent != (uint64_t)a,
			    "revoke leaves no cap derived from the revoked one");
#elif OP == 4
	k_touch(a);
#elif OP == 5
	k_sleep_on(a, b);
#elif OP == 6
	k_wake_all(aid);
#elif OP == 7
	k_enter_kernel((unsigned)r, aid);
#elif OP == 8
	(void)k_schedule(&h);
#elif OP == 9
	k_arena_kill(aid);
#elif OP == 10
	k_ipi_handler((unsigned)r);
#elif OP == 11
	k_arena_reap(aid);
#elif OP == 12
	{
		/* Postcondition: the capability is gone, and each of its children is now a child of ITS parent (a root if it had
		 * none) -- so a later revoke of an ancestor still reaches them.  wf(0) below checks the lists stay well formed. */
		uint64_t before_parent[MAX_CAPS], before_id[MAX_CAPS], its_parent = 0;
		const struct kcap *victim = k_cap(a);

		for (unsigned i = 0; i < MAX_CAPS; i++) {
			before_parent[i] = kst.ks_cap[i].kc_parent;
			before_id[i] = kst.ks_cap[i].kc_id;
		}
		if (victim != NULL)
			its_parent = victim->kc_parent;
		k_delete(a);
		if (PART == 0 || PART == G_CAP) {
			__CPROVER_assert(k_cap(a) == NULL, "delete removes the capability");
			for (unsigned i = 0; i < MAX_CAPS; i++) {
				if (before_id[i] != 0 && before_id[i] != a)
					__CPROVER_assert(kst.ks_cap[i].kc_id == before_id[i], "delete removes nothing else");
				if (before_id[i] != 0 && before_id[i] != a && before_parent[i] == a && victim != NULL)
					__CPROVER_assert(kst.ks_cap[i].kc_parent == its_parent, "delete: the children move to the parent");
				if (before_id[i] != 0 && before_id[i] != a && before_parent[i] != a)
					__CPROVER_assert(kst.ks_cap[i].kc_parent == before_parent[i], "delete leaves every other parent alone");
			}
		}
	}
#endif
	wf(0);
#endif
	(void)h; (void)b; (void)n; (void)r; (void)a; (void)aid;
	return 0;
}
