/*
 * cbmc_harness.c -- L1 bounded model checking of kern.c (roadmap F2).
 *
 * The state starts from k_init() and evolves by a SYMBOLIC sequence of DEPTH operations chosen and
 * parameterised by the model checker (all interleavings up to the bound, including invalid
 * arguments).  After every operation the invariants of spec/arena_spec.py are asserted.  This is a
 * bounded proof: it says "no violation with tables of size N and DEPTH operations", NOT "for all
 * states".  Compile-time table sizes are shrunk with -D (see tools/run_cbmc.sh).
 */
#include <stddef.h>
#include <stdint.h>

#include "kassert.h"
#include "kern.h"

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

#ifndef DEPTH
#define DEPTH 5
#endif

static unsigned
live_caps(void)
{
	unsigned n = 0;

	for (unsigned i = 0; i < MAX_CAPS; i++)
		n += kst.ks_cap[i].kc_id != 0;
	return n;
}

static void
check_inv(void)
{
	for (uint32_t id = 1; id <= kst.ks_narena; id++) {
		const struct arena *a = &arena_tab[id];

		__CPROVER_assert(a->a_base <= a->a_mark && a->a_mark <= a->a_end, "I1");
		for (unsigned i = 0; i < kst.ks_nobj[id]; i++) {
			const struct kobj *o = &kst.ks_obj[id][i];

			__CPROVER_assert(o->k_type > T_NONE && o->k_type < T_MAX, "I2 header");
			__CPROVER_assert(a->a_state == A_FREE || (a->a_base <= o->k_off && o->k_off + o->k_size <= a->a_mark),
			    "I2 object inside [base,mark)");
			for (unsigned j = i + 1; j < kst.ks_nobj[id]; j++) {
				const struct kobj *p = &kst.ks_obj[id][j];

				__CPROVER_assert(o->k_off + o->k_size <= p->k_off || p->k_off + p->k_size <= o->k_off,
				    "I2 objects do not overlap");
			}
			if (o->k_fresh)
				for (uint64_t pg = o->k_off / PAGE; pg < (o->k_off + o->k_size) / PAGE; pg++)
					__CPROVER_assert(kst.ks_page[pg] == 'Z', "Z fresh object has clean pages");
		}
		for (unsigned i = 0; i < kst.ks_nsleep[id]; i++)
			__CPROVER_assert(kst.ks_sleep[id][i].h_arena == id, "I4 no sleeper crosses arenas");
		if (a->a_state == A_FREE)
			__CPROVER_assert(a->a_acks == a->a_cpus, "I6 FREE only when every frozen CPU acked");
	}
	for (unsigned i = 0; i < MAX_CAPS; i++) {
		const struct kcap *c = &kst.ks_cap[i];

		if (c->kc_id == 0)
			continue;
		if (c->kc_h.h_arena != 0 && c->kc_h.h_arena <= kst.ks_narena) {
			const struct arena *a = &arena_tab[c->kc_h.h_arena];

			if (a->a_state != A_LIVE)
				__CPROVER_assert(k_lookup(c->kc_id) == NULL, "I5 a cap into a non-LIVE arena does not resolve");
			if (a->a_state == A_DYING)
				__CPROVER_assert(c->kc_h.h_epoch != a->a_epoch, "I5 DYING arena has a newer epoch");
		}
		if (c->kc_parent != 0) {
			int found = 0;

			for (unsigned j = 0; j < MAX_CAPS; j++)
				if (kst.ks_cap[j].kc_id == c->kc_parent) {
					found = 1;
					__CPROVER_assert((c->kc_rights & ~kst.ks_cap[j].kc_rights) == 0, "cdt rights <= parent");
				}
			__CPROVER_assert(found, "cdt no orphan: the parent of a live cap is live");
		}
	}
	__CPROVER_assert(live_caps() <= MAX_CAPS, "caps table bounded");
}

int
main(void)
{
	k_init(2);
	for (unsigned step = 0; step < DEPTH; step++) {
		unsigned op = nondet_u8() % 12;
		uint32_t a = nondet_u32(), b = nondet_u32();
		uint8_t small = nondet_u8();
		struct handle h;

		/* arguments range over valid AND invalid values: 0, in-range, one past, far out */
		__CPROVER_assume(a <= kst.ks_nextcid + ARENA_MAX + 1);
		__CPROVER_assume(b <= kst.ks_nextcid + ARENA_MAX + 1);
		switch (op) {
		case 0:  (void)k_arena_create(small % 4); break;
		case 1:  (void)k_retype(a, small % (T_MAX + 1), (small >> 4) % 4); break;
		case 2:  (void)k_derive(a, small); break;
		case 3:  k_revoke(a); break;
		case 4:  k_touch(a); break;
		case 5:  k_sleep_on(a, b); break;
		case 6:  k_wake_all(a); break;
		case 7:  k_enter_kernel(small % 3, a); break;
		case 8:  (void)k_schedule(&h); break;
		case 9:  k_arena_kill(a); break;
		case 10: k_ipi_handler(small % 3); break;
		default: k_arena_reap(a); break;
		}
		check_inv();
	}
	return 0;
}
