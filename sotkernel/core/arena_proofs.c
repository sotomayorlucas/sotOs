/*
 * arena_proofs.c -- the theorems about arena.c, stated as C functions that Frama-C/WP must verify.  Not linked
 * into the kernel (tools/prove_l2.sh runs them).  Each function COMPOSES the real operations, so what is proved
 * is a property of the code that runs, not of a model of it.
 */
#include "arena.h"

/*@ predicate names_arena(struct cap *c, integer i) = (integer)(c->c_ref / 281474976710656) == i; */

/*
 * THEOREM 1 (I5, kill): once an arena is killed, no capability into it resolves -- including one whose epoch is
 * still the arena's current one.
 */
/*@ requires 0 <= i < ARENA_MAX && \valid(&arena_tab[i]) && arena_inv(&arena_tab[i]);
    requires \valid_read(&arena_tab[0 .. ARENA_MAX - 1]);
    requires arena_tab[i].a_state == A_LIVE;
    requires \valid_read(c) && \separated(c, &arena_tab[0 .. ARENA_MAX - 1]);
    requires names_arena(c, i) && c->c_epoch == arena_tab[i].a_epoch;	// a perfectly good capability
    assigns arena_tab[i].a_epoch, arena_tab[i].a_state, arena_tab[i].a_acks;
    ensures !cap_ok(c);
*/
void
theorem_kill_invalidates(struct cap *c, unsigned i)
{
	arena_kill(&arena_tab[i]);
}

/*
 * THEOREM 2 (no resurrection): after kill, reap and reuse -- the whole life cycle of an arena, in whichever way
 * the reap and the reuse turn out -- a capability from the old life still does not resolve.  This is the property
 * the first arena_init violated by restarting the epoch.
 */
/*@ requires 0 <= i < ARENA_MAX && \valid(&arena_tab[i]) && arena_inv(&arena_tab[i]);
    requires \valid_read(&arena_tab[0 .. ARENA_MAX - 1]);
    requires arena_tab[i].a_state == A_LIVE;
    requires \valid_read(c) && \separated(c, &arena_tab[0 .. ARENA_MAX - 1]);
    requires names_arena(c, i) && c->c_epoch == arena_tab[i].a_epoch;
    assigns arena_tab[i].a_epoch, arena_tab[i].a_state, arena_tab[i].a_acks, arena_tab[i].a_mark,
            arena_tab[i].a_cpus;
    ensures !cap_ok(c);
*/
void
theorem_no_resurrection(struct cap *c, unsigned i)
{
	arena_kill(&arena_tab[i]);
	if (arena_reap(&arena_tab[i]) == 0)
		(void)arena_reuse(&arena_tab[i]);
}

/*
 * THEOREM 3 (the watermark never hands the same byte out twice): two consecutive successful retypes return
 * disjoint ranges, the second entirely after the first.
 */
/*@ requires \valid(a) && \valid(o1) && \valid(o2) && \separated(a, o1, o2) && arena_inv(a);
    assigns a->a_mark, *o1, *o2;
    ensures arena_inv(a);
    ensures \result == 0 ==> *o1 + s1 <= *o2 && *o2 + s2 <= a->a_end;
*/
int
theorem_no_overlap(struct arena *a, uint64_t s1, uint64_t s2, uint64_t al, uint64_t *o1, uint64_t *o2)
{
	if (arena_retype(a, s1, al, o1) != 0)
		return -1;
	if (arena_retype(a, s2, al, o2) != 0)
		return -1;
	return 0;
}

/*
 * THEOREM 4 (reap needs every ack): a DYING arena becomes FREE only if the acknowledged set equals the frozen set.
 * (Contract of arena_reap, restated as a caller sees it.)
 */
/*@ requires \valid(a) && arena_inv(a) && a->a_state == A_DYING;
    assigns a->a_mark, a->a_state;
    ensures a->a_state == A_FREE ==> \old(a->a_acks) == a->a_cpus;
*/
void
theorem_no_reap_without_acks(struct arena *a)
{
	(void)arena_reap(a);
}
