/*
 * arena.c -- see arena.h.  Hosted-buildable: no libc beyond what the test provides.
 */
#include <stdint.h>

#include "arena.h"
#include "kassert.h"
#include "overflow.h"

/* WP reasons about sequential code: an atomic access is a plain access there (the ordering is not what is proved). */
#ifdef __FRAMAC__
#define A_LOAD(p)	(*(p))
#define A_OR(p, v)	(*(p) |= (v))
#else
#define A_LOAD(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define A_OR(p, v)	((void)__atomic_or_fetch((p), (v), __ATOMIC_RELEASE))
#endif

struct arena arena_tab[ARENA_MAX];

/*@ requires \valid(a);
    requires a->a_epoch == 0;		// a virgin slot.  init NEVER runs on an arena that has lived: its epoch
					// would restart at 1 and every stale cap of epoch 1 would come back to life
    assigns *a;
    behavior ok:
      assumes size != 0 && (integer)base + (integer)size <= 18446744073709551615;
      ensures \result == 0;
      ensures a->a_base == base && a->a_mark == base && a->a_end == base + size;
      ensures a->a_cpus == 0 && a->a_acks == 0 && a->a_epoch == 1 && a->a_state == A_LIVE;
      ensures arena_inv(a);
    behavior refused:
      assumes !(size != 0 && (integer)base + (integer)size <= 18446744073709551615);
      assigns \nothing;
      ensures \result == -1;
    complete behaviors; disjoint behaviors;
*/
int
arena_init(struct arena *a, uint64_t base, uint64_t size)
{
	uint64_t end;

	if (size == 0 || ck_add(base, size, &end))
		return -1;
	a->a_base = base;
	a->a_mark = base;
	a->a_end = end;
	a->a_cpus = 0;
	a->a_acks = 0;
	a->a_epoch = 1;
	a->a_state = A_LIVE;
	return 0;
}

/*@ requires \valid(a) && \valid(off) && \separated(a, off);
    requires arena_inv(a);
    assigns a->a_mark, *off;
    ensures arena_inv(a);						// I1 survives every outcome
    ensures a->a_base == \old(a->a_base) && a->a_end == \old(a->a_end);
    ensures a->a_epoch == \old(a->a_epoch) && a->a_state == \old(a->a_state) && a->a_cpus == \old(a->a_cpus);
    ensures \result == 0 ==> a->a_state == A_LIVE && size > 0
        && *off >= \old(a->a_mark) && (\exists integer k; *off == k * align)		// aligned
        && a->a_mark == *off + size && a->a_mark <= a->a_end	// a new object lies inside [old mark, end)
        && a->a_mark > \old(a->a_mark);				// ...and the watermark moved: nothing is handed out twice
    ensures \result != 0 ==> a->a_mark == \old(a->a_mark);
*/
int
arena_retype(struct arena *a, uint64_t size, uint64_t align, uint64_t *off)
{
	uint64_t start, end;

	KASSERT(a->a_base <= a->a_mark && a->a_mark <= a->a_end);
	if (a->a_state != A_LIVE || size == 0)
		return -1;
	if (ck_align_up(a->a_mark, align, &start) || ck_add(start, size, &end))
		return -1;
	if (end > a->a_end)
		return -1;
	a->a_mark = end;
	*off = start;
	return 0;
}

/* Mark that `cpu` may now hold stale translations for this arena. */
/*@ requires \valid(a) && cpu < 64 && arena_inv(a);
    assigns a->a_cpus;
    ensures arena_inv(a) && a->a_epoch == \old(a->a_epoch) && a->a_state == \old(a->a_state);
    ensures a->a_state == A_LIVE ==> a->a_cpus == (\old(a->a_cpus) | (1ULL << cpu));
    ensures a->a_state != A_LIVE ==> a->a_cpus == \old(a->a_cpus);
*/
void
arena_enter(struct arena *a, unsigned cpu)
{
	KASSERT(cpu < 64);
	if (a->a_state == A_LIVE)
		a->a_cpus |= 1ULL << cpu;
}

/*
 * Runs under the BKL.  Bumps the epoch (every cap into the arena dies at once), freezes the CPU
 * set and returns.  The caller then posts the per-CPU mailboxes; nothing here waits for an ack.
 */
/*@ requires \valid(a) && arena_inv(a) && a->a_state == A_LIVE;
    assigns a->a_epoch, a->a_state, a->a_acks;
    ensures arena_inv(a);
    ensures a->a_state == A_DYING && a->a_acks == 0;
    ensures a->a_epoch >= \old(a->a_epoch);				// the epoch never goes backwards
    ensures \old(a->a_epoch) != 18446744073709551615 ==> a->a_epoch == \old(a->a_epoch) + 1;
*/
void
arena_kill(struct arena *a)
{
	KASSERT(a->a_state == A_LIVE);
	if (a->a_epoch != EPOCH_MAX)
		a->a_epoch++;		/* at EPOCH_MAX the arena is retired instead, see arena_reuse() */
	a->a_state = A_DYING;
	a->a_acks = 0;
}

/* Called from the IPI handler or the kernel-exit path: no BKL, per-CPU state and one atomic. */
/*@ requires \valid(a) && cpu < 64;
    assigns a->a_acks;
    ensures a->a_acks == (\old(a->a_acks) | (1ULL << cpu));
*/
void
arena_ack(struct arena *a, unsigned cpu)
{
	KASSERT(cpu < 64);
	A_OR(&a->a_acks, 1ULL << cpu);
}

/*@ requires \valid(a) && arena_inv(a) && a->a_state == A_DYING;
    assigns a->a_mark, a->a_state;
    ensures arena_inv(a) && a->a_epoch == \old(a->a_epoch);
    ensures \result == 0 ==> a->a_state == A_FREE && a->a_mark == a->a_base && \old(a->a_acks) == a->a_cpus;
    ensures \result != 0 ==> a->a_state == A_DYING && \old(a->a_acks) != a->a_cpus;	// no reap without every ack
*/
int
arena_reap(struct arena *a)
{
	KASSERT(a->a_state == A_DYING);
	if (A_LOAD(&a->a_acks) != a->a_cpus)
		return -1;
	a->a_mark = a->a_base;		/* zero-on-retype: memory is not scrubbed here */
	a->a_state = A_FREE;
	return 0;
}

/*
 * A FREE arena of the right size starts a new life.  The epoch is NOT reset: a cap from the previous
 * life carries an older epoch and must keep failing cap_valid().  (Resetting it in arena_init()
 * would resurrect every stale cap whose epoch happens to be 1.)
 */
/*@ requires \valid(a) && arena_inv(a) && a->a_state == A_FREE;
    assigns a->a_mark, a->a_cpus, a->a_acks, a->a_state;
    ensures arena_inv(a) && a->a_epoch == \old(a->a_epoch);			// the epoch is untouched
    behavior retired:
      assumes a->a_epoch == 18446744073709551615;
      assigns \nothing;
      ensures \result == -1 && a->a_state == A_FREE;				// a retired arena is never revived
    behavior fresh:
      assumes a->a_epoch != 18446744073709551615;
      ensures \result == 0 && a->a_state == A_LIVE && a->a_mark == a->a_base && a->a_cpus == 0 && a->a_acks == 0;
    complete behaviors; disjoint behaviors;
*/
int
arena_reuse(struct arena *a)
{
	KASSERT(a->a_state == A_FREE);
	if (a->a_epoch == EPOCH_MAX)
		return -1;		/* retired: a new life on this epoch would revive the old caps */
	a->a_mark = a->a_base;
	a->a_cpus = 0;
	a->a_acks = 0;
	a->a_state = A_LIVE;
	return 0;
}

/*@ requires \valid_read(c);
    requires \valid_read(&arena_tab[0 .. ARENA_MAX - 1]);
    assigns \nothing;
    ensures \result != 0 <==> cap_ok(c);								// I5, exactly
*/
int
cap_valid(const struct cap *c)
{
	unsigned id = CAP_ARENA(c);

	if (id >= ARENA_MAX)
		return 0;
	return arena_tab[id].a_state == A_LIVE && arena_tab[id].a_epoch == c->c_epoch;
}
