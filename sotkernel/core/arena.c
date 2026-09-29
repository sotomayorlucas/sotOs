/*
 * arena.c -- see arena.h.  Hosted-buildable: no libc beyond what the test provides.
 */
#include <stdint.h>

#include "arena.h"
#include "kassert.h"
#include "overflow.h"

struct arena arena_tab[ARENA_MAX];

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
void
arena_ack(struct arena *a, unsigned cpu)
{
	KASSERT(cpu < 64);
	__atomic_or_fetch(&a->a_acks, 1ULL << cpu, __ATOMIC_RELEASE);
}

int
arena_reap(struct arena *a)
{
	KASSERT(a->a_state == A_DYING);
	if (__atomic_load_n(&a->a_acks, __ATOMIC_ACQUIRE) != a->a_cpus)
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

int
cap_valid(const struct cap *c)
{
	unsigned id = CAP_ARENA(c);

	if (id >= ARENA_MAX)
		return 0;
	return arena_tab[id].a_state == A_LIVE && arena_tab[id].a_epoch == c->c_epoch;
}
