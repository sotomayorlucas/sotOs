/*
 * arena.h -- untyped arenas with an epoch (roadmap F2; invariants I1, I2, I5, I6).
 *
 * An arena is a contiguous region with a watermark.  Objects are carved out of it by retype
 * and nothing is freed one by one: the arena dies as a whole.  arena_kill() only bumps the
 * epoch and publishes; it never waits (rule I6).  arena_reap() completes once every CPU that
 * may hold stale state has acknowledged.
 *
 * Executable spec: sotkernel/spec/arena_spec.py (same operations, same invariants).
 */
#ifndef SOTK_ARENA_H
#define SOTK_ARENA_H

#include <stdint.h>

enum arena_state { A_LIVE = 0, A_DYING = 1, A_FREE = 2 };

struct arena {
	uint64_t	a_base;		/* I1: a_base <= a_mark <= a_end */
	uint64_t	a_mark;		/* watermark: next free byte */
	uint64_t	a_end;
	uint64_t	a_cpus;		/* CPUs frozen at kill (bitmask) */
	uint64_t	a_acks;		/* CPUs that acknowledged the shootdown */
	uint64_t	a_epoch;	/* I5: a cap is valid iff its epoch == this.  64 bits: with 32 a
				 * create/kill loop wraps in about an hour at 10^6/s and every stale
				 * cap of that epoch comes back to life. */
	uint8_t		a_state;	/* enum arena_state */
	uint8_t		a_pad[7];
};
_Static_assert(sizeof(struct arena) == 56, "struct arena layout");
_Static_assert(__builtin_offsetof(struct arena, a_epoch) == 40, "struct arena layout");

/* An arena whose epoch reaches EPOCH_MAX is retired: it can be killed but never reused, because a
 * new life on the same epoch would revalidate the caps of the last one. */
#define EPOCH_MAX	UINT64_MAX

struct cap {
	uint64_t	c_ref;		/* arena:16 | offset:48 -- never a raw pointer (I3) */
	uint64_t	c_epoch;
	uint8_t		c_type;
	uint8_t		c_rights;
	uint16_t	c_flags;
	uint32_t	c_pad;
};
_Static_assert(sizeof(struct cap) == 24, "struct cap layout");

#ifndef ARENA_MAX
#define ARENA_MAX	64
#endif
/* division and remainder by 2^48: the compiler turns them into the shift and the mask, and the prover can reason
 * about them without a bit-vector theory */
#define CAP_SPAN	281474976710656ULL		/* 2^48 */
#define CAP_ARENA(c)	((unsigned)((c)->c_ref / CAP_SPAN))
#define CAP_OFF(c)	((c)->c_ref % CAP_SPAN)

/*@ predicate arena_inv(struct arena *a) =
      a->a_base <= a->a_mark && a->a_mark <= a->a_end && a->a_state <= A_FREE; */

extern struct arena arena_tab[ARENA_MAX];

/*@ predicate cap_ok(struct cap *c) =					// I5: a cap resolves iff ...
      (integer)(c->c_ref / 281474976710656) < ARENA_MAX					// ... it names an arena that exists,
      && arena_tab[c->c_ref / 281474976710656].a_state == A_LIVE				// ... which is live,
      && arena_tab[c->c_ref / 281474976710656].a_epoch == c->c_epoch; */			// ... and is in the epoch the cap has.

/* All return 0 on success or a negative errno-style value; none of them allocates. */
int	arena_init(struct arena *, uint64_t base, uint64_t size);
int	arena_retype(struct arena *, uint64_t size, uint64_t align, uint64_t *off);
void	arena_kill(struct arena *);
void	arena_ack(struct arena *, unsigned cpu);
void	arena_enter(struct arena *, unsigned cpu);
int	arena_reap(struct arena *);		/* 0 = freed, -1 = acks missing, retry */
int	arena_reuse(struct arena *);		/* FREE -> LIVE; keeps the epoch (I5); -1 if retired */
int	cap_valid(const struct cap *);		/* I5 */

#endif /* SOTK_ARENA_H */
