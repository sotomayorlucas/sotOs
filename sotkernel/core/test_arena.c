/*
 * test_arena.c -- hosted test of arena.c, built with ASan+UBSan.  It mirrors the operations
 * of the executable spec (spec/arena_spec.py); the differential fuzzer that compares both
 * step by step is F2's job, this pins the behaviour F0 already fixes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>

#include "arena.h"
#include "kassert.h"
#include "overflow.h"

void
panic(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	abort();
}

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void
test_overflow(void)
{
	uint64_t r = 0xdead;

	CHECK(ck_add(UINT64_MAX, 1, &r) == -1 && r == 0xdead);	/* *r untouched on failure */
	CHECK(ck_mul(1ULL << 40, 1ULL << 40, &r) == -1);
	CHECK(ck_align_up(UINT64_MAX - 1, 4096, &r) == -1);
	CHECK(ck_align_up(5, 3, &r) == -1);			/* not a power of two */
	CHECK(ck_align_up(4097, 4096, &r) == 0 && r == 8192);
}

static void
test_align_forms(void)
{
	uint64_t x = 88172645463325252ULL;

	/* ck_align_up() is proved with `t - t % al`; the usual spelling is `t & ~(al - 1)`.  For a power of two they
	 * are the same number: check every power of two against values around the edges and pseudo-random ones. */
	for (unsigned sh = 0; sh < 64; sh++) {
		uint64_t al = 1ULL << sh;

		for (unsigned k = 0; k < 4000; k++) {
			uint64_t t, r;

			x ^= x << 13; x ^= x >> 7; x ^= x << 17;
			t = k < 8 ? (uint64_t)k : k < 16 ? UINT64_MAX - (k - 8) : x;
			CHECK(t - t % al == (t & ~(al - 1)));
			if (t <= UINT64_MAX - (al - 1)) {
				CHECK(ck_align_up(t, al, &r) == 0);
				CHECK(r == ((t + al - 1) & ~(al - 1)) && r >= t && r - t < al);
			} else
				CHECK(ck_align_up(t, al, &r) == -1);
		}
	}
}

static void
test_retype(void)
{
	struct arena a;
	uint64_t off;

	CHECK(arena_init(&a, 0x1000, 0x4000) == 0);
	CHECK(arena_retype(&a, 0x1000, 0x1000, &off) == 0 && off == 0x1000);
	CHECK(arena_retype(&a, 0x1000, 0x1000, &off) == 0 && off == 0x2000);	/* no overlap (I2) */
	CHECK(arena_retype(&a, UINT64_MAX, 1, &off) == -1);	/* size overflow, not a wrap */
	CHECK(arena_retype(&a, 0x3000, 1, &off) == -1);		/* past a_end */
	CHECK(a.a_base <= a.a_mark && a.a_mark <= a.a_end);	/* I1 survives the failures */
	CHECK(arena_init(&a, UINT64_MAX - 10, 100) == -1);	/* base+size wraps */
}

static void
test_kill_reap(void)
{
	struct arena *a = &arena_tab[3];
	struct cap c;
	uint64_t off;

	CHECK(arena_init(a, 0x10000, 0x8000) == 0);
	CHECK(arena_retype(a, 0x1000, 0x1000, &off) == 0);
	c.c_ref = ((uint64_t)3 << 48) | off;
	c.c_epoch = a->a_epoch;
	CHECK(cap_valid(&c));

	arena_enter(a, 0);
	arena_enter(a, 5);
	arena_kill(a);
	CHECK(!cap_valid(&c));					/* I5: dead the instant the epoch moved */
	CHECK(arena_reap(a) == -1);				/* nobody acked */
	arena_ack(a, 0);
	CHECK(arena_reap(a) == -1);				/* one ack missing */
	arena_ack(a, 5);
	CHECK(arena_reap(a) == 0 && a->a_state == A_FREE && a->a_mark == a->a_base);
	CHECK(arena_retype(a, 0x1000, 0x1000, &off) == -1);	/* a FREE arena hands out nothing */

	CHECK(arena_reuse(a) == 0);				/* a new life ... */
	CHECK(a->a_state == A_LIVE && a->a_epoch == 2);		/* ... on a later epoch */
	CHECK(!cap_valid(&c));					/* the old cap must NOT come back (I5) */
	CHECK(arena_retype(a, 0x1000, 0x1000, &off) == 0 && off == 0x10000);
}

static void
test_epoch_saturation(void)
{
	struct arena *a = &arena_tab[4];
	struct cap c;
	uint64_t off;

	CHECK(arena_init(a, 0x40000, 0x4000) == 0);
	CHECK(arena_retype(a, 0x1000, 0x1000, &off) == 0);
	a->a_epoch = EPOCH_MAX - 1;			/* 2^64 kills of one arena: reachable only in theory */
	c.c_ref = ((uint64_t)4 << 48) | off; c.c_epoch = a->a_epoch;
	arena_kill(a);					/* -> EPOCH_MAX */
	CHECK(a->a_epoch == EPOCH_MAX && !cap_valid(&c));
	CHECK(arena_reap(a) == 0);
	CHECK(arena_reuse(a) == -1 && a->a_state == A_FREE);	/* retired, not revived */
	a->a_state = A_DYING; a->a_cpus = a->a_acks = 0;
	a->a_epoch = EPOCH_MAX; a->a_state = A_LIVE;
	arena_kill(a);					/* saturates: no wrap to 0 */
	CHECK(a->a_epoch == EPOCH_MAX);
}

int
main(void)
{
	test_overflow();
	test_align_forms();
	test_epoch_saturation();
	test_retype();
	test_kill_reap();
	puts(fails ? "sotkernel core: FAIL" : "sotkernel core: OK");
	return fails != 0;
}
