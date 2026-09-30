/*
 * overflow.h -- checked arithmetic for every size or offset derived from untrusted data.
 * Each helper returns 0 on success and -1 on overflow, and writes *r only on success.
 */
#ifndef SOTK_OVERFLOW_H
#define SOTK_OVERFLOW_H

#include <stdint.h>

#ifdef __FRAMAC__
/*@ requires \valid(r);
    assigns *r;
    behavior ok:
      assumes (integer)a + (integer)b <= 18446744073709551615;
      ensures \result == 0 && *r == a + b;
    behavior overflow:
      assumes (integer)a + (integer)b > 18446744073709551615;
      assigns \nothing;
      ensures \result == -1;
    complete behaviors; disjoint behaviors;
*/
static inline int
ck_add(uint64_t a, uint64_t b, uint64_t *r)
{
	if (a > UINT64_MAX - b)
		return -1;
	*r = a + b;
	return 0;
}
#else
static inline int
ck_add(uint64_t a, uint64_t b, uint64_t *r)
{
	uint64_t t;

	if (__builtin_add_overflow(a, b, &t))
		return -1;
	*r = t;
	return 0;
}
#endif

static inline int
ck_mul(uint64_t a, uint64_t b, uint64_t *r)
{
	uint64_t t;

	if (__builtin_mul_overflow(a, b, &t))
		return -1;
	*r = t;
	return 0;
}

/*
 * Round a up to a multiple of the power of two `al`.  Written with division and remainder, not with the usual
 * `t & ~(al - 1)`: the two are the same for a power of two (checked in test_arena.c), the compiler's cost is
 * one division on a path that is not hot, and the prover can reason about this form without bit-vector theory.
 */
/*@ requires \valid(r);
    assigns *r;
    behavior ok:
      assumes al > 0 && (al & (al - 1)) == 0 && (integer)a + (integer)al - 1 <= 18446744073709551615;
      ensures \result == 0 && *r >= a && (\exists integer k; *r == k * al) && *r - a < al;
    behavior refused:
      assumes !(al > 0 && (al & (al - 1)) == 0 && (integer)a + (integer)al - 1 <= 18446744073709551615);
      assigns \nothing;
      ensures \result == -1;
    complete behaviors; disjoint behaviors;
*/
static inline int
ck_align_up(uint64_t a, uint64_t al, uint64_t *r)
{
	uint64_t t;

	if (al == 0 || (al & (al - 1)) != 0)
		return -1;
	if (ck_add(a, al - 1, &t))
		return -1;
	/*@ assert t == (t / al) * al + t % al; */		// the definition of / and %
	/*@ assert 0 <= t % al < al; */
	*r = t - t % al;
	/*@ assert *r == (t / al) * al; */			// so *r is a multiple of al ...
	/*@ assert *r >= a; */					// ... not below a (t % al <= al - 1) ...
	/*@ assert *r - a < al; */				// ... and less than one alignment above it
	return 0;
}

#endif /* SOTK_OVERFLOW_H */
