/*
 * overflow.h -- checked arithmetic for every size or offset derived from untrusted data.
 * Each helper returns 0 on success and -1 on overflow, and writes *r only on success.
 */
#ifndef SOTK_OVERFLOW_H
#define SOTK_OVERFLOW_H

#include <stdint.h>

static inline int
ck_add(uint64_t a, uint64_t b, uint64_t *r)
{
	uint64_t t;

	if (__builtin_add_overflow(a, b, &t))
		return -1;
	*r = t;
	return 0;
}

static inline int
ck_mul(uint64_t a, uint64_t b, uint64_t *r)
{
	uint64_t t;

	if (__builtin_mul_overflow(a, b, &t))
		return -1;
	*r = t;
	return 0;
}

/* Round a up to a multiple of the power of two `al`. */
static inline int
ck_align_up(uint64_t a, uint64_t al, uint64_t *r)
{
	uint64_t t;

	if (al == 0 || (al & (al - 1)) != 0)
		return -1;
	if (ck_add(a, al - 1, &t))
		return -1;
	*r = t & ~(al - 1);
	return 0;
}

#endif /* SOTK_OVERFLOW_H */
