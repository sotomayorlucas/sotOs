/*
 * kassert.h -- assertions for Ring 0.
 *
 * KASSERT is never compiled out: in a production build a failed assertion is a panic, not a
 * nop (roadmap section 1).  The hosted build (tests, fuzzing, CBMC) routes panic() to abort().
 */
#ifndef SOTK_KASSERT_H
#define SOTK_KASSERT_H

/*@ assigns \nothing; ensures \false; */
void	panic(const char *, ...) __attribute__((noreturn, format(printf, 1, 2)));

#define KASSERT(e)							\
	do {								\
		if (__builtin_expect(!(e), 0))				\
			panic("kassert failed: %s (%s:%d)",		\
			    #e, __FILE__, __LINE__);			\
	} while (0)

#endif /* SOTK_KASSERT_H */
