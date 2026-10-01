/*
 * cbmc_delete.c -- L1, directed: what k_delete does to the capability tree (the case the inductive step in cbmc_step.c
 * cannot reach: a defect that reparents wrongly needs a parent, a victim and a child, so three capabilities, and the
 * symbolic step at MAX_CAPS = 4 did not finish in 25 minutes).
 *
 * The state is NOT symbolic: a root A with a child B with a child C is built through the real operations; the only
 * nondeterminism is WHICH of the three is deleted.  Bounded in the shape (a chain of three, one spare slot), not an
 * inductive proof: it says what delete does on this tree, for every choice of victim.  Together with cbmc_step OP=12
 * (which proves the lists stay well formed, at 2 capabilities) it covers the reparenting that mutant MUT_DELETE_ORPHANS breaks.
 */
#include <stddef.h>
#include <stdint.h>

#include "kassert.h"
#include "kern.h"
#include "kstring.h"

uint8_t nondet_u8(void);

void
panic(const char *fmt, ...)
{
	(void)fmt;
	__CPROVER_assert(0, "panic: a KASSERT failed");
	__CPROVER_assume(0);
}

int
main(void)
{
	int64_t aid, a, b, c;
	uint8_t pick = nondet_u8() % 3;

	k_init(1);
	aid = k_arena_create(1);
	__CPROVER_assume(aid >= 0);
	a = k_retype((uint32_t)aid, 1, 1);
	__CPROVER_assume(a > 0);
	b = k_derive((uint64_t)a, 0xFF);
	__CPROVER_assume(b > 0);
	c = k_derive((uint64_t)b, 0xFF);
	__CPROVER_assume(c > 0);
	__CPROVER_assert(k_cap((uint64_t)b)->kc_parent == (uint64_t)a && k_cap((uint64_t)c)->kc_parent == (uint64_t)b, "setup: a chain A > B > C");

	if (pick == 0) {					/* the root: B becomes a root, C stays under B */
		k_delete((uint64_t)a);
		__CPROVER_assert(k_cap((uint64_t)a) == NULL && k_cap((uint64_t)b) != NULL && k_cap((uint64_t)c) != NULL, "delete A removes only A");
		__CPROVER_assert(k_cap((uint64_t)b)->kc_parent == 0, "delete A: B becomes a root");
		__CPROVER_assert(k_cap((uint64_t)c)->kc_parent == (uint64_t)b, "delete A: C is still B's child");
		k_revoke((uint64_t)b);
		__CPROVER_assert(k_cap((uint64_t)b) != NULL && k_cap((uint64_t)c) == NULL, "delete A: revoke B still reaches C");
	} else if (pick == 1) {				/* the middle one: C moves up to A */
		k_delete((uint64_t)b);
		__CPROVER_assert(k_cap((uint64_t)b) == NULL && k_cap((uint64_t)a) != NULL && k_cap((uint64_t)c) != NULL, "delete B removes only B");
		__CPROVER_assert(k_cap((uint64_t)c)->kc_parent == (uint64_t)a, "delete B: C becomes A's child");
		k_revoke((uint64_t)a);
		__CPROVER_assert(k_cap((uint64_t)a) != NULL && k_cap((uint64_t)c) == NULL, "delete B: revoke A still reaches C");
	} else {						/* a leaf: nothing moves */
		k_delete((uint64_t)c);
		__CPROVER_assert(k_cap((uint64_t)c) == NULL && k_cap((uint64_t)a) != NULL && k_cap((uint64_t)b) != NULL, "delete C removes only C");
		__CPROVER_assert(k_cap((uint64_t)b)->kc_parent == (uint64_t)a, "delete C: B is still A's child");
	}
	return 0;
}
