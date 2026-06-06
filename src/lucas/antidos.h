#ifndef SOTOS_LUCAS_ANTIDOS_H
#define SOTOS_LUCAS_ANTIDOS_H
#include "state.h"
#include <stdint.h>

/* P2b · fork-bomb soft quota: max cumulative fork/clone ATTEMPTS that succeed.
 * A legit program forking a few children never reaches this; a tight fork loop
 * hits it in this many syscalls. */
#define SOTBOX_FORK_QUOTA  16

/* L0.3 · fidelity tell #4 · before the DoS freeze fires, mimic a real Linux box
 * under RLIMIT_NPROC: fork()/clone() return -EAGAIN for the over-quota attempts
 * in (SOTBOX_FORK_QUOTA, SOTBOX_FORK_HARD], so an attacker observes a believable
 * "Resource temporarily unavailable" / "Cannot allocate memory"-class limit (the
 * real-kernel behavior) instead of an instant SIGKILL tell.  Only when forking
 * CONTINUES past the hard threshold (a determined fork-bomb that ignores EAGAIN)
 * do we freeze+reap as the anti-DoS backstop.  16 EAGAINs is plenty for an
 * attacker to conclude "the box limits processes" without ever escaping
 * containment. */
#define SOTBOX_FORK_HARD   32

/* L0.3 · the over-quota gate.  Increments st->fork_attempts and returns:
 *   <= SOTBOX_FORK_QUOTA : 0  (caller proceeds with the real fork)
 *   (QUOTA, HARD]        : -EAGAIN  (caller returns this verbatim)
 *   > HARD               : the freeze return value (caller returns it verbatim);
 *                          *out_freeze is set to 1 so the caller skips the fork.
 * Returns 1 in *out_handled when the caller MUST return *out_ret without forking. */
int64_t lucas_antidos_fork_gate(lucas_state_t *st, int *out_handled);

/* Freeze + arm-kill the offending cell (Tier-2 + suspend subtree + doom children +
 * trace) and reap the parent via the exit path. Returns the syscall value the fork
 * handler should return (the exit-path return — the cell is terminating). */
int64_t lucas_antidos_freeze(lucas_state_t *st);

#endif
