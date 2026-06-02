#ifndef SOTOS_LUCAS_ANTIDOS_H
#define SOTOS_LUCAS_ANTIDOS_H
#include "state.h"
#include <stdint.h>

/* P2b · fork-bomb quota: max cumulative fork/clone ATTEMPTS (success OR -EAGAIN)
 * before a sotbox is judged a fork-bomb and frozen. A legit program forking a few
 * children never reaches this; a tight fork loop hits it in this many syscalls. */
#define SOTBOX_FORK_QUOTA  16

/* Freeze + arm-kill the offending cell (Tier-2 + suspend subtree + doom children +
 * trace) and reap the parent via the exit path. Returns the syscall value the fork
 * handler should return (the exit-path return — the cell is terminating). */
int64_t lucas_antidos_freeze(lucas_state_t *st);

#endif
