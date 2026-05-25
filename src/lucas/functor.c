#include <lucas/functor.h>
#include "state.h"
#include <stdio.h>

const lucas_functor_t LUCAS_F_0 = {
    .name      = "F_0",
    .tier      = FUNCTOR_TIER_0,
    .is_ghost  = false,
    .is_shadow = false,
};

const lucas_functor_t LUCAS_F_1 = {
    .name      = "F_1",
    .tier      = FUNCTOR_TIER_1,
    .is_ghost  = true,
    .is_shadow = false,
};

const lucas_functor_t LUCAS_F_2 = {
    .name      = "F_2",
    .tier      = FUNCTOR_TIER_2,
    .is_ghost  = false,
    .is_shadow = true,
};

const lucas_functor_t *lucas_functor_for_tier(int tier) {
    switch (tier) {
        case 0:  return &LUCAS_F_0;
        case 1:  return &LUCAS_F_1;
        case 2:  return &LUCAS_F_2;
        default: return &LUCAS_F_0;
    }
}

void lucas_set_tier(struct lucas_state *st, int tier) {
    if (!st) return;
    const lucas_functor_t *prev = st->functor;
    st->tier    = tier;
    st->functor = lucas_functor_for_tier(tier);
    if (prev != st->functor) {
        printf("[functor] pid=%d transition %s → %s (η^%d→%d)\n",
               st->fake_pid,
               prev ? prev->name : "(null)",
               st->functor->name,
               prev ? (int)prev->tier : -1,
               tier);
    }

    /* TIER1-REVOKE-GATES · do NOT auto-lock already-open writable fds on
     * Tier-1 promotion.  STAR's deception principle requires that the
     * sotBox can't tell its writes are being silenced — silent-success
     * (handlers_fs.c:165-171) preserves the illusion, while -EACCES on
     * a locked fd surfaces the policy change.  Hardening only ADDS deny
     * gates for NEW capability acquisitions (open(O_WRONLY) / socket() /
     * connect()), where -EACCES is semantically correct (the cap was
     * never obtained, not silently nulled).
     *
     * The `ghost_locked` field remains usable by future operator-driven
     * "explicit lock" code paths (e.g., an `xtighten <pid>` command that
     * intentionally surfaces -EACCES to test sotBox response).  Today
     * it's only set by Tier-1 promotion if we ever flip the policy
     * back; left as 0 across all entries by default. */
}
