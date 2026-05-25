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

    /* TIER1-REVOKE-GATES · on promotion to Tier-1 (ghost), revoke write
     * capability from every open writable fd so already-open handles
     * can't be used to escape the new restriction.  Stdio is preserved
     * so operator-visible output stays intact. */
    if (st->functor && st->functor->is_ghost &&
        (!prev || !prev->is_ghost)) {
        uint32_t locked = 0;
        for (int i = 0; i < LUCAS_MAX_FDS; i++) {
            lucas_fd_t *e = &st->fds[i];
            if (e->kind == LUCAS_FD_INVALID) continue;
            if (e->kind == LUCAS_FD_STDIO || e->is_std) continue;
            if (e->kind == LUCAS_FD_VFS ||
                e->kind == LUCAS_FD_PIPE_WRITE ||
                e->kind == LUCAS_FD_SOCKET) {
                e->ghost_locked = 1;
                st->cap_revoke_count++;
                locked++;
            }
        }
        if (locked > 0) {
            printf("[tier1-revoke] pid=%d · %u writable fds locked (cap_revokes=%u)\n",
                   st->fake_pid, (unsigned int)locked,
                   (unsigned int)st->cap_revoke_count);
        }
    }
}
