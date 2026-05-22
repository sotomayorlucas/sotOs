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
}
