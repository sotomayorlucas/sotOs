#include <lucas/file_view.h>
#include <lucas/functor.h>
#include <lucas/tier_hold.h>
#include "state.h"
#include <stdio.h>
#include <sottrace/trace.h>

const lucas_functor_t LUCAS_F_0 = {
    .name      = "F_0",
    .tier      = FUNCTOR_TIER_0,
    .writes_silenced  = false,
    .is_isolated = false,
};

const lucas_functor_t LUCAS_F_1 = {
    .name      = "F_1",
    .tier      = FUNCTOR_TIER_1,
    .writes_silenced  = true,
    .is_isolated = false,
};

const lucas_functor_t LUCAS_F_2 = {
    .name      = "F_2",
    .tier      = FUNCTOR_TIER_2,
    .writes_silenced  = false,
    .is_isolated = true,
};

const lucas_functor_t LUCAS_F_0E = {
    .name      = "F_0e",
    .tier      = FUNCTOR_TIER_EGRESS,
    .writes_silenced  = false,
    .is_isolated = false,
    .is_egress = true,
};

const lucas_functor_t *lucas_functor_for_tier(int tier) {
    switch (tier) {
        case 0:  return &LUCAS_F_0;
        case 1:  return &LUCAS_F_1;
        case 2:  return &LUCAS_F_2;
        case FUNCTOR_TIER_EGRESS: return &LUCAS_F_0E;
        default: return &LUCAS_F_0;
    }
}

/* orch/tier_record.c · 0 = procd registro el cambio */
extern int orch_procd_record_tier(struct lucas_state *st, int tier);

int lucas_set_tier(struct lucas_state *st, int tier) {
    if (!st) return -1;
    if (st->trusted && tier > 0) {
        printf("[functor] pid=%d trusted · tier-pin · would promote → %d · suppressed\n",
               st->synthetic_pid, tier);
        return 0;   /* never promote a trusted sotbox */
    }

    /* Ley 4 · primero el registro, donde esta caja y orch no lo pueden reescribir; despues el cambio. */
#ifndef MUT_TIER_FIRST
    if (orch_procd_record_tier(st, tier) != 0) {
        if (lucas_tier_contains(tier) > lucas_tier_contains(st->tier) || st->tier_unrecorded)
            lucas_tier_hold(st, tier);
        else if (!st->tier_held)
            printf("[functor] pid=%d · procd no acuso → %d · sigue en %s\n",
                   st->synthetic_pid, tier, st->functor ? st->functor->name : "(null)");
        return -1;
    }
#endif

    const lucas_functor_t *prev = st->functor;
    if (tier == 1 || tier == 2) lucas_file_view_split(st);   /* antes de la primera respuesta falsa */
    st->tier    = tier;
    st->functor = lucas_functor_for_tier(tier);
    if (prev != st->functor) {
        printf("[functor] pid=%d transition %s → %s (^%d→%d) · procd ranura=%u\n",
               st->synthetic_pid,
               prev ? prev->name : "(null)",
               st->functor->name,
               prev ? (int)prev->tier : -1,
               tier, (unsigned)(st->tier_slot ? st->tier_slot : st->procd_slot));
        /* sottrace · trust-tier transition. Single chokepoint → captures
         * anomaly-driven, auto-T2, and pledge-gate promotions uniformly.
         * (functor identity is redundant with the tier here — F_0↔0, F_1↔1,
         * F_2↔2 — so we record only old→new.) */
        trace_emit_tier(st->slot_index, (uint32_t)st->synthetic_pid,
                        (uint32_t)(prev ? prev->tier : 0),
                        (uint32_t)tier);
    }
#ifdef MUT_TIER_FIRST           /* lo de antes: cambiar, y avisar despues sin mirar */
    (void)orch_procd_record_tier(st, tier);
#endif

    /* TIER1-REVOKE-GATES · un descriptor que ya estaba abierto para escribir sigue sirviendo, y
     * lo que escribe queda en la vista del grupo.  Aca se defendia lo contrario: exito y nada
     * guardado, para no delatar el cambio con un -EACCES.  Medido, era lo que lo delataba (15
     * escrituras aceptadas, las 15 desmentidas por la relectura · ADR 0013, decision 2).  Las
     * puertas de Tier 1 siguen negando solo lo NUEVO: open para escribir, socket, connect.
     *
     * `writes_denied` queda para una orden del operador que quiera mostrar la negativa. */

    lucas_tier_release(st);
    return 0;
}
