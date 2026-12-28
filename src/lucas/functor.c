#include <lucas/file_view.h>
#include <lucas/functor.h>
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

/* procd PR 10 · forward decl · authoritative tier mutation through
 * procd's badged listen EP.  Lives in src/orch/procd_client.c.
 * No-op (returns -1) if the badged EP isn't wired or procd_slot is 0;
 * lucas_set_tier still flips writes_silenced/is_isolated regardless · the demo
 * invariant only depends on those flags. */
extern int orch_procd_set_tier(uint32_t target_slot, uint32_t new_tier);

void lucas_set_tier(struct lucas_state *st, int tier) {
    if (!st) return;
    if (st->trusted && tier > 0) {
        printf("[functor] pid=%d trusted · tier-pin · would promote → %d · suppressed\n",
               st->synthetic_pid, tier);
        return;   /* never promote a trusted sotbox */
    }
    const lucas_functor_t *prev = st->functor;
    if (tier == 1 || tier == 2) lucas_file_view_split(st);   /* antes de la primera respuesta falsa */
    st->tier    = tier;
    st->functor = lucas_functor_for_tier(tier);
    if (prev != st->functor) {
        printf("[functor] pid=%d transition %s → %s (^%d→%d)\n",
               st->synthetic_pid,
               prev ? prev->name : "(null)",
               st->functor->name,
               prev ? (int)prev->tier : -1,
               tier);
        /* sottrace · trust-tier transition. Single chokepoint → captures
         * anomaly-driven, auto-T2, and pledge-gate promotions uniformly.
         * (functor identity is redundant with the tier here — F_0↔0, F_1↔1,
         * F_2↔2 — so we record only old→new.) */
        trace_emit_tier(st->slot_index, (uint32_t)st->synthetic_pid,
                        (uint32_t)(prev ? prev->tier : 0),
                        (uint32_t)tier);
    }

    /* PR 10 dual-write · mirror this tier flip into procd's authoritative
     * proc_t state.  procd publishes EV_TIER_CHANGED + EV_FUNCTOR_REBOUND
     * under the proc_t seqlock so future cross-vspace SHM readers (PR 14+)
     * observe the new tier coherently.  Best-effort · failures are silent
     * because the legacy flag flip above has already done the operator-
     * visible work for this PR. */
    if (st->procd_slot != 0) {
        (void)orch_procd_set_tier(st->procd_slot, (uint32_t)tier);
    }

    /* TIER1-REVOKE-GATES · un descriptor que ya estaba abierto para escribir sigue sirviendo, y
     * lo que escribe queda en la vista del grupo.  Aca se defendia lo contrario: exito y nada
     * guardado, para no delatar el cambio con un -EACCES.  Medido, era lo que lo delataba (15
     * escrituras aceptadas, las 15 desmentidas por la relectura · ADR 0013, decision 2).  Las
     * puertas de Tier 1 siguen negando solo lo NUEVO: open para escribir, socket, connect.
     *
     * `writes_denied` queda para una orden del operador que quiera mostrar la negativa. */
}
