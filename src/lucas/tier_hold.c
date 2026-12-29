/* sotOs · el contrato esta en include/lucas/tier_hold.h */
#include "lucas/tier_hold.h"
#include "lucas/clock.h"
#include "lucas/functor.h"
#include "state.h"
#include <orch/sotbox.h>
#include <stdio.h>

/* jobctl.c · parar y seguir una caja sin que sea una señal: nadie se entera por wait4 ni por /proc */
extern lucas_state_t *lucas_fault_current(void);
extern void lucas_box_freeze(lucas_state_t *st);
extern void lucas_box_thaw(lucas_state_t *st);
/* orch/tier_record.c */
extern int orch_procd_record_tier(lucas_state_t *st, int tier);

static bool g_any_held;         /* el tick corre en cada pasada: sin nadie detenido no mira el reloj */
static uint64_t g_next_try_ms;

static uint64_t now_ms(void)
{
    int64_t s = 0, n = 0;
    lucas_now_monotonic(&s, &n);
    return (uint64_t)s * 1000u + (uint64_t)(n / 1000000);
}

void lucas_tier_hold(lucas_state_t *st, int tier)
{
#ifdef MUT_TIER_NO_HOLD         /* sin acuse no cambia, pero sigue corriendo */
    (void)tier;
    return;
#endif
    if (st->tier_held) {
        if (lucas_tier_contains(tier) > lucas_tier_contains(st->tier_wanted)) st->tier_wanted = tier;
        return;
    }
    st->tier_held   = true;
    st->tier_wanted = tier;
    st->tier_tries  = 1;
    st->tier_leaked = 0;
    g_any_held = true;
    g_next_try_ms = now_ms() + LUCAS_TIER_RETRY_MS;
    printf("[tier] pid=%d DETENIDA · procd no acuso %s → %s\n", st->synthetic_pid,
           lucas_functor_for_tier(st->tier)->name, lucas_functor_for_tier(tier)->name);
    /* La que se esta sirviendo se para al terminar su falta (lucas_fault_end). */
    if (st != lucas_fault_current()) lucas_box_freeze(st);
}

void lucas_tier_release(lucas_state_t *st)
{
    st->tier_unrecorded = false;
    if (!st->tier_held) return;
    st->tier_held = false;
    printf("[tier] pid=%d SUELTA en %s · intentos=%u · faltas servidas detenida=%u\n", st->synthetic_pid,
           st->functor->name, (unsigned)st->tier_tries, (unsigned)st->tier_leaked);
    lucas_box_thaw(st);
}

bool lucas_tier_admit(lucas_state_t *st)
{
    if (st->tier_held) {
        st->tier_leaked++;      /* un hilo detenido no puede faltar; si pasa, se cuenta, no se lo sirve y se lo para */
        st->tier_frozen = false;
        return false;
    }
    if (st->tier_unrecorded) {
        /* con ranura propia, el anuncio ya le dijo a procd en que tier nacio */
        if (st->procd_slot == 0 && orch_procd_record_tier(st, st->tier) != 0) {
            lucas_tier_hold(st, st->tier);
            return !st->tier_held;
        }
        st->tier_unrecorded = false;
    }
    return true;
}

void lucas_tier_hold_tick(void)
{
    if (!g_any_held) return;
    const uint64_t now = now_ms();
    if (now < g_next_try_ms) return;
    g_next_try_ms = now + LUCAS_TIER_RETRY_MS;
    bool any = false;
    for (int i = 0; i < SOTBOX_MAX_SLOTS; ++i) {
        lucas_state_t *st = sotbox_get_slot(i);
        if (!st || !st->tier_held || st->exited) continue;
        st->tier_tries++;
        (void)lucas_set_tier(st, st->tier_wanted);
        any |= st->tier_held;
    }
    g_any_held = any;
}
