/* Unidad de anfitrion · decision 4 del ADR 0013 (functor.c y tier_hold.c, los reales).
 *
 * Historias al azar sobre cuatro cajas: promociones pedidas por el monitor y ordenes del operador, dentro y
 * fuera de una falta, con un procd que a veces no acusa y un reloj que avanza.  En cada paso:
 *   · cuando se le pide el registro a procd, la caja todavia esta en el tier de antes;
 *   · la separacion de la vista (decision 2) llega despues del acuse y antes del cambio;
 *   · el tier de una caja es el ultimo que procd registro;
 *   · si una promocion quedo sin acuse, ningun hilo suyo corre;
 *   · si nadie espera nada, todas corren; y con procd acusando, el siguiente reintento las suelta.
 *
 * -DMUT_TIER_FIRST (cambiar y avisar despues) y -DMUT_TIER_NO_HOLD (seguir corriendo) tienen que caer. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lucas/functor.h>
#include <lucas/tier_hold.h>
#include "../../lucas/state.h"

#define BOXES 4
static lucas_state_t box[BOXES];
static int recorded[BOXES];             /* lo que procd sabe de cada una */
static bool acked_now[BOXES];           /* acuse recibido y cambio todavia no hecho */
static bool procd_answers;
static lucas_state_t *in_fault;
static uint64_t clock_ms;
static unsigned long checks, holds, histories;

static void need(int ok, const char *what)
{
    ++checks;
    if (ok) return;
    fprintf(stderr, "[tier-hold] FAIL · %s · historia %lu\n", what, histories);
    exit(1);
}
static int id(const lucas_state_t *st) { return (int)(st - box); }

/* --- lo que functor.c y tier_hold.c piden al resto --- */
lucas_state_t *sotbox_get_slot(int i) { return i < BOXES ? &box[i] : NULL; }
lucas_state_t *lucas_fault_current(void) { return in_fault; }
void lucas_now_monotonic(int64_t *s, int64_t *n) { *s = (int64_t)(clock_ms / 1000); *n = (int64_t)(clock_ms % 1000) * 1000000; }
void trace_emit_tier(int slot, uint32_t pid, uint32_t from, uint32_t to) { (void)slot; (void)pid; (void)from; (void)to; }
void lucas_box_freeze(lucas_state_t *st) { need(!st->exited, "se para una caja que ya salio"); if (!st->tier_frozen) ++holds; st->tier_frozen = true; }
void lucas_box_thaw(lucas_state_t *st) { st->tier_frozen = false; }
void lucas_file_view_split(lucas_state_t *st)
{
    need(acked_now[id(st)], "la vista se separa sin que procd haya acusado");
}
int orch_procd_record_tier(lucas_state_t *st, int tier)
{
    const int i = id(st);
    need(st->tier == recorded[i] || st->tier_unrecorded, "se pide el registro con el tier ya cambiado");
    if (!procd_answers) return -11;
    recorded[i] = tier;
    acked_now[i] = true;
    return 0;
}

static void settle(void)
{
    for (int i = 0; i < BOXES; ++i) {
        acked_now[i] = false;
        if (box[i].exited) continue;
        need(box[i].tier == recorded[i] || box[i].tier_unrecorded, "el tier no es el que procd registro");
        need(box[i].functor == lucas_functor_for_tier(box[i].tier), "functor y tier no coinciden");
        need(box[i].tier_held == box[i].tier_frozen, "detenida y corriendo, o suelta y parada");
    }
}
static void ask(lucas_state_t *st, int tier)
{
    const int from = st->tier;
    const bool was_held = st->tier_held;
    const int rc = lucas_set_tier(st, tier);
    if (st->trusted && tier > 0) { need(rc == 0 && st->tier == from && !st->tier_held, "una caja de confianza se movio"); return; }
    need((rc == 0) == procd_answers, "el resultado no dice si procd acuso");
    if (rc == 0) { need(st->tier == tier && !st->tier_held, "con acuse no quedo en el tier pedido, corriendo"); return; }
    need(st->tier == from, "cambio de tier sin acuse");
    if (lucas_tier_contains(tier) > lucas_tier_contains(from)) {
        need(st->tier_held, "sin acuse siguio corriendo en el tier de antes");
        need(lucas_tier_contains(st->tier_wanted) >= lucas_tier_contains(tier), "espera menos de lo que se pidio");
    } else {
        need(st->tier_held == was_held, "una bajada sin acuse la detuvo o la solto");
    }
}

int main(void)
{
    if (!freopen("/dev/null", "w", stdout)) return 2;
    srand(13);
    for (histories = 0; histories < 20000; ++histories) {
        memset(box, 0, sizeof box);
        in_fault = NULL;
        for (int i = 0; i < BOXES; ++i) {
            const int born = i == 1 ? 2 : i == 2 ? 3 : 0;     /* una nace en Tier 2 y otra con egreso */
            box[i].slot_index = i; box[i].synthetic_pid = i + 1; box[i].tier = born;
            box[i].functor = lucas_functor_for_tier(born);
            box[i].trusted = i == 3;
            box[i].tier_unrecorded = born == 2;
            recorded[i] = born == 2 ? -1 : born;
        }
        for (int step = 0; step < 24; ++step) {
            lucas_state_t *st = &box[rand() % BOXES];
            procd_answers = rand() % 3 != 0;
            switch (rand() % 5) {
            case 0:                                     /* una falta: se sirve solo si se la admite */
                if (st->exited || st->tier_frozen) break;
                in_fault = st;
                if (st->tier_unrecorded || st->tier_held) {
                    const bool ok = lucas_tier_admit(st);
                    need(ok == !st->tier_held, "se admite a una detenida");
                    need(!ok || recorded[id(st)] == st->tier, "contesta en un tier que procd no conoce");
                }
                if (!st->tier_held && rand() % 2) ask(st, 1 + rand() % 2);
                if (rand() % 16 == 0) st->exited = 1;
                in_fault = NULL;                        /* lucas_fault_end */
                if (st->tier_held && !st->exited) lucas_box_freeze(st);
                break;
            case 1:                                     /* el monitor, desde la falta de otra o ninguna */
                if (!st->exited && lucas_tier_contains(st->tier) < 2 && !st->tier_unrecorded) ask(st, 2);
                break;
            case 2:                                     /* el operador, en cualquier direccion */
                if (!st->exited && !st->tier_unrecorded) ask(st, rand() % 3);
                break;
            default:
                clock_ms += (uint64_t)(rand() % 80);
                lucas_tier_hold_tick();
            }
            settle();
        }
        procd_answers = true;
        clock_ms += LUCAS_TIER_RETRY_MS;
        lucas_tier_hold_tick();
        settle();
        for (int i = 0; i < BOXES; ++i) need(box[i].exited || !box[i].tier_held, "procd acusa y sigue detenida");
    }
    need(holds > 10000, "casi ninguna historia detuvo a nadie: no se probo nada");
    fprintf(stderr, "[tier-hold] OK · %lu historias · %lu detenciones · %lu comprobaciones\n", histories, holds, checks);
    return 0;
}
