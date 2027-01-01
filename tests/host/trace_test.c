/* SPDX-License-Identifier: MIT
 * Prueba de host de la lógica de sotTrace (core/sottrace/trace.c, contrato en sot/trace.h).
 *
 * Arma registros de eventos en memoria, como los que escriben las fuentes, y comprueba lo que
 * sot_trace promete: números sin saltos, una cadena que se puede recalcular y que cambia si se
 * toca cualquier cosa, qué se guarda y qué no, que a las fuentes se las atiende por turno, que lo
 * que se pierde queda dicho, y que una fuente que escribe basura no hace leer fuera de su página.
 *
 * Que eso llega al disco y sale firmado lo comprueba tests/trace_qemu.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sha256.h"
#include "trace.h"

static int fails, checks;
#define CHECK(c, msg) do { checks++; if (!(c)) { printf("FALLA: %s (linea %d)\n", msg, __LINE__); fails++; } } while (0)

#define LOG_BYTES 0x1000u       /* una página: entran 63 eventos */
#define LOG_CAP ((LOG_BYTES - sizeof(sot_mev_log_t)) / sizeof(sot_mev_t))

static sot_mev_log_t *new_log(void)
{
    sot_mev_log_t *log = calloc(1, LOG_BYTES);      /* justo su tamaño: ASan ve cualquier lectura de más */
    sot_mev_init(log, LOG_BYTES);
    return log;
}

static void emit(sot_mev_log_t *log, uint8_t kind, uint8_t slot, uint32_t len)
{
    sot_mev_t e;
    memset(&e, 0, sizeof e);
    e.kind = kind;
    e.slot = slot;
    e.len = len;
    e.head[0] = (uint8_t)len;
    sot_mev_put(log, &e);
}

static trace_t t;       /* grande: fuera de la pila */

static void test_order_and_chain(void)
{
    sot_mev_log_t *gate = new_log(), *shadow = new_log(), *zcore = new_log(), *orch = new_log();
    sot_trace_rec_t r, all[16];
    uint8_t previous[32] = { 0 }, again[32];
    unsigned n = 0;
    trace_init(&t);
    trace_attach(&t, SOT_TRACE_GATE, gate, LOG_BYTES);
    trace_attach(&t, SOT_TRACE_SHADOW, shadow, LOG_BYTES);
    trace_attach(&t, SOT_TRACE_ZCORE, zcore, LOG_BYTES);
    trace_attach(&t, SOT_TRACE_ORCH, orch, LOG_BYTES);
    CHECK(!trace_next(&t, &r), "sin eventos no hay registros");

    emit(gate, SOT_MEV_CONN_OPEN, 0, 0);
    emit(gate, SOT_MEV_ACCEPT, 0, 12);
    emit(gate, SOT_MEV_EGRESS_OK, 0, 13);
    emit(gate, SOT_MEV_CONN_CLOSE, 0, 0);
    emit(gate, SOT_MEV_REJECT, 2, 18);
    emit(shadow, SOT_MEV_SHADOW_I, 2, 18);
    emit(zcore, SOT_MEV_Z_WM_FAULT, SOT_TRACE_NO_SLOT, 1);
    emit(orch, SOT_MEV_SLOT_START, 3, 0);
    while (n < 16 && trace_next(&t, &all[n])) {
        n++;
    }
    CHECK(n == 5, "de ocho eventos se guardan cinco: las aperturas, los cierres y lo que sale bien no");
    int numbered = 1, chained = 1, turns = 1;
    for (unsigned i = 0; i < n; i++) {
        numbered &= all[i].seq == i + 1 && all[i].mount == 0;
        trace_chain(previous, &all[i], again);
        chained &= !memcmp(again, all[i].chain, 32);
        memcpy(previous, all[i].chain, 32);
    }
    CHECK(numbered, "los registros van numerados desde 1, sin saltos");
    CHECK(chained, "la cadena de cada uno sale del anterior, de su numero, de su fuente y de su evento");
    turns = all[0].source == SOT_TRACE_GATE && all[1].source == SOT_TRACE_SHADOW && all[2].source == SOT_TRACE_ZCORE
            && all[3].source == SOT_TRACE_ORCH && all[4].source == SOT_TRACE_GATE;
    CHECK(turns, "a las fuentes se las atiende por turno: una con muchos eventos no deja atras a las otras");
    CHECK(all[0].ev.kind == SOT_MEV_ACCEPT && all[4].ev.kind == SOT_MEV_REJECT && all[4].ev.slot == 2 && all[4].ev.len == 18,
          "y cada registro lleva el evento tal cual lo escribio su fuente");

    /* Tocar cualquier cosa cambia la cadena. */
    sot_trace_rec_t x = all[1];
    uint8_t honest[32], changed[32];
    trace_chain(all[0].chain, &x, honest);
    x.ev.slot ^= 1;
    trace_chain(all[0].chain, &x, changed);
    CHECK(memcmp(honest, changed, 32), "cambiar un byte del evento cambia su hash");
    x = all[1];
    x.source = SOT_TRACE_GATE;
    trace_chain(all[0].chain, &x, changed);
    CHECK(memcmp(honest, changed, 32), "decir que es de otra fuente, tambien");
    x = all[1];
    x.seq = 7;
    trace_chain(all[0].chain, &x, changed);
    CHECK(memcmp(honest, changed, 32), "y cambiarle el numero");
    trace_chain(all[2].chain, &all[1], changed);
    CHECK(memcmp(honest, changed, 32), "y ponerlo despues de otro registro");
    x = all[1];
    x.mount = 9;
    trace_chain(all[0].chain, &x, changed);
    CHECK(!memcmp(honest, changed, 32), "el numero de montaje no entra en la cadena: lo pone sotfs despues");

    /* Los recientes. */
    const sot_trace_rec_t *recent[TRACE_TAIL];
    char line[200];
    CHECK(trace_recent(&t, -1, 3, recent) == 3 && recent[0]->seq == 3 && recent[2]->seq == 5, "los ultimos tres, del mas viejo al mas nuevo");
    CHECK(trace_recent(&t, 2, 8, recent) == 2 && recent[0]->ev.kind == SOT_MEV_SHADOW_I && recent[1]->ev.kind == SOT_MEV_REJECT,
          "y solo los de un slot");
    CHECK(trace_recent(&t, 4, 8, recent) == 0, "un slot sin registros no tiene ninguno");
    CHECK(trace_recent(&t, 256 + 2, 8, recent) == 0 && trace_recent(&t, 0x10002, 8, recent) == 0,
          "un slot que no existe (258) no es el 2: no se lo toma por su resto");
    emit(gate, SOT_MEV_PROFILE, 2, 0);
    CHECK(trace_next(&t, &r) && trace_recent(&t, 2, 8, recent) == 2 && trace_recent(&t, -1, 1, recent) == 1 && recent[0]->ev.kind == SOT_MEV_PROFILE,
          "el cambio de perfil queda registrado, y no es de ningun slot aunque su evento traiga un numero");
    trace_line(&r, line, sizeof line);
    CHECK(strstr(line, "PERFIL") && !strstr(line, "slot="), "y su renglon no dice slot");
    trace_line(&all[4], line, sizeof line);
    CHECK(strstr(line, "#5 gate RECHAZA slot=2") && strstr(line, "18b"), "un registro de la frontera, como renglon");
    trace_line(&all[2], line, sizeof line);
    CHECK(strstr(line, "#3 z_core WM-FALTA") && !strstr(line, "slot="), "uno de z_core, sin slot");
    CHECK(trace_line(&all[3], line, 10) > 10 && strlen(line) == 9, "un renglon que no entra se corta sin pasarse");
    free(gate);
    free(shadow);
    free(zcore);
    free(orch);
}

static void test_loss(void)
{
    sot_mev_log_t *gate = new_log();
    sot_trace_rec_t r;
    unsigned kept = 0;
    trace_init(&t);
    trace_attach(&t, SOT_TRACE_GATE, gate, LOG_BYTES);
    for (unsigned i = 0; i < LOG_CAP + 10; i++) {            /* diez mas de los que entran: se pisan diez */
        emit(gate, SOT_MEV_ACCEPT, 0, i);
    }
    CHECK(trace_next(&t, &r) && r.ev.kind == SOT_MEV_TRACE_LOST && r.ev.len == 10 && r.source == SOT_TRACE_GATE && r.seq == 1,
          "si una fuente piso diez eventos sin leer, el primer registro dice que se perdieron diez");
    CHECK(t.src[SOT_TRACE_GATE].lost == 10, "y queda contado");
    uint32_t first = 0;
    sot_trace_rec_t last = r;
    while (trace_next(&t, &r)) {
        first = kept == 0 ? r.ev.len : first;
        last = r;
        kept++;
    }
    CHECK(kept == LOG_CAP && first == 10 && last.ev.len == LOG_CAP + 9 && last.seq == LOG_CAP + 1, "despues vienen todos los que quedaban, en orden");
    CHECK(!trace_next(&t, &r), "y nada mas");

    /* La fuente arrancó de nuevo (su contador volvió a cero): se la sigue desde donde está. */
    memset(gate, 0, LOG_BYTES);
    sot_mev_init(gate, LOG_BYTES);
    emit(gate, SOT_MEV_REJECT, 1, 5);
    CHECK(trace_next(&t, &r) && r.ev.kind == SOT_MEV_REJECT && r.seq == LOG_CAP + 2, "una fuente que arranca de nuevo se sigue leyendo");
    free(gate);
}

static void test_hostile_source(void)
{
    sot_mev_log_t *log = new_log();
    sot_trace_rec_t r;
    unsigned got = 0;
    trace_init(&t);
    trace_attach(&t, SOT_TRACE_ZCORE, log, LOG_BYTES);
    log->cap = 0xffffffffu;                                 /* miente sobre su tamaño */
    log->widx = 0xfffffffffffff000ull;                      /* y sobre cuanto escribio */
    while (got < 200 && trace_next(&t, &r)) {
        got++;
    }
    CHECK(got >= 1 && got <= LOG_CAP + 1, "una fuente que miente en su encabezado no hace leer fuera de su pagina");
    CHECK(t.src[SOT_TRACE_ZCORE].lost > 0, "lo que dice haber escrito y no esta se cuenta como perdido");
    trace_attach(&t, 9, log, LOG_BYTES);
    trace_attach(&t, SOT_TRACE_ORCH, log, 8);
    CHECK(t.src[SOT_TRACE_ORCH].log == NULL, "una fuente que no existe, o una pagina donde no entra nada, no se conecta");
    free(log);
}

static void test_tail_wraps(void)
{
    sot_mev_log_t *orch = new_log();
    const sot_trace_rec_t *recent[TRACE_TAIL];
    sot_trace_rec_t r;
    trace_init(&t);
    trace_attach(&t, SOT_TRACE_ORCH, orch, LOG_BYTES);
    for (unsigned i = 0; i < 3 * TRACE_TAIL + 5; i++) {
        emit(orch, SOT_MEV_SLOT_STOP, (uint8_t)(i % 5), i);
        while (trace_next(&t, &r)) {
        }
    }
    unsigned n = trace_recent(&t, -1, TRACE_TAIL + 50, recent);
    CHECK(n == TRACE_TAIL && recent[n - 1]->seq == 3 * TRACE_TAIL + 5 && recent[0]->seq == 2 * TRACE_TAIL + 6,
          "en memoria quedan los ultimos TRACE_TAIL registros, ni uno mas");
    int ordered = 1;
    for (unsigned i = 1; i < n; i++) {
        ordered &= recent[i]->seq == recent[i - 1]->seq + 1;
    }
    CHECK(ordered, "en orden, aunque la memoria haya dado la vuelta");
    free(orch);
}

int main(void)
{
    test_order_and_chain();
    test_loss();
    test_hostile_source();
    test_tail_wraps();
    printf("trace_test: %d de %d comprobaciones ok\n", checks - fails, checks);
    return fails != 0;
}
