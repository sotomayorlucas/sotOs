/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para core/sottrace/trace.c: la lógica de sotTrace. Lee páginas de eventos que
 * escribe OTRO (la frontera, Shadow Twin, z_core, sotsh_orch) y arma con ellas un registro solo.
 * Lo que más importa es que una fuente que escribe cualquier cosa en su página no lo haga leer ni
 * escribir afuera, ni le cambie los números ni la fuente a los registros de las demás.
 *
 *   HARNESS_HOSTILE  trace_next con las páginas HOSTILES y el lector en un estado cualquiera
 *   HARNESS_ORDER    trace_next con las páginas quietas, cada una con su marca, y el lector en
 *                    un estado cualquiera: lo que vale de cada llamada, vale de todas
 *   HARNESS_RECENT   trace_recent con cualquier filtro y cualquier tope, sobre cualquier estado
 *                    que cumpla lo que HARNESS_ORDER comprueba que cada llamada conserva
 *
 * "Hostil" como en zsurface_harness.c: cada lectura del índice de una página (`widx`) devuelve
 * un valor cualquiera, y OTRO en la lectura siguiente; el encabezado y los eventos tienen
 * cualquier contenido. Es más de lo que puede hacer una fuente, y cubre todo lo que puede hacer.
 * Con el índice cambiando en cada lectura el lazo que saltea eventos no tiene cota propia (cada
 * vuelta puede encontrar otro evento que no se guarda): se corta a las READS lecturas por
 * llamada. Como el estado del lector al empezar es cualquiera, una llamada cubre a cualquier
 * llamada posterior.
 *
 * El hash NO se verifica: mc_sha256 se reemplaza por un modelo que comprueba que se lo llama
 * sobre memoria válida y devuelve cualquier resultado. Lo que se afirma vale para todo valor
 * del hash; que la cadena sea la que recalcula el verificador lo prueban
 * tests/host/trace_test.c y tests/trace_qemu.py.
 *
 * Qué se comprueba:
 *   T1  (hostil) ninguna lectura fuera de la página de una fuente, que mide lo justo, ni
 *       escritura fuera de trace_t; la cantidad de eventos que se le cree a una página sale del
 *       tamaño del mapeo propio y entra en él; el turno queda siempre entre las fuentes.
 *   T2  todo registro entregado lleva el número siguiente al anterior, sin saltos, y es el
 *       último de los recientes; su fuente es la que está conectada, y el evento es de su
 *       página (cada página trae su marca); nunca es de una clase que sot_trace_wanted
 *       excluye; un aviso de pérdida dice exactamente cuántos eventos se pisaron; y el cursor
 *       de una fuente nunca pasa de lo que escribió.
 *   T3  trace_recent deja a lo sumo `max`, todos de entre los recientes, en orden creciente de
 *       número, solo los del slot pedido (con la regla de sot_trace_slot), y son los más nuevos
 *       que cumplen: ni uno de menos. No escribe más allá de `max`.
 *
 * T2 y T3 son pasos de una inducción, no corridas largas: una llamada desde CUALQUIER estado del
 * lector (cursores, número, turno, recientes). El turno y el lugar de la fuente hostil van fijos
 * por caso y run.py los recorre todos: con eso cada índice es un número y el problema entra.
 *
 * Cotas: páginas de CAP eventos (el sistema usa 511) y TRACE_TAIL achicado (el sistema usa 128);
 * los valores están en run.py. El código es el del sistema, compilado
 * con esas dos constantes más chicas. Que valga con 511 y 128 es un argumento (las cuentas son
 * las mismas, módulo el tamaño), no un resultado.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

uint64_t nondet_u64(void);
uint32_t nondet_u32(void);
int nondet_int(void);
bool nondet_bool(void);

#ifdef HOSTILE_PAGE
static unsigned reads;
static uint64_t hostile_index(void)
{
    __CPROVER_assume(reads < READS);
    reads++;
    return nondet_u64();
}
/* La dirección se usa igual: si el índice quedara fuera de la página, se nota. */
#define __atomic_load_n(p, order) ((void)*(p), hostile_index())
#else
#define __atomic_load_n(p, order) (*(p))
#endif
#include "trace.c"

void mc_sha256(const void *data, size_t len, uint8_t out[32])
{
    uint8_t any[32];
    __CPROVER_assert(__CPROVER_r_ok(data, len) && __CPROVER_w_ok(out, 32), "T1 el hash se calcula sobre memoria valida");
    memcpy(out, any, 32);
}

#define PAGE_BYTES (sizeof(sot_mev_log_t) + CAP * sizeof(sot_mev_t))

static sot_mev_log_t *page[SOT_TRACE_SOURCES];
static bool attached[SOT_TRACE_SOURCES];

/* Las páginas: cada una un objeto de su tamaño exacto, con cualquier contenido. Cada fuente está
 * o no está en el sistema: acá, está la del lugar `only` y ninguna otra. */
static void any_pages(trace_t *t, unsigned only)
{
    trace_init(t);
    for (unsigned s = 0; s < SOT_TRACE_SOURCES; s++) {
        page[s] = malloc(PAGE_BYTES);
        __CPROVER_assume(page[s] != NULL);
        attached[s] = s == only;
        if (attached[s]) {
            trace_attach(t, s, page[s], PAGE_BYTES);
        }
    }
}

#if defined(HARNESS_HOSTILE)
int main(void)
{
    trace_t t;
    sot_trace_rec_t out;
    /* Cuánto se le cree a una página: sale del tamaño del mapeo, sea cual sea. */
    uint64_t bytes = nondet_u64();
    trace_init(&t);
    __CPROVER_assume(bytes <= PAGE_BYTES);
    sot_mev_log_t *probe = malloc(PAGE_BYTES);
    __CPROVER_assume(probe != NULL);
    trace_attach(&t, 0, probe, bytes);
    __CPROVER_assert(t.src[0].log == NULL ? t.src[0].cap == 0 : sizeof(sot_mev_log_t) + (uint64_t)t.src[0].cap * sizeof(sot_mev_t) <= bytes,
                     "T1 los eventos que se le creen a una pagina entran en su mapeo");
    trace_attach(&t, nondet_u32(), probe, bytes);       /* una fuente que no existe no se conecta en ningun lado */

    /* Una fuente hostil por caso, en el lugar WHICH (run.py recorre los cuatro): las fuentes no
     * comparten nada (cada una tiene su cursor), así que de a una se cubren todas. */
    any_pages(&t, WHICH);
    for (unsigned s = 0; s < SOT_TRACE_SOURCES; s++) {  /* el lector, en un estado cualquiera */
        t.src[s].cursor = nondet_u64();
        t.src[s].lost = nondet_u64();
    }
    t.turn = TURN;
    t.seq = nondet_u64();
    __CPROVER_assume(t.turn < SOT_TRACE_SOURCES);
    uint64_t before = t.seq;
    int got = trace_next(&t, &out);
    __CPROVER_assert(t.turn < SOT_TRACE_SOURCES, "T1 el turno queda entre las fuentes");
    __CPROVER_assert(got == 0 || got == 1, "T1 entrega un registro o ninguno");
    if (got) {
        __CPROVER_assert(out.seq == before + 1 && t.seq == out.seq, "T2 el numero es el siguiente");
        __CPROVER_assert(out.source < SOT_TRACE_SOURCES && attached[out.source], "T2 la fuente es una que esta conectada");
        __CPROVER_assert(sot_trace_wanted(out.ev.kind), "T2 no entrega una clase que no se guarda");
    } else {
        __CPROVER_assert(t.seq == before, "T2 sin registro no se gasta numero");
    }
    return 0;
}

#elif defined(HARNESS_ORDER)
int main(void)
{
    trace_t t;
    sot_trace_rec_t r, before_tail[TRACE_TAIL];
    uint64_t written[SOT_TRACE_SOURCES], cursor[SOT_TRACE_SOURCES];
    any_pages(&t, WHICH);                           /* una fuente por caso, como en HARNESS_HOSTILE */
    /* La marca de cada página: todos sus eventos dicen, en `conn`, de qué fuente son. Y ninguno se
     * hace pasar por un aviso de pérdida, para poder distinguir los que arma sot_trace. */
    for (unsigned s = 0; s < SOT_TRACE_SOURCES; s++) {
        for (unsigned i = 0; i < CAP; i++) {
            __CPROVER_assume(page[s]->ev[i].conn == s && page[s]->ev[i].kind != SOT_MEV_TRACE_LOST);
        }
        written[s] = nondet_u64();                  /* cuánto lleva escrito esa fuente: cualquier valor */
        page[s]->widx = written[s];
        t.src[s].cursor = cursor[s] = nondet_u64(); /* y por dónde iba el lector: también */
        t.src[s].lost = nondet_u64();
    }
    t.turn = TURN;
    t.seq = nondet_u64();
    for (unsigned i = 0; i < TRACE_TAIL; i++) {
        sot_trace_rec_t any;
        t.tail[i] = before_tail[i] = any;
    }
    uint64_t last = t.seq;
    int got = trace_next(&t, &r);
    if (got) {
        __CPROVER_assert(r.seq == last + 1 && t.seq == r.seq, "T2 el numero es el siguiente, sin saltos");
        __CPROVER_assert(r.source == WHICH, "T2 la fuente es la unica que esta conectada");
        __CPROVER_assume(r.source == WHICH);
        __CPROVER_assert(r.mount == 0 && r._pad[0] == 0 && r._pad[1] == 0 && r._pad[2] == 0, "T2 el relleno y el montaje salen en cero");
        unsigned place = (unsigned)((r.seq - 1) % TRACE_TAIL), other = nondet_u32();
        __CPROVER_assume(other < TRACE_TAIL && other != place);
        __CPROVER_assert(t.tail[place].seq == r.seq && t.tail[place].source == r.source && t.tail[place].ev.kind == r.ev.kind,
                         "T2 queda en su lugar entre los recientes");
        __CPROVER_assert(t.tail[other].seq == before_tail[other].seq && t.tail[other].source == before_tail[other].source,
                         "T2 y los demas recientes no cambian");
        if (r.ev.kind == SOT_MEV_TRACE_LOST) {
            uint64_t from = written[r.source] < cursor[r.source] ? 0 : cursor[r.source];
            uint64_t lost = written[r.source] - CAP - from;
            __CPROVER_assert(written[r.source] - from > CAP && r.ev.slot == SOT_TRACE_NO_SLOT
                                 && r.ev.len == (lost > 0xffffffffu ? 0xffffffffu : (uint32_t)lost),
                             "T2 un aviso de perdida dice cuantos eventos se pisaron");
        } else {
            __CPROVER_assert(r.ev.conn == r.source, "T2 la fuente del registro es la pagina de la que salio el evento");
            __CPROVER_assert(sot_trace_wanted(r.ev.kind), "T2 no entrega una clase que no se guarda");
        }
    } else {
        unsigned any = nondet_u32();
        __CPROVER_assume(any < TRACE_TAIL);
        __CPROVER_assert(t.seq == last && t.tail[any].seq == before_tail[any].seq, "T2 sin registro no se gasta numero ni cambian los recientes");
    }
    unsigned s = nondet_u32();
    __CPROVER_assume(s < SOT_TRACE_SOURCES);
    __CPROVER_assert(!attached[s] || t.src[s].cursor <= written[s], "T2 el cursor no pasa de lo que la fuente escribio");
    __CPROVER_assert(t.turn < SOT_TRACE_SOURCES, "T1 el turno queda entre las fuentes");
    return 0;
}

#elif defined(HARNESS_RECENT)
int main(void)
{
    static trace_t t;
    sot_trace_rec_t any[TRACE_TAIL];
    /* Un estado cualquiera que cumpla lo que HARNESS_ORDER comprueba que cada llamada conserva: el
     * registro número q, si todavía está entre los recientes, está en el lugar (q - 1) % TRACE_TAIL. */
    t.seq = nondet_u64();
    uint64_t have = t.seq < TRACE_TAIL ? t.seq : TRACE_TAIL;
    for (unsigned i = 0; i < TRACE_TAIL; i++) {
        t.tail[i] = any[i];
    }
    for (uint64_t back = 0; back < TRACE_TAIL; back++) {
        if (back < have) {
            __CPROVER_assume(t.tail[(t.seq - 1 - back) % TRACE_TAIL].seq == t.seq - back);
        }
    }
    /* `out` mide TRACE_TAIL + 2; lo que queda después de `max` es una zona testigo. */
    const sot_trace_rec_t *out[TRACE_TAIL + 2], *const untouched = (const sot_trace_rec_t *)&t;
    int slot = nondet_int();
    unsigned max = nondet_u32();
    __CPROVER_assume(max <= TRACE_TAIL + 1);
    for (unsigned i = 0; i < TRACE_TAIL + 2; i++) {
        out[i] = untouched;
    }
    unsigned n = trace_recent(&t, slot, max, out);
    unsigned newer = 0, all = 0;
    /* Los que cumplen el filtro, contados aparte. Los lugares que todavía no tienen registro (al
     * principio hay menos de TRACE_TAIL) traen cualquier cosa y no cuentan. */
    for (uint64_t back = 0; back < TRACE_TAIL; back++) {
        const sot_trace_rec_t *r = &t.tail[(t.seq - 1 - back) % TRACE_TAIL];
        all += back < have && (slot < 0 || (int)sot_trace_slot(&r->ev) == slot);
    }
    __CPROVER_assert(n <= max && n <= have, "T3 a lo sumo `max`, y no mas de los que hay");
    __CPROVER_assert(n == (all < max ? all : max), "T3 ni uno de menos: todos los que cumplen, hasta `max`");
    if (n == 0) return 0;
    for (unsigned i = 0; i < TRACE_TAIL + 2; i++) {
        if (i >= max) {
            __CPROVER_assert(out[i] == untouched, "T3 no escribe mas alla de `max`");
        }
    }
    unsigned i = nondet_u32();
    __CPROVER_assume(i < n);
    __CPROVER_assert(out[i] >= &t.tail[0] && out[i] < &t.tail[TRACE_TAIL], "T3 cada uno es de los recientes");
    __CPROVER_assume(out[i] >= &t.tail[0] && out[i] < &t.tail[TRACE_TAIL] && out[0] >= &t.tail[0] && out[0] < &t.tail[TRACE_TAIL]);
    __CPROVER_assert(out[i]->seq >= 1 && out[i]->seq <= t.seq && t.seq - out[i]->seq < have, "T3 y es uno que existe");
    __CPROVER_assert(slot < 0 || (int)sot_trace_slot(&out[i]->ev) == slot, "T3 solo los del slot pedido");
    __CPROVER_assert(i == 0 || out[i - 1]->seq < out[i]->seq, "T3 del mas viejo al mas nuevo");
    for (uint64_t back = 0; back < TRACE_TAIL; back++) {
        const sot_trace_rec_t *r = &t.tail[(t.seq - 1 - back) % TRACE_TAIL];
        newer += back < have && (slot < 0 || (int)sot_trace_slot(&r->ev) == slot) && r->seq >= out[0]->seq;
    }
    __CPROVER_assert(newer == n, "T3 y son los mas nuevos que cumplen");
    return 0;
}
#else
#error "elegir un arnes"
#endif
