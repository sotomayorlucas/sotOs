/*
 * daVE · eventos de procedencia · el porque y el contrato estan en prov.h.
 */
#include "prov.h"
#include "../nt_table.h"
#include <string.h>
#include <stdio.h>

void dave_prov_init(dave_prov_t *p)
{
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->next_seq = 1;          /* seq 0 queda reservado para "sin evento" */
}

/* El id empaqueta ranura y generacion · la generacion va arriba porque asi dos
 * ids consecutivos de la misma ranura son numeros muy distintos y un bug de
 * confusion salta a la vista en un log. */
static uint64_t capset_id(uint32_t slot, uint32_t gen)
{ return ((uint64_t)gen << 32) | ((uint64_t)slot + 1u); }

uint64_t dave_prov_capset(dave_prov_t *p, const uint64_t *caps, size_t n)
{
    if (!p || !caps || n == 0) return DAVE_CAPSET_NONE;

    uint32_t slot = p->capset_head % DAVE_CAPSET_SLOTS;
    /* Si la ranura ya tenia un conjunto, se pierde · se CUENTA, porque un
     * evento viejo puede seguir apuntando ahi y el consumidor tiene que poder
     * saber que el grafo quedo incompleto. */
    if (p->capset[slot].generation != 0) p->dropped_capsets++;

    p->capset_head++;
    p->capset[slot].generation++;
    p->capset[slot].truncated = 0;

    size_t k = n;
    if (k > DAVE_CAPSET_MAX_CAPS) {
        k = DAVE_CAPSET_MAX_CAPS;
        /* Un conjunto recortado que no dice que lo esta afirma que el proceso
         * uso MENOS capabilities de las que uso · en un grafo de procedencia
         * eso no es imprecision, es una relacion inventada. */
        p->capset[slot].truncated = 1;
    }
    p->capset[slot].n = (uint8_t)k;
    for (size_t i = 0; i < k; ++i) p->capset[slot].caps[i] = caps[i];

    return capset_id(slot, p->capset[slot].generation);
}

int dave_prov_capset_get(const dave_prov_t *p, uint64_t id,
                         uint64_t *out, size_t cap, int *truncated)
{
    /* La comparacion contra NONE es REDUNDANTE con el `slot == 0` de abajo —
     * medido con mutacion: quitarla no tira ninguna comprobacion, porque NONE
     * es 0 y eso ya da ranura 0, que no existe.  Se deja igual, pero dicho:
     * es defensa en profundidad, no la linea que hace cumplir la propiedad.
     * Anotarlo evita que alguien la "limpie" creyendo que era la guarda buena
     * y despues busque la proteccion donde no esta. */
    if (!p || id == DAVE_CAPSET_NONE) return -1;
    uint32_t slot = (uint32_t)(id & 0xFFFFFFFFu);
    uint32_t gen  = (uint32_t)(id >> 32);
    if (slot == 0) return -1;         /* ESTA es la que decide */
    slot -= 1u;
    if (slot >= DAVE_CAPSET_SLOTS) return -1;

    /* LA COMPROBACION QUE EVITA LA MENTIRA.  Sin ella, un id viejo resolveria
     * al conjunto que hoy ocupa la ranura y el grafo afirmaria una relacion
     * que nunca ocurrio.  Mismo defecto que TLC encontro en la tabla de
     * handles: un id reciclado usado como referencia duradera. */
    if (p->capset[slot].generation != gen) return -1;

    size_t k = p->capset[slot].n;
    if (out) {
        if (k > cap) k = cap;
        for (size_t i = 0; i < k; ++i) out[i] = p->capset[slot].caps[i];
    }
    if (truncated) *truncated = p->capset[slot].truncated;
    return (int)k;
}

void dave_prov_emit(dave_prov_t *p, const dave_prov_event_t *ev)
{
    if (!p || !ev) return;

    if (p->count == DAVE_PROV_RING) {
        /* Lleno · se pisa el mas viejo y se cuenta.  No hay contrapresion
         * porque esto se llama desde el camino de fault y bloquear ahi
         * bloquearia a todas las cajas (ver docs/dave-lucAs-shared.md §3.4). */
        p->dropped_events++;
    } else {
        p->count++;
    }

    dave_prov_event_t *slot = &p->ring[p->head];
    *slot = *ev;
    /* El seq lo asigna el anillo, no el llamador · es global y monotono, asi
     * que un consumidor detecta un hueco aunque nunca mire dropped_events. */
    slot->seq = p->next_seq++;
    p->head = (p->head + 1u) % DAVE_PROV_RING;
}

size_t dave_prov_drain(const dave_prov_t *p, dave_prov_event_t *out, size_t cap)
{
    if (!p || !out || cap == 0) return 0;
    size_t n = p->count < cap ? p->count : cap;
    /* Del mas viejo al mas nuevo · el orden importa para un grafo causal. */
    uint32_t start = (p->head + DAVE_PROV_RING - p->count) % DAVE_PROV_RING;
    /* Si se pide menos que lo que hay, se devuelven los MAS NUEVOS: son los
     * que un detector necesita primero, y los viejos ya se drenaron antes. */
    if (p->count > cap) start = (p->head + DAVE_PROV_RING - (uint32_t)cap) % DAVE_PROV_RING;
    for (size_t i = 0; i < n; ++i)
        out[i] = p->ring[(start + i) % DAVE_PROV_RING];
    return n;
}

/* ── puente con el despachador ──────────────────────────────────────────── */

static dave_prov_t *g_p;
static uint32_t g_pid, g_tid;
/* El ECO · cuantas lineas mas se imprimen de esta caja (0 = callado).  Lo
 * enciende el lanzador para los PE que cargan DLL: en un programa real la
 * secuencia de syscalls con su estado es la evidencia de por donde se cae
 * (msvcrt devolvia FALSE en su DllMain y sin esto habia que adivinar cual
 * de sus siete llamadas a kernel32 fallaba). */
static uint32_t g_echo_left;
static void prov_trace_bridge(void *sink, int phase, uint16_t id,
                              const char *name, const uint64_t *args,
                              uint32_t status);
/* Encenderlo instala el puente en el despachador aunque no haya procedencia
 * instalada (las cajas emiten la suya desde cada handler); apagarlo lo quita
 * si nadie mas lo usa. */
int dave_prov_echo_on(void) { return g_echo_left != 0; }
void dave_prov_set_echo(uint32_t max_lines)
{
    g_echo_left = max_lines;
    if (max_lines) dave_nt_set_trace(prov_trace_bridge, g_p);
    else if (!g_p) dave_nt_set_trace(NULL, NULL);
}

static void prov_trace_bridge(void *sink, int phase, uint16_t id,
                              const char *name, const uint64_t *args,
                              uint32_t status)
{
    (void)sink;
    if (g_echo_left && (phase == 1 || status != 0)) {
        g_echo_left--;
        printf("[dave] nt · %s(0x%llx, 0x%llx, 0x%llx) = 0x%x%s\n", name ? name : "?",
               (unsigned long long)(args ? args[0] : 0), (unsigned long long)(args ? args[1] : 0),
               (unsigned long long)(args ? args[2] : 0), status, g_echo_left ? "" : " · (eco agotado)");
    }
    if (!g_p) return;
    dave_prov_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.subj_pid = g_pid;
    ev.subj_tid = g_tid;
    ev.nt_id    = id;
    ev.pred     = (uint8_t)(phase == 0 ? DAVE_PRED_CALL : DAVE_PRED_RETURN);
    ev.status   = status;
    /* El primer argumento de casi toda Nt* es el handle sobre el que actua ·
     * es la aproximacion mas util al OBJETO sin conocer cada firma.  Cuando
     * cada Nt* este implementada, ella emite su propio evento con el objeto
     * exacto; esto es el piso que garantiza que NINGUNA quede sin registrar. */
    if (args) { ev.object = args[0]; ev.objkind = DAVE_OBJK_HANDLE; }
    ev.timestamp = g_p->next_seq;   /* sin reloj en el host · monotono igual */
    dave_prov_emit(g_p, &ev);
}

void dave_prov_install(dave_prov_t *p, uint32_t pid, uint32_t tid)
{
    g_p = p; g_pid = pid; g_tid = tid;
    dave_nt_set_trace(p ? prov_trace_bridge : NULL, p);
}
