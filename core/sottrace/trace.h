/* SPDX-License-Identifier: MIT
 * trace · la lógica de sotTrace, sin Microkit: juntar, numerar, encadenar.
 *
 * Lee los registros de eventos de sus fuentes (páginas de un solo escritor, que acá son
 * memoria de solo lectura de otro) y arma con ellos un solo registro ordenado. El contrato, y
 * qué garantiza y qué no, está en sot/trace.h.
 *
 * Todo lo que se lee de una fuente se copia antes de usarlo y se acota con el tamaño del
 * mapeo propio (`cap`), nunca con lo que la página dice de sí misma: una fuente que escriba
 * basura puede ensuciar sus propios eventos, y nada más.
 *
 * Sin `malloc`, sin recursión. Lo usa core/sottrace/trace_pd.c y lo prueba tests/host/trace_test.c.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sot/trace.h>

#ifndef TRACE_TAIL              /* el arnés de CBMC la achica: el código es el mismo */
#define TRACE_TAIL 128u         /* registros recientes que se guardan en memoria para `trace tail` */
#endif

typedef struct trace_source {
    const sot_mev_log_t *log;   /* NULL: esa fuente no está en este sistema */
    uint32_t cap;               /* eventos que entran en la página, según el mapeo propio */
    uint64_t cursor;            /* el próximo evento a leer */
    uint64_t lost;              /* eventos de esta fuente que se pisaron antes de leerlos */
} trace_source_t;

typedef struct trace {
    trace_source_t src[SOT_TRACE_SOURCES];
    unsigned turn;              /* a qué fuente le toca: se las atiende por turno */
    uint64_t seq;               /* el último número dado */
    uint8_t chain[32];          /* la cadena hasta ese registro */
    sot_trace_rec_t tail[TRACE_TAIL];
} trace_t;

void trace_init(trace_t *t);

/* Conecta una fuente: su página y cuántos bytes mide el mapeo. */
void trace_attach(trace_t *t, unsigned source, const void *log, uint64_t bytes);

/* Arma el próximo registro, si alguna fuente tiene un evento que se guarda (o perdió alguno).
 * 1 = lo dejó en `out` y ya es el último de la cadena; 0 = no hay nada nuevo. */
int trace_next(trace_t *t, sot_trace_rec_t *out);

/* El hash de un registro dado el del anterior. Es lo que recalcula quien verifica. */
void trace_chain(const uint8_t previous[32], const sot_trace_rec_t *r, uint8_t out[32]);

/* Los últimos registros, del más viejo al más nuevo: hasta `max`, solo los de `slot` si no es
 * negativo. Devuelve cuántos dejó en `out` (punteros a la memoria de `t`). */
unsigned trace_recent(const trace_t *t, int slot, unsigned max, const sot_trace_rec_t **out);

/* Un registro como una línea de texto para el operador. Devuelve su largo, sin el 0 final. */
size_t trace_line(const sot_trace_rec_t *r, char *out, size_t cap);
