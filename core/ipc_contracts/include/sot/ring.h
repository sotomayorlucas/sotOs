/* SPDX-License-Identifier: MIT
 * sot/ring.h · anillo SPSC de bytes sobre memoria compartida, con un solo
 * escritor por región.
 *
 * Un anillo son DOS regiones de memoria, contiguas en el espacio virtual de
 * cada extremo:
 *
 *   base                 región del productor: encabezado + datos
 *                          el productor la mapea rw, el consumidor r
 *   base + data_bytes    página del consumidor: su índice de lectura
 *                          el consumidor la mapea rw, el productor r
 *
 * Ningún PD puede escribir el índice del otro ni, en el caso del consumidor,
 * los datos: lo impide la MMU, no una convención. tests/check_sdf.py comprueba
 * en el SDF que ninguna región de un contrato sot tenga dos escritores.
 *
 * Contrato:
 *  - Exactamente un productor y un consumidor, en PDs distintos.
 *  - El productor publica avanzando `tail` con memory_order_release después de
 *    escribir los datos; el consumidor lo lee con memory_order_acquire. Lo
 *    mismo, al revés, con `head`. Es lo que hace falta bajo el modelo de
 *    memoria débil de AArch64.
 *  - Cada extremo acota el índice ajeno contra la capacidad que deduce de SU
 *    mapeo. Un productor hostil puede mentir en `tail`: el consumidor lo
 *    detecta, descarta lo pendiente y lo cuenta en `resyncs`.
 *  - Los registros (`sot_ring_put_rec`) son todo-o-nada.
 *
 * Lo que un extremo comprometido todavía puede hacer: dejar de producir o de
 * consumir (el otro lo ve como anillo vacío o lleno), y un productor puede
 * cambiar datos ya publicados antes de que el consumidor los copie. Por eso
 * quien consume copia primero y valida después, sobre su copia.
 */
#pragma once
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SOT_RING_MAGIC 0x52544F53u /* "SOTR" */
#define SOT_RING_HDR 64u           /* bytes de encabezado al inicio de la región del productor */
#define SOT_RING_ACK_BYTES 0x1000u /* tamaño de la página del consumidor */

/* Región del productor. Solo el productor la escribe. */
typedef struct sot_ring_hdr {
    uint32_t magic;
    uint32_t cap_hint;          /* informativo; nunca se usa para acotar */
    _Atomic uint32_t tail;      /* cuánto se produjo */
    _Atomic uint32_t dropped;   /* registros descartados por anillo lleno */
    uint8_t _pad[SOT_RING_HDR - 16];
} sot_ring_hdr_t;

/* Página del consumidor. Solo el consumidor la escribe. */
typedef struct sot_ring_ack {
    _Atomic uint32_t head;      /* cuánto se consumió */
    _Atomic uint32_t resyncs;   /* veces que se descartó por índices imposibles */
} sot_ring_ack_t;

typedef struct sot_ring {
    sot_ring_hdr_t *h;          /* región del productor */
    sot_ring_ack_t *ack;        /* página del consumidor */
    uint8_t *data;
    uint32_t cap;               /* potencia de 2, deducida del mapeo local */
} sot_ring_t;

static inline uint32_t sot_ring__pow2_floor(uint32_t v)
{
    uint32_t p = 1;
    while ((p << 1) != 0 && (p << 1) <= v) {
        p <<= 1;
    }
    return p;
}

/* Ubica las dos regiones a partir de `base`. La usan los dos extremos. */
static inline void sot_ring_attach(sot_ring_t *r, void *base, size_t data_bytes)
{
    r->h = (sot_ring_hdr_t *)base;
    r->data = (uint8_t *)base + SOT_RING_HDR;
    r->ack = (sot_ring_ack_t *)((uint8_t *)base + data_bytes);
    r->cap = sot_ring__pow2_floor((uint32_t)(data_bytes - SOT_RING_HDR));
}

/* Como attach, y además escribe el encabezado. Solo la llama el productor. */
static inline void sot_ring_init(sot_ring_t *r, void *base, size_t data_bytes)
{
    sot_ring_attach(r, base, data_bytes);
    r->h->magic = SOT_RING_MAGIC;
    r->h->cap_hint = r->cap;
}

static inline uint32_t sot_ring__tail(const sot_ring_t *r)
{
    return atomic_load_explicit(&r->h->tail, memory_order_acquire);
}

static inline uint32_t sot_ring__head(const sot_ring_t *r)
{
    return atomic_load_explicit(&r->ack->head, memory_order_acquire);
}

/* Bytes pendientes. Si los índices son imposibles devuelve cap + 1. */
static inline uint32_t sot_ring_used(const sot_ring_t *r)
{
    uint32_t used = sot_ring__tail(r) - sot_ring__head(r);
    return used > r->cap ? r->cap + 1 : used;
}

static inline uint32_t sot_ring_space(const sot_ring_t *r)
{
    uint32_t used = sot_ring_used(r);
    return used > r->cap ? 0 : r->cap - used;
}

/* ------------------------------------------------------------------ */
/* Lado del productor                                                  */
/* ------------------------------------------------------------------ */

static inline void sot_ring__copy_in(sot_ring_t *r, uint32_t at, const void *src, uint32_t len)
{
    const uint8_t *p = (const uint8_t *)src;
    for (uint32_t i = 0; i < len; i++) {
        r->data[(at + i) & (r->cap - 1)] = p[i];
    }
}

/* Los contadores tienen un solo escritor, así que alcanza con leer y guardar:
 * no hace falta (ni se usa) una operación atómica de lectura-modificación. */
static inline void sot_ring_count_drop(sot_ring_t *r)
{
    uint32_t n = atomic_load_explicit(&r->h->dropped, memory_order_relaxed);
    atomic_store_explicit(&r->h->dropped, n + 1, memory_order_relaxed);
}

static inline bool sot_ring_write(sot_ring_t *r, const void *buf, uint32_t len)
{
    if (len > sot_ring_space(r)) return false;
    uint32_t tail = atomic_load_explicit(&r->h->tail, memory_order_relaxed);
    sot_ring__copy_in(r, tail, buf, len);
    atomic_store_explicit(&r->h->tail, tail + len, memory_order_release);
    return true;
}

/* Registros: [u32 len][payload], len <= SOT_REC_MAX. */
#define SOT_REC_MAX 2048u

static inline bool sot_ring_put_rec(sot_ring_t *r, const void *rec, uint32_t len)
{
    if (len > SOT_REC_MAX || len + 4 > sot_ring_space(r)) {
        sot_ring_count_drop(r);
        return false;
    }
    uint32_t tail = atomic_load_explicit(&r->h->tail, memory_order_relaxed);
    sot_ring__copy_in(r, tail, &len, 4);
    sot_ring__copy_in(r, tail + 4, rec, len);
    atomic_store_explicit(&r->h->tail, tail + 4 + len, memory_order_release);
    return true;
}

/* ------------------------------------------------------------------ */
/* Lado del consumidor                                                 */
/* ------------------------------------------------------------------ */

static inline void sot_ring__copy_out(const sot_ring_t *r, uint32_t at, void *dst, uint32_t len)
{
    uint8_t *p = (uint8_t *)dst;
    for (uint32_t i = 0; i < len; i++) {
        p[i] = r->data[(at + i) & (r->cap - 1)];
    }
}

static inline void sot_ring_skip(sot_ring_t *r, uint32_t len)
{
    uint32_t head = atomic_load_explicit(&r->ack->head, memory_order_relaxed);
    atomic_store_explicit(&r->ack->head, head + len, memory_order_release);
}

/* El productor publicó índices imposibles: se descarta todo lo pendiente. */
static inline void sot_ring__resync(sot_ring_t *r)
{
    atomic_store_explicit(&r->ack->head, sot_ring__tail(r), memory_order_release);
    uint32_t n = atomic_load_explicit(&r->ack->resyncs, memory_order_relaxed);
    atomic_store_explicit(&r->ack->resyncs, n + 1, memory_order_relaxed);
}

/* Devuelve bytes leídos (0..max). */
static inline uint32_t sot_ring_read(sot_ring_t *r, void *buf, uint32_t max)
{
    uint32_t used = sot_ring_used(r);
    if (used > r->cap) {
        sot_ring__resync(r);
        return 0;
    }
    if (used > max) {
        used = max;
    }
    sot_ring__copy_out(r, atomic_load_explicit(&r->ack->head, memory_order_relaxed), buf, used);
    sot_ring_skip(r, used);
    return used;
}

/* Copia `len` bytes desde `off` sin consumirlos. Devuelve len, o 0 si no están. */
static inline uint32_t sot_ring_peek(const sot_ring_t *r, uint32_t off, void *buf, uint32_t len)
{
    uint32_t used = sot_ring_used(r);
    if (used > r->cap || off > used || len > used - off) return 0;
    sot_ring__copy_out(r, atomic_load_explicit(&r->ack->head, memory_order_relaxed) + off, buf, len);
    return len;
}

/* >0: longitud del registro copiado.  0: no hay registro completo.
 * -1: registro inválido (se descartó lo pendiente).  -2: registro vacío, consumido. */
static inline int sot_ring_get_rec(sot_ring_t *r, void *rec, uint32_t max)
{
    uint32_t len;
    if (sot_ring_used(r) > r->cap) {
        sot_ring__resync(r);
        return -1;
    }
    if (sot_ring_peek(r, 0, &len, 4) != 4) return 0;
    if (len > SOT_REC_MAX || len > max) {
        sot_ring__resync(r);
        return -1;
    }
    if (len != 0 && sot_ring_peek(r, 4, rec, len) != len) return 0;     /* todavía incompleto */
    sot_ring_skip(r, 4 + len);
    return len ? (int)len : -2;
}

/* ------------------------------------------------------------------ */
/* Par bidireccional                                                   */
/* ------------------------------------------------------------------ */

/* Dos anillos, uno por sentido, uno a continuación del otro:
 *
 *   base                                   A -> B: datos       (A rw, B r)
 *   base + data_bytes                      A -> B: página de B (B rw, A r)
 *   base + data_bytes + ACK                B -> A: datos       (B rw, A r)
 *   base + 2 * data_bytes + ACK            B -> A: página de A (A rw, B r)
 */
typedef struct sot_duplex {
    sot_ring_t tx, rx;
} sot_duplex_t;

#define SOT_DUPLEX_SPAN(data_bytes) (2u * (data_bytes) + 2u * SOT_RING_ACK_BYTES)

/* `side` 0 = extremo A, 1 = extremo B. `data_bytes` es el tamaño de la región
 * de datos de UN sentido. */
static inline void sot_duplex_open(sot_duplex_t *d, void *base, size_t data_bytes, int side)
{
    void *a_to_b = base;
    void *b_to_a = (uint8_t *)base + data_bytes + SOT_RING_ACK_BYTES;
    if (side == 0) {
        sot_ring_init(&d->tx, a_to_b, data_bytes);
        sot_ring_attach(&d->rx, b_to_a, data_bytes);
    } else {
        sot_ring_init(&d->tx, b_to_a, data_bytes);
        sot_ring_attach(&d->rx, a_to_b, data_bytes);
    }
}
