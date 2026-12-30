/* SPDX-License-Identifier: MIT
 * sot/ring.h · anillo SPSC de bytes sobre una región de memoria compartida.
 *
 * Contrato (v0.1):
 *  - Exactamente un productor y un consumidor, en PDs distintos.
 *  - El productor solo escribe `tail` y datos; el consumidor solo escribe `head`.
 *  - Ninguno confía en el índice del otro: toda lectura del índice ajeno se
 *    acota contra `cap` local (no la del encabezado) antes de usarse.
 *  - Los registros (`sot_ring_put_rec`) son todo-o-nada: o entra el registro
 *    completo o no entra nada.
 *
 * Límite conocido: en v0.1 ambos extremos mapean la región `rw`, así que un PD
 * comprometido puede pisar el índice del otro. El daño queda acotado a ese
 * anillo (el otro extremo descarta y resincroniza), pero es denegación de
 * servicio sobre el canal. TODO(clementina): partir cada anillo en una página
 * de productor y otra de consumidor, estilo sDDF estricto (OPEN_PROBLEMS P-04).
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define SOT_RING_MAGIC 0x52544F53u /* "SOTR" */
#define SOT_RING_HDR   64u

typedef struct sot_ring_hdr {
    uint32_t magic;
    uint32_t cap_hint;        /* informativo; nunca se usa para acotar */
    uint32_t _pad0[2];
    volatile uint32_t tail;   /* lo escribe el productor */
    uint32_t _pad1[3];
    volatile uint32_t head;   /* lo escribe el consumidor */
    uint32_t _pad2[3];
    uint32_t dropped;         /* productor: registros descartados por anillo lleno */
    uint32_t _pad3[3];
} sot_ring_hdr_t;

typedef struct sot_ring {
    sot_ring_hdr_t *h;
    uint8_t *data;
    uint32_t cap;             /* potencia de 2, derivada del tamaño del mapeo local */
} sot_ring_t;

static inline uint32_t sot_ring__pow2_floor(uint32_t v)
{
    uint32_t p = 1;
    while ((p << 1) != 0 && (p << 1) <= v) p <<= 1;
    return p;
}

/* `init` lo llama el productor (pone el encabezado); `attach` el consumidor. */
static inline void sot_ring_attach(sot_ring_t *r, void *base, size_t bytes)
{
    r->h = (sot_ring_hdr_t *)base;
    r->data = (uint8_t *)base + SOT_RING_HDR;
    r->cap = sot_ring__pow2_floor((uint32_t)(bytes - SOT_RING_HDR));
}

static inline void sot_ring_init(sot_ring_t *r, void *base, size_t bytes)
{
    sot_ring_attach(r, base, bytes);
    r->h->magic = SOT_RING_MAGIC;
    r->h->cap_hint = r->cap;
}

static inline uint32_t sot_ring_used(const sot_ring_t *r)
{
    uint32_t t = __atomic_load_n(&r->h->tail, __ATOMIC_ACQUIRE);
    uint32_t h = __atomic_load_n(&r->h->head, __ATOMIC_ACQUIRE);
    uint32_t u = t - h;
    return u > r->cap ? r->cap + 1 : u;   /* > cap: índices corruptos */
}

static inline uint32_t sot_ring_space(const sot_ring_t *r)
{
    uint32_t u = sot_ring_used(r);
    return u > r->cap ? 0 : r->cap - u;
}

static inline bool sot_ring_write(sot_ring_t *r, const void *buf, uint32_t len)
{
    if (len > sot_ring_space(r)) return false;
    uint32_t t = r->h->tail;
    const uint8_t *p = (const uint8_t *)buf;
    for (uint32_t i = 0; i < len; i++) r->data[(t + i) & (r->cap - 1)] = p[i];
    __atomic_store_n(&r->h->tail, t + len, __ATOMIC_RELEASE);
    return true;
}

/* Devuelve bytes leídos (0..max). Si los índices están corruptos, descarta. */
static inline uint32_t sot_ring_read(sot_ring_t *r, void *buf, uint32_t max)
{
    uint32_t u = sot_ring_used(r);
    uint32_t h = r->h->head;
    if (u > r->cap) {
        __atomic_store_n(&r->h->head, __atomic_load_n(&r->h->tail, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
        return 0;
    }
    if (u > max) u = max;
    uint8_t *p = (uint8_t *)buf;
    for (uint32_t i = 0; i < u; i++) p[i] = r->data[(h + i) & (r->cap - 1)];
    __atomic_store_n(&r->h->head, h + u, __ATOMIC_RELEASE);
    return u;
}

static inline uint32_t sot_ring_peek(const sot_ring_t *r, uint32_t off, void *buf, uint32_t len)
{
    uint32_t u = sot_ring_used(r);
    if (u > r->cap || off + len > u) return 0;
    uint32_t h = r->h->head + off;
    uint8_t *p = (uint8_t *)buf;
    for (uint32_t i = 0; i < len; i++) p[i] = r->data[(h + i) & (r->cap - 1)];
    return len;
}

static inline void sot_ring_skip(sot_ring_t *r, uint32_t len)
{
    __atomic_store_n(&r->h->head, r->h->head + len, __ATOMIC_RELEASE);
}

/* Registros: [u32 len][payload], len <= SOT_REC_MAX. */
#define SOT_REC_MAX 2048u

static inline bool sot_ring_put_rec(sot_ring_t *r, const void *rec, uint32_t len)
{
    if (len > SOT_REC_MAX || len + 4 > sot_ring_space(r)) {
        r->h->dropped++;
        return false;
    }
    uint32_t t = r->h->tail;
    const uint8_t *l = (const uint8_t *)&len, *p = (const uint8_t *)rec;
    for (uint32_t i = 0; i < 4; i++) r->data[(t + i) & (r->cap - 1)] = l[i];
    for (uint32_t i = 0; i < len; i++) r->data[(t + 4 + i) & (r->cap - 1)] = p[i];
    __atomic_store_n(&r->h->tail, t + 4 + len, __ATOMIC_RELEASE);
    return true;
}

/* >0: longitud del registro copiado; 0: vacío; <0: registro inválido (se resincroniza). */
static inline int sot_ring_get_rec(sot_ring_t *r, void *rec, uint32_t max)
{
    uint32_t len;
    if (sot_ring_peek(r, 0, &len, 4) != 4) {
        if (sot_ring_used(r) > r->cap) sot_ring_read(r, rec, 0);
        return 0;
    }
    if (len > SOT_REC_MAX || len > max) {
        __atomic_store_n(&r->h->head, __atomic_load_n(&r->h->tail, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
        return -1;
    }
    if (sot_ring_peek(r, 4, rec, len) != len && len != 0) return 0; /* aún incompleto */
    sot_ring_skip(r, 4 + len);
    return (int)len ? (int)len : -2; /* -2: registro vacío, consumido */
}

/* Par bidireccional en una sola región: primera mitad a->b, segunda b->a. */
typedef struct sot_duplex {
    sot_ring_t tx, rx;
} sot_duplex_t;

/* `side` 0 = extremo A (transmite por la primera mitad), 1 = extremo B. */
static inline void sot_duplex_open(sot_duplex_t *d, void *base, size_t bytes, int side)
{
    void *a = base, *b = (uint8_t *)base + bytes / 2;
    if (side == 0) { sot_ring_init(&d->tx, a, bytes / 2); sot_ring_attach(&d->rx, b, bytes / 2); }
    else           { sot_ring_init(&d->tx, b, bytes / 2); sot_ring_attach(&d->rx, a, bytes / 2); }
}
