/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para sot/ring.h, el anillo de un solo escritor por región.
 *
 * El otro extremo es HOSTIL: el índice que escribe él vale cualquier cosa, y puede valer otra
 * distinta cada vez que se lo lee. Eso se modela reemplazando la lectura atómica: la del índice
 * ajeno devuelve un valor arbitrario en cada llamada; la del propio, lo que hay guardado.
 *
 *   HARNESS_CAPACITY   la capacidad que deduce cada extremo de su mapeo, para CUALQUIER tamaño
 *   HARNESS_CONSUMER   leer, espiar y sacar registros con el productor hostil
 *   HARNESS_PRODUCER   escribir bytes y registros con el consumidor hostil
 *   HARNESS_FIFO       los dos honestos: lo que entra sale igual, en orden, en cualquier posición
 *                      de los índices (también cuando dan la vuelta a 2^32)
 *   HARNESS_DUPLEX     las cuatro regiones de un par no se pisan y las dos puntas coinciden
 *
 * Qué se comprueba:
 *   R1  ningún acceso cae fuera de la región de datos, de la página de índice ni del buffer de
 *       quien llama. Las dos regiones del anillo son objetos separados, del tamaño exacto: en
 *       el sistema son contiguas y un desborde de una caería en la otra.
 *   R2  un extremo no escribe nunca la región del otro.
 *   R3  lo que se devuelve está acotado, y los índices propios se mueven exactamente lo dicho.
 *   R4  un índice imposible se detecta y se descarta lo pendiente (consumidor), o no se escribe
 *       nada (productor).
 *   R5  FIFO: dos registros seguidos salen iguales y en el mismo orden.
 *
 * Cotas: CAP bytes de datos (run.py corre varias, potencias de 2 y no) y registros de hasta
 * CAP + 8 bytes. El sistema usa anillos de 4 a 28 KiB: el código es el mismo y toda posición se
 * enmascara con la capacidad, pero eso es un argumento, no algo que CBMC haya comprobado.
 * El modelo es secuencialmente consistente: que las barreras alcancen en la memoria débil de
 * AArch64 y RISC-V NO se comprueba acá ni en ningún otro lado.
 */
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

uint32_t nondet_u32(void);
size_t nondet_size(void);
bool nondet_bool(void);

static const void *hostile_index;       /* el índice que escribe el otro extremo; NULL: los dos honestos */
static uint32_t hostile_last;           /* lo último que se leyó de él */
static uint32_t load(const _Atomic uint32_t *p)
{
    if (p == hostile_index) {
        hostile_last = nondet_u32();
        return hostile_last;
    }
    return *p;
}
#undef atomic_load_explicit
#define atomic_load_explicit(p, order) load(p)
#include <sot/ring.h>

#ifndef CAP
#define CAP 16u
#endif
#define DATA_BYTES (SOT_RING_HDR + CAP)
#define BUF (CAP + 8u)          /* más de lo que entra, para que haya pedidos imposibles */

/* Un anillo en cualquier estado, con cada región en su objeto de tamaño exacto. */
static _Alignas(8) uint8_t producer_region[DATA_BYTES];
static sot_ring_ack_t consumer_page;
static sot_ring_t any_ring(void)
{
    sot_ring_t r;
    __CPROVER_havoc_object(producer_region);
    __CPROVER_havoc_object(&consumer_page);
    sot_ring_attach(&r, producer_region, DATA_BYTES);
    r.ack = &consumer_page;
    __CPROVER_assert(r.cap >= 1 && r.cap <= CAP && (r.cap & (r.cap - 1)) == 0, "R1 la capacidad entra en la region");
    return r;
}

#if defined(HARNESS_CAPACITY)
int main(void)
{
    uint32_t v = nondet_u32();
    __CPROVER_assume(v >= 1);
    uint32_t p = sot_ring__pow2_floor(v);
    __CPROVER_assert(p <= v && (p & (p - 1)) == 0 && p > v / 2, "R1 la mayor potencia de 2 que entra");
    return 0;
}

#elif defined(HARNESS_CONSUMER)
int main(void)
{
    sot_ring_t r = any_ring();
    hostile_index = &r.h->tail;
    uint32_t head = r.ack->head, resyncs = r.ack->resyncs, k = nondet_u32(), max = nondet_u32();
    __CPROVER_assume(k < DATA_BYTES && max <= BUF);
    uint8_t before = producer_region[k];
    uint8_t *out = malloc(max);         /* exactamente lo que se dice que hay */
    __CPROVER_assume(out != NULL);

    __CPROVER_assert(sot_ring_used(&r) <= r.cap + 1 && sot_ring_space(&r) <= r.cap, "R3 las cuentas estan acotadas");
#if defined(OP_READ)
    uint32_t n = sot_ring_read(&r, out, max);
    __CPROVER_assert(n <= max && n <= r.cap, "R3 no devuelve mas de lo pedido ni de lo que cabe");
    if (r.ack->resyncs == resyncs) {
        __CPROVER_assert(r.ack->head == head + n, "R3 consume lo que devuelve");
    } else {
        __CPROVER_assert(n == 0 && r.ack->resyncs == resyncs + 1 && r.ack->head == hostile_last, "R4 descarta lo pendiente");
    }
#elif defined(OP_PEEK)
    uint32_t off = nondet_u32();
    uint32_t n = sot_ring_peek(&r, off, out, max);
    __CPROVER_assert(n == 0 || (n == max && off <= r.cap && n <= r.cap - off), "R3 todo o nada, dentro de lo que cabe");
    __CPROVER_assert(r.ack->head == head && r.ack->resyncs == resyncs, "R3 espiar no consume");
#else
    int n = sot_ring_get_rec(&r, out, max);
    __CPROVER_assert(n >= -2 && (n <= 0 || ((uint32_t)n <= max && (uint32_t)n <= SOT_REC_MAX && (uint32_t)n + 4 <= r.cap)),
                     "R3 un registro entra en el buffer de quien lo pide");
    if (n == -1) {
        __CPROVER_assert(r.ack->resyncs == resyncs + 1 && r.ack->head == hostile_last, "R4 descarta lo pendiente");
    } else {
        __CPROVER_assert(r.ack->resyncs == resyncs && r.ack->head == head + (n == 0 ? 0u : n == -2 ? 4u : 4u + (uint32_t)n),
                         "R3 consume exactamente el registro");
    }
#endif
    __CPROVER_assert(producer_region[k] == before, "R2 el consumidor no escribe la region del productor");
    return 0;
}

#elif defined(HARNESS_PRODUCER)
int main(void)
{
    sot_ring_t r = any_ring();
    hostile_index = &r.ack->head;
    uint32_t tail = r.h->tail, dropped = r.h->dropped, magic = r.h->magic, hint = r.h->cap_hint;
    uint32_t len = nondet_u32(), k = nondet_u32();
    sot_ring_ack_t page = { r.ack->head, r.ack->resyncs };
#if defined(OP_WRITE)
    __CPROVER_assume(len <= BUF);
    const uint32_t extra = 0;
#else
    __CPROVER_assume(len <= BUF || len > SOT_REC_MAX);
    const uint32_t extra = 4;
#endif
    uint8_t src[BUF];
#if defined(OP_WRITE)
    bool ok = sot_ring_write(&r, src, len);
    __CPROVER_assert(r.h->dropped == dropped, "R3 escribir bytes no toca el contador de descartes");
#else
    bool ok = sot_ring_put_rec(&r, src, len);
    __CPROVER_assert(r.h->dropped == dropped + (ok ? 0u : 1u), "R3 cada registro descartado se cuenta, y solo esos");
#endif
    __CPROVER_assert(r.h->tail == tail + (ok ? len + extra : 0u), "R3 publica todo o nada");
    __CPROVER_assert(!ok || len + extra <= r.cap, "R4 lo que no entra no se escribe");
    if (ok && k < len) {
        __CPROVER_assert(r.data[(tail + extra + k) & (r.cap - 1)] == src[k], "R3 lo publicado es lo que se dio");
    }
    __CPROVER_assert(r.h->magic == magic && r.h->cap_hint == hint, "R3 el encabezado queda como estaba");
    __CPROVER_assert(consumer_page.head == page.head && consumer_page.resyncs == page.resyncs,
                     "R2 el productor no escribe la pagina del consumidor");
    return 0;
}

#elif defined(HARNESS_FIFO)
int main(void)
{
    sot_ring_t r = any_ring();
    r.h->tail = r.ack->head;            /* vacío, con los índices en cualquier lugar */
    uint8_t a[BUF], b[BUF], out[BUF];
    uint32_t la = nondet_u32(), lb = nondet_u32(), k = nondet_u32();
    __CPROVER_assume(la >= 1 && la <= CAP && lb >= 1 && lb <= CAP);
    bool a_in = sot_ring_put_rec(&r, a, la);
    __CPROVER_assert(a_in == (la + 4 <= r.cap), "R5 en un anillo vacio entra todo registro que cabe");
    if (!a_in) return 0;
    bool b_in = sot_ring_put_rec(&r, b, lb);
    __CPROVER_assert(b_in == (la + lb + 8 <= r.cap), "R5 y el segundo si todavia hay lugar");
    __CPROVER_assert(sot_ring_get_rec(&r, out, BUF) == (int)la, "R5 sale primero el primero");
    __CPROVER_assert(k >= la || out[k] == a[k], "R5 y sale igual");
    if (b_in) {
        __CPROVER_assert(sot_ring_get_rec(&r, out, BUF) == (int)lb, "R5 despues el segundo");
        __CPROVER_assert(k >= lb || out[k] == b[k], "R5 igual tambien");
    }
    __CPROVER_assert(sot_ring_get_rec(&r, out, BUF) == 0 && sot_ring_used(&r) == 0, "R5 y no queda nada");
    return 0;
}

#elif defined(HARNESS_DUPLEX)
int main(void)
{
    size_t data_bytes = nondet_size();
    __CPROVER_assume(data_bytes > SOT_RING_HDR && data_bytes <= 0x100000u && data_bytes % 8 == 0);
    uint8_t *base = malloc(SOT_DUPLEX_SPAN(data_bytes));
    __CPROVER_assume(base != NULL);
    sot_duplex_t a, b;
    sot_duplex_open(&a, base, data_bytes, 0);
    sot_duplex_open(&b, base, data_bytes, 1);
    __CPROVER_assert(a.tx.h == b.rx.h && a.tx.ack == b.rx.ack && a.rx.h == b.tx.h && a.rx.ack == b.tx.ack && a.tx.cap == b.rx.cap,
                     "R1 lo que un extremo escribe es lo que el otro lee");
    __CPROVER_assert((uint8_t *)a.tx.h == base && a.tx.data + a.tx.cap <= (uint8_t *)a.tx.ack
                         && (uint8_t *)a.tx.ack + SOT_RING_ACK_BYTES == (uint8_t *)a.rx.h
                         && a.rx.data + a.rx.cap <= (uint8_t *)a.rx.ack
                         && (uint8_t *)a.rx.ack + SOT_RING_ACK_BYTES == base + SOT_DUPLEX_SPAN(data_bytes),
                     "R1 las cuatro regiones van una despues de otra, sin pisarse, y llenan el par");
    return 0;
}

#else
#error "elegir un arnes"
#endif
