/* Host test: cc -I include src/test/bytepipe_ring_unit/bytepipe_ring_unit.c -o /tmp/bpr && /tmp/bpr
 *
 * Las dos propiedades del ANILLO que no son del deframer (ese tiene su propio
 * test en bytepipe_frame_unit):
 *
 *   1. COPIA · los dos memcpy que reemplazaron al bucle byte-a-byte entregan lo
 *      mismo, incluido el caso que pueden romper: una escritura que arranca
 *      cerca del final del buffer y CRUZA al principio.
 *   2. CRUCE DE 2^32 · el cursor uint32 sigue mapeando posiciones a offsets de
 *      la misma forma a los dos lados del wrap.
 */
#include <sotnet/bytepipe.h>
#include <stdio.h>
#include <assert.h>

static bytepipe_ring_t ring;
static uint8_t src[70000], dst[70000];

/* ---- 1 · la copia de dos memcpy ---------------------------------------- */
static int test_copy(void)
{
    for (unsigned i = 0; i < sizeof src; ++i) src[i] = (uint8_t)(i * 31u + 7u);

    /* Tamanos a los dos lados del umbral del camino rapido (16): por debajo la
     * copia sigue siendo un bucle porque memcpy pierde ahi -- medido, con n=1
     * es el doble de lento. */
    const uint32_t sizes[] = { 1, 2, 15, 16, 17, 1024, 4096,
                               BYTEPIPE_DATA_BYTES - 1, BYTEPIPE_DATA_BYTES };
    for (unsigned k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
        bytepipe_producer_init(&ring);
        uint32_t rd = 0, n = sizes[k];
        assert(bytepipe_push(&ring, src, n) == n);
        assert(bytepipe_pull(&ring, &rd, dst, sizeof dst) == n);
        for (uint32_t i = 0; i < n; ++i) assert(dst[i] == src[i]);
    }

    /* El caso que la reescritura puede romper y el bucle no podia: una
     * escritura que ARRANCA cerca del final y cruza al principio, o sea la que
     * se parte en dos memcpy. Se barre el borde entero. */
    for (uint32_t start = BYTEPIPE_DATA_BYTES - 40;
         start < BYTEPIPE_DATA_BYTES + 40; ++start) {
        bytepipe_producer_init(&ring);
        ring.w = start;
        uint32_t rd = start, n = 100;
        bytepipe_push(&ring, src, n);
        assert(bytepipe_pull(&ring, &rd, dst, sizeof dst) == n);
        for (uint32_t i = 0; i < n; ++i) {
            if (dst[i] != src[i]) {
                fprintf(stderr, "FALLA: cruce del final roto en start=%u byte=%u\n",
                        start, i);
                return 1;
            }
        }
    }
    return 0;
}

/* ---- 2 · el cruce de 2^32 ----------------------------------------------- */
/* offset(p) = (p mod 2^32) mod D. El anillo necesita que dos posiciones EN
 * VUELO (separadas por menos de D) nunca compartan offset. Con D = 65472 eso se
 * rompia justo en el cruce:
 *
 *     offset(2^32 - 4096) = (2^32 - 4096) mod 65472 = 0
 *     offset(2^32)        = 0            mod 65472 = 0
 *
 * a 4096 bytes de distancia en vez de 65472, asi que un byte escrito y todavia
 * NO LEIDO se pisaba 4096 bytes despues. Medido contra el tamano viejo: 4080
 * bytes corruptos, el primero en +55904.
 *
 * Hace falta dejar datos EN VUELO cruzando el limite. Una primera version de
 * esta sonda empujaba y drenaba en lockstep -- nada quedaba en vuelo, no
 * reproducia nada, y reportaba cero corruptos contra el tamano VIEJO. */
static int test_wrap(void)
{
    enum { INFLIGHT = 60000 };          /* < D · cruza sin lapear */
    for (unsigned i = 0; i < INFLIGHT; ++i) src[i] = (uint8_t)(i * 131u + 17u);

    bytepipe_producer_init(&ring);
    uint32_t start = (uint32_t)(0u - (INFLIGHT / 2));   /* mitad y mitad del cruce */
    ring.w = start;
    uint32_t rd = start;

    for (unsigned off = 0; off < INFLIGHT; off += 1000)
        bytepipe_push(&ring, src + off, 1000);          /* TODO en vuelo, sin drenar */

    uint32_t got = bytepipe_pull(&ring, &rd, dst, INFLIGHT);
    if (got != INFLIGHT) {
        fprintf(stderr, "FALLA: pull corto tras el cruce: %u de %u\n", got, INFLIGHT);
        return 1;
    }
    unsigned corrupt = 0, first_bad = 0;
    for (unsigned i = 0; i < INFLIGHT; ++i)
        if (dst[i] != src[i]) { if (!corrupt) first_bad = i; ++corrupt; }
    if (corrupt) {
        fprintf(stderr, "FALLA: %u bytes corruptos al cruzar 2^32 (primero en +%u)\n",
                corrupt, first_bad);
        return 1;
    }
    return 0;
}

int main(void)
{
    /* La razon de fondo, afirmada donde alguien que toque el tamano la vea. */
    assert((4294967296ULL % (unsigned long long)BYTEPIPE_DATA_BYTES) == 0ULL);
    if (test_copy()) return 1;
    if (test_wrap()) return 1;
    fprintf(stderr, "bytepipe_ring_unit OK (D=%u)\n", (unsigned)BYTEPIPE_DATA_BYTES);
    return 0;
}
