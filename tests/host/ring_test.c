/* SPDX-License-Identifier: MIT
 * Prueba de host de sot/ring.h.
 *
 * Lo central: cada extremo opera sobre SU vista de la memoria, con los mismos
 * permisos que le da el SDF. La región de datos es de solo lectura para el
 * consumidor y la página de acuse es de solo lectura para el productor
 * (dos mapeos del mismo memfd con mprotect). Si el código de un extremo
 * intentara escribir lo que no le toca, el proceso muere con SIGSEGV y la
 * prueba falla: "un solo escritor" se comprueba contra la MMU del host, no
 * leyendo el código.
 *
 * Además: orden y contenido tras muchas vueltas del anillo, registros
 * todo-o-nada, y un productor hostil que publica índices imposibles.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <sot/ring.h>

#define DATA 0x3000u
#define SPAN SOT_DUPLEX_SPAN(DATA)

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

/* Dos vistas de la misma memoria, con los permisos de cada extremo de un par. */
static void *view_a, *view_b;

static void protect(void *base, size_t off, size_t len, int writable)
{
    if (mprotect((char *)base + off, len, writable ? PROT_READ | PROT_WRITE : PROT_READ) != 0) {
        perror("mprotect");
        _exit(2);
    }
}

static void make_views(void)
{
    int fd = memfd_create("sot-ring-test", 0);
    if (fd < 0 || ftruncate(fd, SPAN) != 0) {
        perror("memfd");
        _exit(2);
    }
    view_a = mmap(NULL, SPAN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    view_b = mmap(NULL, SPAN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    /* Disposición de un par: datos a2b | ack a2b | datos b2a | ack b2a */
    size_t ack = SOT_RING_ACK_BYTES;
    protect(view_a, DATA, ack, 0);                  /* A no escribe el acuse de B */
    protect(view_a, DATA + ack, DATA, 0);           /* A no escribe los datos de B */
    protect(view_b, 0, DATA, 0);                    /* B no escribe los datos de A */
    protect(view_b, 2 * DATA + ack, ack, 0);        /* B no escribe el acuse de A */
}

static void on_segv(int sig)
{
    (void)sig;
    static const char msg[] = "FALLA: un extremo escribio una region que no es suya (SIGSEGV)\n";
    if (write(1, msg, sizeof msg - 1) < 0) {
    }
    _exit(1);
}

static void test_duplex_stream(void)
{
    sot_duplex_t a, b;
    sot_duplex_open(&a, view_a, DATA, 0);
    sot_duplex_open(&b, view_b, DATA, 1);

    /* Muchas vueltas en los dos sentidos, con tamaños que no dividen la capacidad. */
    uint8_t out[97], in[97];
    uint32_t sent = 0, got = 0;
    for (int round = 0; round < 2000; round++) {
        for (unsigned i = 0; i < sizeof out; i++) {
            out[i] = (uint8_t)(sent + i);
        }
        if (sot_ring_write(&a.tx, out, sizeof out)) sent += sizeof out;
        if (round % 3 != 0) {
            uint32_t n = sot_ring_read(&b.rx, in, sizeof in);
            for (uint32_t i = 0; i < n; i++) {
                if (in[i] != (uint8_t)(got + i)) {
                    CHECK(0, "a->b: byte fuera de orden");
                    return;
                }
            }
            got += n;
        }
        /* y el sentido contrario al mismo tiempo */
        uint32_t word = (uint32_t)round, back = 0;
        CHECK(sot_ring_write(&b.tx, &word, 4), "b->a: escritura");
        CHECK(sot_ring_read(&a.rx, &back, 4) == 4 && back == word, "b->a: lectura");
    }
    uint32_t n;
    while ((n = sot_ring_read(&b.rx, in, sizeof in)) > 0) {
        got += n;
    }
    CHECK(got == sent && sent > 3 * a.tx.cap, "a->b: llego todo lo enviado, tras varias vueltas");
}

static void test_records(void)
{
    sot_duplex_t a, b;
    memset(view_a, 0, DATA);                        /* A puede limpiar su región de datos */
    memset((char *)view_a + 2 * DATA + SOT_RING_ACK_BYTES, 0, 64);
    memset((char *)view_b + DATA, 0, 64);
    memset((char *)view_b + DATA + SOT_RING_ACK_BYTES, 0, DATA);
    sot_duplex_open(&a, view_a, DATA, 0);
    sot_duplex_open(&b, view_b, DATA, 1);

    uint8_t rec[1500], back[SOT_REC_MAX];
    memset(rec, 0x5a, sizeof rec);
    int accepted = 0;
    while (sot_ring_put_rec(&a.tx, rec, sizeof rec)) {
        accepted++;
    }
    CHECK(accepted == (int)(a.tx.cap / (sizeof rec + 4)), "entran exactamente los registros que caben");
    CHECK(atomic_load(&a.tx.h->dropped) == 1, "el que no entro se cuenta como descartado");
    CHECK(sot_ring_put_rec(&a.tx, rec, SOT_REC_MAX + 1) == false, "un registro mayor que el maximo no entra");
    int received = 0, len;
    while ((len = sot_ring_get_rec(&b.rx, back, sizeof back)) > 0) {
        CHECK(len == (int)sizeof rec && !memcmp(back, rec, sizeof rec), "registro integro");
        received++;
    }
    CHECK(received == accepted, "salen todos los que entraron, enteros");
    CHECK(sot_ring_put_rec(&a.tx, rec, 0) && sot_ring_get_rec(&b.rx, back, sizeof back) == -2, "registro vacio");
}

/* Un productor comprometido puede escribir lo que quiera en SU región. El
 * consumidor no puede dejarse llevar fuera de su mapeo ni quedar trabado. */
static void test_hostile_producer(void)
{
    sot_duplex_t a, b;
    sot_duplex_open(&a, view_a, DATA, 0);
    sot_duplex_open(&b, view_b, DATA, 1);
    uint8_t buf[64];

    uint32_t before = atomic_load(&b.rx.ack->resyncs);
    atomic_store(&a.tx.h->tail, atomic_load(&b.rx.ack->head) + a.tx.cap + 12345);   /* "hay mas que la capacidad" */
    CHECK(sot_ring_used(&b.rx) == b.rx.cap + 1, "indices imposibles se detectan");
    CHECK(sot_ring_read(&b.rx, buf, sizeof buf) == 0, "no se lee nada de un anillo con indices imposibles");
    CHECK(atomic_load(&b.rx.ack->resyncs) == before + 1, "el descarte queda contado");
    CHECK(sot_ring_used(&b.rx) == 0, "tras descartar, el anillo queda utilizable");

    /* Longitud de registro mentirosa: mayor que el máximo. */
    uint32_t lie = 0x7fffffff;
    CHECK(sot_ring_write(&a.tx, &lie, 4), "escritura cruda del productor");
    CHECK(sot_ring_get_rec(&b.rx, buf, sizeof buf) == -1, "longitud de registro imposible se rechaza");
    CHECK(sot_ring_used(&b.rx) == 0, "y se descarta lo pendiente");

    /* Longitud creíble pero sin los datos: no es un registro todavía, y no se consume. */
    uint32_t partial = 40;
    CHECK(sot_ring_write(&a.tx, &partial, 4), "encabezado sin cuerpo");
    CHECK(sot_ring_get_rec(&b.rx, buf, sizeof buf) == 0, "registro incompleto: se espera");
    CHECK(sot_ring_used(&b.rx) == 4, "y no se consumio nada");

    /* El consumidor acota con la capacidad de SU mapeo, no con la que diga el encabezado. */
    a.tx.h->cap_hint = 0x40000000;
    CHECK(b.rx.cap == sot_ring__pow2_floor(DATA - SOT_RING_HDR), "cap_hint del productor no cambia la cota del consumidor");
}

int main(void)
{
    signal(SIGSEGV, on_segv);
    make_views();
    test_duplex_stream();
    test_records();
    test_hostile_producer();
    printf(fails ? "ring_test: %d fallas\n"
                 : "ring_test: ok (cada extremo con sus permisos de mapeo; flujo, registros y productor hostil)\n", fails);
    return fails != 0;
}
