/* SPDX-License-Identifier: MIT
 * Prueba de host de core/sotfs/store.c sobre el sotDB de verdad.
 *
 * Enlaza la misma biblioteca que el PD (core/sotdb/ffi, compilada para el
 * host, en su variante con sonda de pánico) y el mismo store.c, y pone en
 * lugar del disco una imagen en memoria a la que se le puede pedir que falle:
 * cortar la luz en cualquier operación (con la escritura en curso perdida o a
 * medio llegar), fallar una sola vez, cambiar un bit, o volver atrás.
 *
 * Qué prueba: las claves y el troceo; que un corte en CADA operación del
 * dispositivo deja, al reabrir, el estado anterior entero o el nuevo entero;
 * que un bit cambiado en una página del árbol se detecta al verificar y nunca
 * se entrega un dato incorrecto; qué pasa (y qué no se detecta) cuando un
 * superbloque o el disco entero vuelven atrás; las generaciones fijadas; el
 * borde con C (reentrada, punteros nulos, pánico) y cuánta pila usa todo esto.
 *
 * Qué NO prueba: el motor contra un disco que reordena o pierde escrituras
 * entre barreras (eso es `make -C core/sotdb test`, con su disco hostil), ni
 * el camino real de bloques del PD (eso es tests/persist_two_boots.py). Acá
 * cada escritura que el dispositivo acepta queda escrita en el momento, que es
 * como se comporta el adaptador del PD (escribe y relee).
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "sha256.h"
#include "store.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s (linea %d)\n", msg, __LINE__); fails++; } } while (0)

/* ------------------------------------------------------------------ */
/* El dispositivo: una imagen en memoria, con las fallas que se le piden */
/* ------------------------------------------------------------------ */

#define ZONE_PAGES 512u
#define SECTOR 512u
#define NEVER (-1L)

typedef uint8_t image_t[ZONE_PAGES][SOTDB_PAGE_SIZE];

static image_t image;
static struct {
    uint64_t pages;             /* páginas que existen: más allá, error */
    long fail_at;               /* la operación número tal falla (NEVER: ninguna) */
    bool transient;             /* falla esa sola; si no, además se corta la luz */
    long torn_sectors;          /* de la escritura que falla llegan igual estos sectores */
    bool failing_now;           /* la operación en curso es la que falla */
    bool powered_off;
    long ops;
    unsigned long writes, barriers, out_of_range;
    bool reenter;               /* la próxima lectura vuelve a llamar a sotDB */
    int reentered_rc;
} dev = { .pages = ZONE_PAGES, .fail_at = NEVER };

static void dev_reset(void)
{
    dev.fail_at = NEVER;
    dev.transient = false;
    dev.torn_sectors = 0;
    dev.powered_off = false;
    dev.ops = 0;
}

/* ¿Esta operación falla? Si no es una falla pasajera, se corta la luz. */
static bool dev_fails_now(void)
{
    dev.failing_now = false;
    if (dev.powered_off) return true;
    if (dev.ops++ != dev.fail_at) return false;
    dev.failing_now = true;
    dev.powered_off = !dev.transient;
    return true;
}

int sotdb_dev_read(uint64_t page_no, uint8_t *buf)
{
    if (dev.reenter) {
        dev.reenter = false;
        dev.reentered_rc = sotdb_begin();
    }
    if (page_no >= dev.pages) {
        dev.out_of_range++;
        return -1;
    }
    if (dev_fails_now()) return -1;
    memcpy(buf, image[page_no], SOTDB_PAGE_SIZE);
    return 0;
}

int sotdb_dev_write(uint64_t page_no, const uint8_t *buf)
{
    if (page_no >= dev.pages) {
        dev.out_of_range++;
        return -1;
    }
    if (dev_fails_now()) {
        if (dev.failing_now) {
            memcpy(image[page_no], buf, (size_t)dev.torn_sectors * SECTOR);
        }
        return -1;
    }
    memcpy(image[page_no], buf, SOTDB_PAGE_SIZE);
    dev.writes++;
    return 0;
}

int sotdb_dev_barrier(void)
{
    if (dev_fails_now()) return -1;
    dev.barriers++;
    return 0;
}

/* Qué hace esta prueba cuando el motor entra en pánico: lo decide cada caso. */
static enum { PANIC_EXIT, PANIC_RETURN } panic_mode;

void sotdb_host_panic(const uint8_t *file, uint32_t file_len, uint32_t line)
{
    bool located = file_len >= 6 && !memcmp(file + file_len - 6, "raw.rs", 6) && line > 0;
    if (panic_mode == PANIC_EXIT) {
        _exit(located ? 42 : 43);
    }
}

/* La variante de prueba de la biblioteca: un pánico a pedido. */
void sotdb_panic_probe(void);
/* La biblioteca no trae la rutina de desenrollado de Rust (se compila con panic=abort) y
 * el enlazador del host pide el símbolo igual: nunca se llama. */
void rust_eh_personality(void)
{
}

/* ------------------------------------------------------------------ */
/* Contenido de prueba                                                 */
/* ------------------------------------------------------------------ */

static store_t st;
static uint8_t big_a[11000], big_b[3000], big_c[STORE_BLOB_MAX], got[STORE_BLOB_MAX + 16];

static void fill(uint8_t *out, uint32_t len, uint32_t seed)
{
    for (uint32_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(seed * 131 + i * 7 + (i >> 8) * 13);
    }
}

/* El `.mrepro` de prueba número n: su longitud y sus bytes dependen de n. */
static uint32_t artifact(uint32_t n, uint8_t *out)
{
    uint32_t len = 64 + (n * 53) % 520;
    fill(out, len, n + 1000);
    memcpy(out, "MRP-PRUEBA", 10);
    out[10] = (uint8_t)n;
    return len;
}

static bool mrepro_is(uint64_t seq, uint32_t n)
{
    uint8_t want[STORE_MREPRO_MAX], have[STORE_MREPRO_MAX];
    uint32_t len = 0, want_len = artifact(n, want);
    return store_mrepro_get(&st, seq, have, sizeof have, &len) == STORE_OK && len == want_len && !memcmp(have, want, len);
}

static bool put_artifacts(uint32_t first, uint32_t count)
{
    uint8_t a[STORE_MREPRO_MAX];
    for (uint32_t n = first; n < first + count; n++) {
        uint64_t seq = 0;
        if (store_mrepro_put(&st, a, artifact(n, a), &seq) != STORE_OK || seq != n + 1) return false;
    }
    return true;
}

/* El blob `name` se lee, verifica y es exactamente `data`. */
static bool blob_is(const char *name, const uint8_t *data, uint32_t len)
{
    store_blob_info_t info;
    uint8_t digest[32];
    uint32_t out_len = 0;
    mc_sha256(data, len, digest);
    return store_blob_get(&st, name, got, sizeof got, &out_len, &info) == STORE_OK && out_len == len && info.len == len
           && !memcmp(got, data, len) && !memcmp(info.sha256, digest, 32);
}

static bool verifies(void)
{
    sotdb_info_t info;
    return store_verify(&st, -1, &info) == STORE_OK;
}

/* Cuántas claves empiezan con `prefix`, contadas con sotdb_scan (sin pasar por store.c). */
static unsigned keys_with_prefix(const char *prefix)
{
    uint8_t key[SOTDB_KEY_MAX], val[SOTDB_VAL_MAX];
    uint32_t key_len = (uint32_t)strlen(prefix), val_len = 0;
    unsigned n = 0;
    memcpy(key, prefix, key_len);
    int inclusive = 1;
    while (sotdb_scan(key, key_len, inclusive, key, sizeof key, &key_len, val, sizeof val, &val_len) == 1) {
        if (key_len < strlen(prefix) || memcmp(key, prefix, strlen(prefix)) != 0) break;
        inclusive = 0;
        n++;
    }
    return n;
}

static void fresh(uint64_t pages)
{
    memset(image, 0, sizeof image);
    dev_reset();
    dev.pages = pages;
    if (store_format(&st, pages) != STORE_OK) {
        printf("FALLA: no se pudo formatear la zona de prueba\n");
        exit(1);
    }
}

/* "Reiniciar": vuelve la luz y se abre de nuevo lo que haya en la imagen. */
static store_err_t reboot(void)
{
    dev_reset();
    return store_open(&st, dev.pages);
}

/* ------------------------------------------------------------------ */
/* Casos                                                               */
/* ------------------------------------------------------------------ */

static void test_mrepro(void)
{
    uint8_t a[STORE_MREPRO_MAX + 1], out[STORE_MREPRO_MAX];
    uint32_t len = 0;
    uint64_t seq = 0;
    sotdb_info_t before, after;
    fresh(ZONE_PAGES);
    CHECK(st.state == STORE_ST_OPEN && st.formatted && store_mrepro_count(&st) == 0 && st.blobs == 0, "una zona recien formateada esta vacia");
    CHECK(store_mrepro_get(&st, 1, out, sizeof out, &len) == STORE_E_NOTFOUND, "no hay ningun .mrepro todavia");
    store_info(&st, &before);
    CHECK(put_artifacts(0, 30), "treinta .mrepro se guardan, con secuencias 1 a 30");
    store_info(&st, &after);
    CHECK(after.generation == before.generation + 30 && st.stats.commits == 30 && after.keys == 31,
          "cada uno es una transaccion confirmada: una generacion mas, su clave y el contador");
    CHECK(memcmp(before.root, after.root, 32) != 0, "y la raiz cambia con el contenido");
    CHECK(dev.barriers >= 2 * 30, "con sus dos barreras");
    bool all = true;
    for (uint32_t n = 0; n < 30; n++) {
        all = all && mrepro_is(n + 1, n);
    }
    CHECK(all && store_mrepro_count(&st) == 30, "y se leen por su secuencia, byte a byte");
    CHECK(store_mrepro_get(&st, 31, out, sizeof out, &len) == STORE_E_NOTFOUND && store_mrepro_get(&st, 0, out, sizeof out, &len)
          == STORE_E_NOTFOUND, "una secuencia que no existe no se encuentra");
    CHECK(store_mrepro_put(&st, a, 0, &seq) == STORE_E_INVAL && store_mrepro_put(&st, a, sizeof a, &seq) == STORE_E_INVAL
          && store_mrepro_count(&st) == 30, "un artefacto vacio o que no entra en un valor se rechaza y no gasta secuencia");
    CHECK(keys_with_prefix("mrepro/") == 30 && keys_with_prefix("meta/") == 1 && keys_with_prefix("") == 31,
          "las claves son las de store.h: 30 bajo mrepro/ y el contador bajo meta/");

    CHECK(reboot() == STORE_OK && !st.formatted && store_mrepro_count(&st) == 30 && mrepro_is(30, 29) && mrepro_is(1, 0),
          "al reabrir estan los treinta, y la secuencia sigue donde iba");
    CHECK(put_artifacts(30, 1) && mrepro_is(31, 30), "el siguiente es el 31");
    CHECK(verifies(), "el arbol entero verifica");
}

/* Los registros de sotTrace (v1.3): el almacén los guarda de a lotes, sin interpretarlos. */
static void test_trace(void)
{
    uint8_t batch[(STORE_TRACE_BATCH + 1) * STORE_TRACE_BYTES], out[STORE_TRACE_BYTES];
    sotdb_info_t before, after;
    for (uint32_t i = 0; i < sizeof batch; i++) {
        batch[i] = (uint8_t)(i * 7 + i / STORE_TRACE_BYTES);
    }
    fresh(ZONE_PAGES);
    CHECK(store_trace_count(&st) == 0 && store_trace_get(&st, 1, out) == STORE_E_NOTFOUND, "sin registros de sotTrace todavia");
    store_info(&st, &before);
    CHECK(store_trace_put(&st, batch, 5) == STORE_OK && store_trace_count(&st) == 5, "un lote de cinco registros se guarda");
    store_info(&st, &after);
    CHECK(after.generation == before.generation + 1 && after.keys == before.keys + 6,
          "en UNA transaccion: una generacion mas, cinco claves y el contador");
    bool same = true;
    for (uint32_t i = 0; i < 5; i++) {
        same = same && store_trace_get(&st, i + 1, out) == STORE_OK && !memcmp(out, batch + i * STORE_TRACE_BYTES, STORE_TRACE_BYTES);
    }
    CHECK(same, "y cada uno se lee por su posicion, byte a byte, en el orden en que llego");
    CHECK(store_trace_get(&st, 6, out) == STORE_E_NOTFOUND && store_trace_get(&st, 0, out) == STORE_E_NOTFOUND, "una posicion que no existe no se encuentra");
    CHECK(store_trace_put(&st, batch, 0) == STORE_E_INVAL && store_trace_put(&st, batch, STORE_TRACE_BATCH + 1) == STORE_E_INVAL
          && store_trace_count(&st) == 5, "un lote vacio o mas grande que el tope se rechaza y no gasta posiciones");
    CHECK(store_trace_put(&st, batch + 5 * STORE_TRACE_BYTES, STORE_TRACE_BATCH - 5) == STORE_OK && store_trace_count(&st) == STORE_TRACE_BATCH,
          "el lote siguiente sigue donde quedo el anterior");
    CHECK(keys_with_prefix("trace/") == STORE_TRACE_BATCH && keys_with_prefix("meta/") == 1, "las claves son las de store.h: bajo trace/ y su contador");
    CHECK(put_artifacts(0, 2) && store_mrepro_count(&st) == 2 && store_trace_count(&st) == STORE_TRACE_BATCH,
          "los .mrepro y los registros de sotTrace no se pisan: cada uno con su contador");
    CHECK(reboot() == STORE_OK && store_trace_count(&st) == STORE_TRACE_BATCH && store_trace_get(&st, STORE_TRACE_BATCH, out) == STORE_OK
          && !memcmp(out, batch + (STORE_TRACE_BATCH - 1) * STORE_TRACE_BYTES, STORE_TRACE_BYTES),
          "al reabrir estan todos, y la posicion sigue donde iba");
    CHECK(store_trace_put(&st, batch, 1) == STORE_OK && store_trace_count(&st) == STORE_TRACE_BATCH + 1 && verifies(), "y el arbol entero verifica");
}

/* Las cargas de los señuelos (v1.3): lo que mandó quien recibió un señuelo. Una por transacción. */
static void test_payloads(void)
{
    uint8_t in[STORE_MREPRO_MAX + 1], out[STORE_MREPRO_MAX];
    uint32_t len = 0;
    sotdb_info_t before, after;
    for (uint32_t i = 0; i < sizeof in; i++) {
        in[i] = (uint8_t)(i * 13 + 5);
    }
    fresh(ZONE_PAGES);
    CHECK(store_payload_count(&st) == 0 && store_payload_get(&st, 1, out, sizeof out, &len) == STORE_E_NOTFOUND, "sin cargas todavia");
    store_info(&st, &before);
    CHECK(store_payload_put(&st, in, 324) == STORE_OK && store_payload_put(&st, in + 7, 33) == STORE_OK && store_payload_count(&st) == 2,
          "dos cargas se guardan, una larga y una corta");
    store_info(&st, &after);
    CHECK(after.generation == before.generation + 2 && after.keys == before.keys + 3, "cada una en su transaccion: dos claves y el contador");
    CHECK(store_payload_get(&st, 1, out, sizeof out, &len) == STORE_OK && len == 324 && !memcmp(out, in, 324)
          && store_payload_get(&st, 2, out, sizeof out, &len) == STORE_OK && len == 33 && !memcmp(out, in + 7, 33),
          "y se leen por su posicion, byte a byte y con su largo");
    CHECK(store_payload_get(&st, 3, out, sizeof out, &len) == STORE_E_NOTFOUND && store_payload_get(&st, 0, out, sizeof out, &len)
          == STORE_E_NOTFOUND, "una posicion que no existe no se encuentra");
    CHECK(store_payload_put(&st, in, 0) == STORE_E_INVAL && store_payload_put(&st, in, sizeof in) == STORE_E_INVAL
          && store_payload_count(&st) == 2, "una carga vacia o que no entra en un valor se rechaza y no gasta posicion");
    CHECK(keys_with_prefix("payload/") == 2 && keys_with_prefix("meta/") == 1, "las claves son las de store.h: bajo payload/ y su contador");
    CHECK(put_artifacts(0, 1) && store_trace_put(&st, in, 1) == STORE_OK && store_payload_count(&st) == 2 && store_mrepro_count(&st) == 1
          && store_trace_count(&st) == 1, "las tres series (.mrepro, sotTrace y cargas) llevan cada una su cuenta");
    CHECK(reboot() == STORE_OK && store_payload_count(&st) == 2 && store_payload_get(&st, 2, out, sizeof out, &len) == STORE_OK && len == 33,
          "al reabrir estan las dos, y la posicion sigue donde iba");
    CHECK(store_payload_put(&st, in, 10) == STORE_OK && store_payload_count(&st) == 3 && verifies(), "y el arbol entero verifica");
}

static void test_blobs(void)
{
    store_blob_info_t info;
    uint32_t len = 0;
    fresh(ZONE_PAGES);
    fill(big_a, sizeof big_a, 1);
    fill(big_b, sizeof big_b, 2);
    fill(big_c, sizeof big_c, 3);

    CHECK(store_blob_put(&st, "manifiesto.v1", big_a, sizeof big_a) == STORE_OK, "un blob de varios trozos se registra");
    CHECK(blob_is("manifiesto.v1", big_a, sizeof big_a), "y se lee entero, con su SHA-256 verificado");
    CHECK(keys_with_prefix("blob/manifiesto.v1/") == 11 && keys_with_prefix("manifest/") == 1,
          "11000 bytes son 11 trozos (diez de 1024 y uno de 760) y un manifiesto");
    CHECK(store_blob_get(&st, "manifiesto.v1", got, 100, &len, &info) == STORE_OK && len == 100 && !memcmp(got, big_a, 100)
          && info.len == sizeof big_a && info.chunks == 11, "con un buffer chico se entrega el comienzo, y el manifiesto dice el total");
    CHECK(store_blob_get(&st, "no-existe", got, sizeof got, &len, &info) == STORE_E_NOTFOUND && len == 0, "un nombre que no existe no se encuentra");
    CHECK(store_blob_put(&st, "con espacio", big_a, 3) == STORE_E_INVAL && store_blob_put(&st, "", big_a, 3) == STORE_E_INVAL
          && store_blob_put(&st, "a/b", big_a, 3) == STORE_E_INVAL
          && store_blob_put(&st, "123456789012345678901234567890123", big_a, 3) == STORE_E_INVAL, "un nombre invalido se rechaza");
    CHECK(store_blob_put(&st, "12345678901234567890123456789012", big_b, 5) == STORE_OK
          && blob_is("12345678901234567890123456789012", big_b, 5), "un nombre de 32 caracteres, el maximo, entra");

    /* Mismo nombre otra vez: vale el último, y no quedan trozos del anterior. */
    CHECK(store_blob_put(&st, "manifiesto.v1", big_b, sizeof big_b) == STORE_OK && blob_is("manifiesto.v1", big_b, sizeof big_b),
          "registrar de nuevo el mismo nombre con menos contenido deja vigente el ultimo");
    CHECK(keys_with_prefix("blob/manifiesto.v1/") == 3 && st.blobs == 2, "y los trozos que sobraban del anterior se borraron en la misma transaccion");
    CHECK(store_blob_put(&st, "manifiesto.v1", big_a, sizeof big_a) == STORE_OK && blob_is("manifiesto.v1", big_a, sizeof big_a)
          && keys_with_prefix("blob/manifiesto.v1/") == 11, "y con mas contenido, tambien");
    CHECK(store_blob_put(&st, "vacio", big_a, 0) == STORE_OK && blob_is("vacio", big_a, 0) && keys_with_prefix("blob/vacio/") == 0,
          "un blob vacio es un manifiesto sin trozos");
    CHECK(store_blob_put(&st, "exacto", big_a, 2 * STORE_CHUNK) == STORE_OK && blob_is("exacto", big_a, 2 * STORE_CHUNK)
          && keys_with_prefix("blob/exacto/") == 2, "un multiplo exacto del trozo no deja un trozo vacio al final");
    CHECK(store_blob_put(&st, "maximo", big_c, sizeof big_c) == STORE_OK && blob_is("maximo", big_c, sizeof big_c)
          && keys_with_prefix("blob/maximo/") == 64, "el tamaño maximo, 64 KiB, son 64 trozos");
    CHECK(store_blob_put(&st, "pasado", got, STORE_BLOB_MAX + 1) == STORE_E_INVAL, "uno mas grande se rechaza");
    /* Un nombre que es prefijo de otro no se mezcla con él. */
    CHECK(store_blob_put(&st, "exact", big_b, 1500) == STORE_OK && blob_is("exact", big_b, 1500)
          && blob_is("exacto", big_a, 2 * STORE_CHUNK), "un nombre que es prefijo de otro tiene sus propios trozos");

    /* Listado, en orden de nombre. */
    const char *want[] = { "12345678901234567890123456789012", "exact", "exacto", "manifiesto.v1", "maximo", "vacio" };
    char after[STORE_NAME_MAX + 1] = "";
    bool ordered = true;
    for (unsigned i = 0; i < 6; i++) {
        ordered = ordered && store_blob_next(&st, after, &info) == STORE_OK && !strcmp(info.name, want[i]);
        memcpy(after, info.name, sizeof after);
    }
    CHECK(ordered && store_blob_next(&st, after, &info) == STORE_E_NOTFOUND && st.blobs == 6, "los manifiestos se recorren en orden de nombre");

    CHECK(reboot() == STORE_OK && st.blobs == 6 && blob_is("manifiesto.v1", big_a, sizeof big_a) && blob_is("maximo", big_c, sizeof big_c)
          && blob_is("vacio", big_a, 0), "al reabrir estan todos y verifican");
    CHECK(verifies() && dev.out_of_range == 0, "el arbol entero verifica, y nunca se pidio una pagina fuera de la zona");
}

/* Un guion que se corta: deja el almacén en `baseline`, y `step` es la operación que se
 * interrumpe. `settled` dice si lo que quedó es el estado anterior entero o el nuevo entero. */
typedef struct scenario {
    const char *name;
    void (*prepare)(void);
    store_err_t (*step)(void);
    bool (*is_old)(void);
    bool (*is_new)(void);
} scenario_t;

static void prepare_blob(void)
{
    fresh(ZONE_PAGES);
    put_artifacts(0, 6);
    store_blob_put(&st, "imagen", big_a, sizeof big_a);
    store_blob_put(&st, "otro", big_b, 700);
}

static store_err_t step_replace_shorter(void)
{
    return store_blob_put(&st, "imagen", big_b, sizeof big_b);
}

static store_err_t step_replace_longer(void)
{
    return store_blob_put(&st, "otro", big_a, sizeof big_a);
}

static bool others_intact(void)
{
    return store_mrepro_count(&st) >= 6 && mrepro_is(1, 0) && mrepro_is(6, 5) && verifies();
}

static bool imagen_old(void)
{
    return blob_is("imagen", big_a, sizeof big_a) && keys_with_prefix("blob/imagen/") == 11 && blob_is("otro", big_b, 700) && others_intact();
}

static bool imagen_new(void)
{
    return blob_is("imagen", big_b, sizeof big_b) && keys_with_prefix("blob/imagen/") == 3 && blob_is("otro", big_b, 700) && others_intact();
}

static bool otro_old(void)
{
    return blob_is("otro", big_b, 700) && keys_with_prefix("blob/otro/") == 1 && blob_is("imagen", big_a, sizeof big_a) && others_intact();
}

static bool otro_new(void)
{
    return blob_is("otro", big_a, sizeof big_a) && keys_with_prefix("blob/otro/") == 11 && blob_is("imagen", big_a, sizeof big_a) && others_intact();
}

static store_err_t step_mrepro(void)
{
    uint8_t a[STORE_MREPRO_MAX];
    uint64_t seq = 0;
    return store_mrepro_put(&st, a, artifact(6, a), &seq);
}

static bool mrepro_old(void)
{
    return store_mrepro_count(&st) == 6 && blob_is("imagen", big_a, sizeof big_a) && others_intact();
}

static bool mrepro_new(void)
{
    return store_mrepro_count(&st) == 7 && mrepro_is(7, 6) && blob_is("imagen", big_a, sizeof big_a) && others_intact();
}

static const scenario_t SCENARIOS[] = {
    { "reemplazar un blob por uno mas corto", prepare_blob, step_replace_shorter, imagen_old, imagen_new },
    { "reemplazar un blob por uno mas largo", prepare_blob, step_replace_longer, otro_old, otro_new },
    { "agregar un .mrepro", prepare_blob, step_mrepro, mrepro_old, mrepro_new },
};

typedef enum { CUT_LOSES_WRITE, CUT_TEARS_WRITE, FAILS_ONCE } failure_t;

/* Corre `sc->step` haciendo fallar la operación número `at` del dispositivo. Devuelve
 * false cuando `at` ya no cae dentro del paso (el guion terminó de recorrerse). */
static bool interrupt_at(const scenario_t *sc, const image_t *baseline, long at, failure_t how, unsigned *ended_old,
                         unsigned *ended_new)
{
    char what[200];
    memcpy(image, baseline, sizeof image);
    if (reboot() != STORE_OK) {
        CHECK(false, "la imagen de partida abre");
        return false;
    }
    dev.ops = 0;                        /* las operaciones se cuentan desde que empieza el paso */
    dev.fail_at = at;
    dev.transient = how == FAILS_ONCE;
    dev.torn_sectors = how == CUT_TEARS_WRITE ? 3 : 0;
    store_err_t rc = sc->step();
    bool reached = dev.ops > at;
    if (how != FAILS_ONCE) {
        store_err_t opened = reboot();
        snprintf(what, sizeof what, "%s, corte en la operacion %ld: la base vuelve a abrir", sc->name, at);
        CHECK(opened == STORE_OK, what);
    }
    dev_reset();
    bool is_new = sc->is_new();
    bool is_old = !is_new && sc->is_old();
    snprintf(what, sizeof what, "%s, falla en la operacion %ld: queda el estado anterior entero o el nuevo entero", sc->name, at);
    CHECK(is_new || is_old, what);
    snprintf(what, sizeof what, "%s, falla en la operacion %ld: si contesto que quedo, quedo", sc->name, at);
    CHECK(rc != STORE_OK || is_new, what);
    snprintf(what, sizeof what, "%s, falla en la operacion %ld: despues se puede seguir escribiendo", sc->name, at);
    CHECK(st.state == STORE_ST_OPEN && store_blob_put(&st, "despues", big_b, 1300) == STORE_OK && blob_is("despues", big_b, 1300) && verifies(),
          what);
    *ended_new += reached && is_new ? 1u : 0u;
    *ended_old += reached && is_old ? 1u : 0u;
    return reached;
}

static void test_interrupted_writes(void)
{
    static image_t baseline;
    static const char *const HOW[] = { "corte de luz, la escritura en curso se pierde", "corte de luz, la escritura en curso llega a medias",
                                       "una falla pasajera del dispositivo, sin reiniciar" };
    for (unsigned s = 0; s < sizeof SCENARIOS / sizeof SCENARIOS[0]; s++) {
        const scenario_t *sc = &SCENARIOS[s];
        sc->prepare();
        memcpy(baseline, image, sizeof baseline);
        for (unsigned how = 0; how < 3; how++) {
            unsigned ended_old = 0, ended_new = 0;
            long at = 0;
            while (interrupt_at(sc, &baseline, at, (failure_t)how, &ended_old, &ended_new) && at < 5000) {
                at++;
            }
            printf("  %s; %s: %ld puntos de falla (todos), %u terminaron en lo anterior y %u en lo nuevo\n", sc->name, HOW[how], at,
                   ended_old, ended_new);
            CHECK(at > 10 && at < 5000 && ended_old > 0, "el guion se recorrio entero y hubo fallas que dejaron lo anterior");
            CHECK(ended_new == 1, "y deja lo nuevo una sola: la que cae en la barrera final, con el superbloque ya escrito");
        }
    }
}

/* Dónde está, en la imagen, la página que tiene estos bytes. -1 si no aparecen. */
static long page_holding(const uint8_t *needle, size_t len)
{
    for (uint64_t page = 2; page < dev.pages; page++) {
        if (memmem(image[page], SOTDB_PAGE_SIZE, needle, len)) return (long)page;
    }
    return -1;
}

static void build_history(void)
{
    fresh(ZONE_PAGES);
    put_artifacts(0, 40);
    store_blob_put(&st, "imagen", big_a, sizeof big_a);
    store_blob_put(&st, "nota", big_b, 300);
}

/* Lee todo. true si nada de lo que se entregó difiere de lo que se guardó; en `refused`,
 * cuántas lecturas se negaron. */
static bool nothing_wrong_delivered(unsigned *refused)
{
    uint8_t want[STORE_MREPRO_MAX], have[STORE_MREPRO_MAX];
    store_blob_info_t info;
    bool sound = true;
    for (uint32_t n = 0; n < 40; n++) {
        uint32_t len = 0, want_len = artifact(n, want);
        store_err_t rc = store_mrepro_get(&st, n + 1, have, sizeof have, &len);
        *refused += rc != STORE_OK ? 1u : 0u;
        sound = sound && (rc == STORE_E_CORRUPT || (rc == STORE_OK && len == want_len && !memcmp(have, want, len)));
    }
    uint32_t len = 0;
    store_err_t rc = store_blob_get(&st, "imagen", got, sizeof got, &len, &info);
    *refused += rc != STORE_OK ? 1u : 0u;
    sound = sound && (rc == STORE_E_CORRUPT || (rc == STORE_OK && len == sizeof big_a && !memcmp(got, big_a, len)));
    return sound;
}

static void test_bit_flips(void)
{
    static image_t baseline;
    sotdb_info_t info, damaged;
    uint8_t target[STORE_MREPRO_MAX], out[STORE_MREPRO_MAX];
    uint32_t len = 0;
    build_history();
    memcpy(baseline, image, sizeof baseline);
    store_info(&st, &info);
    CHECK(info.height >= 2 && verifies(), "la base de prueba tiene un arbol de mas de un nivel y verifica");

    /* Un bit en la página que guarda un `.mrepro` concreto. */
    artifact(17, target);
    long page = page_holding(target, 40);
    CHECK(page >= 2, "la pagina del .mrepro 18 esta en la imagen");
    uint8_t *where = memmem(image[page], SOTDB_PAGE_SIZE, target, 40);
    where[20] ^= 0x04;
    CHECK(store_mrepro_get(&st, 18, out, sizeof out, &len) == STORE_E_CORRUPT, "un bit cambiado dentro de un .mrepro: no se entrega");
    CHECK(store_verify(&st, -1, &damaged) == STORE_E_CORRUPT && damaged.generation == info.generation && st.stats.corrupt_reads >= 2,
          "y la verificacion del arbol entero lo detecta, lo cuenta y dice que generacion miraba");
    CHECK(reboot() == STORE_OK && store_verify(&st, -1, &damaged) == STORE_E_CORRUPT,
          "al reabrir abre (abrir no recorre el arbol) y verificar lo vuelve a detectar");
    CHECK(mrepro_is(1, 0), "lo que esta en otras paginas se sigue leyendo");
    where[20] ^= 0x04;
    CHECK(verifies() && mrepro_is(18, 17), "restaurado el bit, vuelve a verificar");

    /* Un bit en cada página usada, superbloques incluidos, en tres lugares cada una. */
    unsigned detected = 0, at_open = 0, silent = 0, fell_back = 0, refused = 0, wrong = 0;
    for (uint64_t p = 0; p < info.page_count; p++) {
        for (unsigned k = 0; k < 3; k++) {
            unsigned none = 0;
            memcpy(image, baseline, sizeof image);
            image[p][(p * 977 + k * 1361 + 40) % SOTDB_PAGE_SIZE] ^= (uint8_t)(1u << ((p + k) % 8));
            store_err_t opened = reboot();
            store_info(&st, &damaged);
            if (opened == STORE_OK && damaged.generation != info.generation) {
                /* Era el superbloque vigente: se cae a la generación anterior, entera
                 * (la que todavía no tenía el último blob). */
                bool previous = damaged.generation == info.generation - 1 && verifies() && mrepro_is(40, 39)
                                && blob_is("imagen", big_a, sizeof big_a);
                wrong += previous ? 0u : 1u;
                fell_back++;
            } else if (opened == STORE_OK && verifies()) {
                wrong += nothing_wrong_delivered(&none) && none == 0 ? 0u : 1u;
                silent++;
            } else {
                /* Una página del árbol. Si es una de las que el almacén lee al abrir, queda
                 * dañado (se lee, no se escribe); si no, abre y lo encuentra la verificación. */
                bool damaged_state = opened == STORE_E_CORRUPT && st.state == STORE_ST_DAMAGED;
                wrong += (opened == STORE_OK || damaged_state) && !verifies() && nothing_wrong_delivered(&refused) ? 0u : 1u;
                wrong += damaged_state && store_blob_put(&st, "x", big_b, 3) != STORE_E_STATE ? 1u : 0u;
                at_open += damaged_state ? 1u : 0u;
                detected++;
            }
        }
    }
    printf("  un bit cambiado en cada una de %lu paginas, tres veces: %u detectados (pagina del arbol; %u ya al abrir), %u cayeron a la "
           "generacion anterior (superbloque vigente), %u sin efecto (paginas libres, de la cadena de libres o el superbloque viejo)\n",
           (unsigned long)info.page_count, detected, at_open, fell_back, silent);
    CHECK(wrong == 0, "con un bit cambiado en cualquier pagina nunca se entrega un dato incorrecto, y una base dañada no se escribe");
    CHECK(detected >= 15 && at_open > 0 && at_open < detected && fell_back == 3 && silent > 0 && refused > 0, "y todos los desenlaces aparecen");
    memcpy(image, baseline, sizeof image);
}

static void test_rollback(void)
{
    static image_t older;
    sotdb_info_t before, now, after;
    build_history();
    memcpy(older, image, sizeof older);
    store_info(&st, &before);
    put_artifacts(40, 2);
    store_info(&st, &now);
    CHECK(now.generation == before.generation + 2, "dos transacciones mas");

    /* El superbloque más nuevo vuelve a ser el que había en esa ranura dos generaciones
     * atrás (o se rompe): queda vigente el de la otra ranura, la generación anterior. */
    uint64_t newest_slot = now.generation % 2;
    memcpy(image[newest_slot], older[newest_slot], SOTDB_PAGE_SIZE);
    CHECK(reboot() == STORE_OK, "con el superbloque mas nuevo vuelto atras, la base abre");
    store_info(&st, &after);
    CHECK(after.generation == now.generation - 1 && store_mrepro_count(&st) == 41 && mrepro_is(41, 40) && verifies(),
          "en la generacion anterior, entera y verificable: se pierde la ultima transaccion y nada mas");
    CHECK(memcmp(after.root, now.root, 32) != 0, "y su raiz lo dice: no es la de la generacion que se habia confirmado");

    /* El límite que documentan los README: la zona entera vuelve a un estado anterior
     * coherente. No hay con qué notarlo: ni firma ni contador fuera del disco. */
    memcpy(image, older, sizeof image);
    CHECK(reboot() == STORE_OK && verifies() && store_mrepro_count(&st) == 40, "limite conocido: la zona entera vuelta atras abre y verifica");
    store_info(&st, &after);
    CHECK(after.generation == before.generation && !memcmp(after.root, before.root, 32),
          "limite conocido: es la generacion vieja con su raiz vieja, y nada dentro del disco dice que hubo otra despues");
}

static void test_snapshots(void)
{
    sotdb_info_t pinned, now, checked;
    fresh(ZONE_PAGES);
    put_artifacts(0, 5);
    store_blob_put(&st, "imagen", big_a, sizeof big_a);
    int handle = store_snapshot(&st, &pinned);
    CHECK(handle == 0 && pinned.keys == 6 + 12 && pinned.snapshots == 1, "se fija la generacion confirmada: su numero, sus claves y su raiz");
    put_artifacts(5, 10);
    store_blob_put(&st, "imagen", big_b, sizeof big_b);
    store_info(&st, &now);
    CHECK(now.generation == pinned.generation + 11 && memcmp(now.root, pinned.root, 32) != 0, "despues se sigue escribiendo");
    CHECK(store_verify(&st, handle, &checked) == STORE_OK && checked.generation == pinned.generation && checked.keys == pinned.keys
          && !memcmp(checked.root, pinned.root, 32), "y la generacion fijada sigue entera y verificable, con su raiz");
    CHECK(store_verify(&st, -1, &checked) == STORE_OK && checked.generation == now.generation, "igual que la confirmada");
    CHECK(store_verify(&st, 5, &checked) == STORE_E_NOTFOUND, "un lugar donde no hay nada fijado no se puede verificar");
    for (int i = 1; i < SOTDB_SNAPSHOTS_MAX; i++) {
        CHECK(store_snapshot(&st, &checked) == i, "se pueden fijar hasta ocho");
    }
    CHECK(store_snapshot(&st, &checked) == STORE_E_FULL, "la novena se rechaza");
    CHECK(store_release_all(&st) == 8 && store_release_all(&st) == 0, "soltarlas todas");
    CHECK(store_verify(&st, handle, &checked) == STORE_E_NOTFOUND && store_snapshot(&st, &checked) == 0, "y el lugar vuelve a estar libre");
    CHECK(reboot() == STORE_OK && store_verify(&st, 0, &checked) == STORE_E_NOTFOUND, "una generacion fijada no sobrevive a reabrir");
}

static void test_full_zone(void)
{
    char name[16];
    unsigned stored = 0;
    store_err_t rc = STORE_OK;
    fresh(24);
    while (rc == STORE_OK && stored < 500) {
        snprintf(name, sizeof name, "b%u", stored);
        rc = store_blob_put(&st, name, big_a, 2500);
        stored += rc == STORE_OK ? 1u : 0u;
    }
    CHECK(rc == STORE_E_FULL && stored >= 2 && st.stats.full == 1, "la zona se llena: el blob que no entra se rechaza y se cuenta");
    CHECK(st.state == STORE_ST_OPEN && st.blobs == stored && blob_is("b0", big_a, 2500) && verifies() && dev.out_of_range == 0,
          "lo que entro esta entero, y no se escribio fuera de la zona");
    CHECK(reboot() == STORE_OK && st.blobs == stored && verifies(), "y una zona llena se vuelve a abrir");
    CHECK(store_format(&st, 2) == STORE_E_INVAL && st.state == STORE_ST_CLOSED, "una zona de menos de tres paginas no se formatea");
}

static void test_closed_and_foreign(void)
{
    uint8_t out[64];
    uint32_t len = 0;
    uint64_t seq = 0;
    sotdb_info_t info;
    store_blob_info_t blob;
    memset(image, 0, sizeof image);
    dev_reset();
    dev.pages = ZONE_PAGES;
    dev.writes = 0;
    CHECK(store_open(&st, ZONE_PAGES) == STORE_E_STATE && st.state == STORE_ST_CLOSED && st.why == SOTDB_E_NO_SUPERBLOCK,
          "una zona en blanco no se abre: no hay superbloque, y se dice");
    CHECK(store_mrepro_put(&st, out, 10, &seq) == STORE_E_STATE && store_blob_put(&st, "a", out, 1) == STORE_E_STATE
          && store_blob_get(&st, "a", out, sizeof out, &len, &blob) == STORE_E_STATE && store_verify(&st, -1, &info) == STORE_E_STATE
          && store_snapshot(&st, &info) == STORE_E_STATE && store_mrepro_count(&st) == 0, "sin base abierta todo se rechaza");
    store_info(&st, &info);
    CHECK(info.generation == 0 && info.keys == 0 && info.max_pages == 0, "y la informacion sale en cero");
    CHECK(dev.writes == 0, "sin escribir nada");
    memset(image, 0x5a, 2 * SOTDB_PAGE_SIZE);
    CHECK(store_open(&st, ZONE_PAGES) == STORE_E_STATE && st.why == SOTDB_E_NO_SUPERBLOCK && dev.writes == 0,
          "basura en las dos ranuras: no se abre y no se toca");
}

static void test_boundary(void)
{
    uint8_t key[SOTDB_KEY_MAX + 1], val[SOTDB_VAL_MAX + 1];
    uint32_t len = 0, key_len = 0;
    fresh(ZONE_PAGES);
    memset(key, 'k', sizeof key);
    memset(val, 'v', sizeof val);
    CHECK(sotdb_put(key, 3, val, 3) == SOTDB_E_STATE, "put sin begin es un error, no un panico");
    CHECK(sotdb_begin() == SOTDB_OK && sotdb_begin() == SOTDB_E_STATE, "una transaccion por vez");
    CHECK(sotdb_put(key, SOTDB_KEY_MAX + 1, val, 3) == SOTDB_E_TOO_LONG && sotdb_put(key, 3, val, SOTDB_VAL_MAX + 1) == SOTDB_E_TOO_LONG,
          "clave o valor mas largos que el maximo se rechazan");
    CHECK(sotdb_put(NULL, 3, val, 3) == SOTDB_E_INVALID && sotdb_put(key, 3, NULL, 3) == SOTDB_E_INVALID
          && sotdb_get(key, 3, NULL, 8, &len) == SOTDB_E_INVALID && sotdb_get(key, 3, val, 8, NULL) == SOTDB_E_INVALID
          && sotdb_scan(NULL, 2, 1, key, sizeof key, &key_len, val, sizeof val, &len) == SOTDB_E_INVALID,
          "un puntero nulo donde hacen falta bytes se rechaza");
    sotdb_abort();
    CHECK(sotdb_begin() == SOTDB_OK && sotdb_put(key, SOTDB_KEY_MAX, val, SOTDB_VAL_MAX) == SOTDB_OK && sotdb_put(NULL, 0, NULL, 0) == SOTDB_OK
          && sotdb_commit(NULL) == SOTDB_OK, "la clave y el valor maximos entran, y la clave y el valor vacios tambien");
    CHECK(sotdb_get(key, SOTDB_KEY_MAX, val, 10, &len) == SOTDB_E_BUFFER, "un buffer de salida chico es un error, no una escritura afuera");
    CHECK(sotdb_get(key, SOTDB_KEY_MAX, val, sizeof val, &len) == 1 && len == SOTDB_VAL_MAX && sotdb_get(NULL, 0, val, sizeof val, &len) == 1
          && len == 0 && sotdb_get(key, 5, val, sizeof val, &len) == 0, "get: 1 con el valor, 0 si no esta");
    CHECK(sotdb_scan(NULL, 0, 0, key, sizeof key, &key_len, val, sizeof val, &len) == 1 && key_len == SOTDB_KEY_MAX
          && sotdb_scan(key, key_len, 0, key, sizeof key, &key_len, val, sizeof val, &len) == 0, "scan recorre en orden y termina");
    CHECK(sotdb_release(3) == SOTDB_E_SNAPSHOTS && sotdb_release(-1) == SOTDB_E_SNAPSHOTS && sotdb_release(99) == SOTDB_E_SNAPSHOTS
          && sotdb_verify(99, NULL) == SOTDB_E_SNAPSHOTS, "un manejador de generacion que no existe se rechaza");

    /* El dispositivo no puede volver a entrar a sotDB mientras sotDB lo está llamando. */
    dev.reenter = true;
    dev.reentered_rc = 0;
    CHECK(sotdb_get(key, 5, val, sizeof val, &len) == 0 && dev.reentered_rc == SOTDB_E_STATE,
          "una llamada a sotDB desde adentro de una primitiva del dispositivo se rechaza, y la de afuera termina bien");
}

/* Un pánico del motor llega a quien aloja con el archivo y la línea, y no vuelve. */
static void test_panic(void)
{
    int status = 0;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        panic_mode = PANIC_EXIT;
        sotdb_panic_probe();
        _exit(44);                      /* el pánico volvió: no debía */
    }
    waitpid(child, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 42, "un panico del motor llama a sotdb_host_panic con el archivo y la linea");

    child = fork();
    if (child == 0) {
        panic_mode = PANIC_RETURN;      /* quien aloja incumple y vuelve */
        alarm(1);
        sotdb_panic_probe();
        _exit(44);
    }
    waitpid(child, &status, 0);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM, "y si quien aloja vuelve, la biblioteca no sigue ejecutando el motor: se queda ahi");
}

/* ------------------------------------------------------------------ */
/* Pila: cuánto usa el camino entero, medido                           */
/* ------------------------------------------------------------------ */

#define PD_STACK 0x10000u               /* stack_size de sotfs en el SDF */
#define STACK_FILL 0xA7u

static void *stack_workload(void *arg)
{
    sotdb_info_t info;
    (void)arg;
    fresh(ZONE_PAGES);
    put_artifacts(0, 40);
    store_blob_put(&st, "imagen", big_a, sizeof big_a);
    store_blob_put(&st, "imagen", big_c, sizeof big_c);
    store_blob_put(&st, "imagen", big_b, sizeof big_b);
    blob_is("imagen", big_b, sizeof big_b);
    store_snapshot(&st, &info);
    store_verify(&st, -1, &info);
    store_verify(&st, 0, &info);
    store_open(&st, ZONE_PAGES);
    return NULL;
}

/* Corre el trabajo en un hilo cuya pila mide lo mismo que la del PD y cuenta cuánto tocó.
 * Es x86-64 del host, no el binario del PD: sirve para saber el orden de magnitud y para
 * que un `Db` que vuelva a pasar por la pila (33 KiB) haga fallar esta prueba. */
static void test_stack(void)
{
    static uint8_t stack[PD_STACK] __attribute__((aligned(4096)));
    pthread_attr_t attr;
    pthread_t thread;
    memset(stack, STACK_FILL, sizeof stack);
    pthread_attr_init(&attr);
    if (pthread_attr_setstack(&attr, stack, sizeof stack) != 0 || pthread_create(&thread, &attr, stack_workload, NULL) != 0) {
        CHECK(false, "no se pudo crear el hilo con la pila del PD");
        return;
    }
    pthread_join(thread, NULL);
    size_t untouched = 0;
    while (untouched < sizeof stack && stack[untouched] == STACK_FILL) {
        untouched++;
    }
    size_t used = sizeof stack - untouched;
    printf("  pila usada por formatear, guardar, reemplazar, leer, fijar, verificar y reabrir: %zu bytes de %u (host)\n", used, PD_STACK);
    CHECK(used < PD_STACK / 2, "el camino entero usa menos de la mitad de la pila del PD: el Db no pasa por la pila");
    CHECK(verifies(), "y el trabajo que se midio termino bien");
}

/* `store_test --dump <archivo>`: deja en un archivo la zona de una base con historia (árbol
 * de más de un nivel, cadena de libres) y dice qué tiene, para que el lector independiente
 * de tests/sotfs_image.py la verifique por su cuenta (tests/sotdb_image_check.py). */
static int dump(const char *path)
{
    sotdb_info_t info;
    build_history();
    put_artifacts(40, 60);
    store_blob_put(&st, "imagen", big_b, sizeof big_b);
    store_info(&st, &info);
    FILE *out = fopen(path, "wb");
    if (!out || fwrite(image, SOTDB_PAGE_SIZE, info.page_count, out) != info.page_count || fclose(out) != 0) {
        perror(path);
        return 2;
    }
    printf("generacion=%lu claves=%lu paginas=%lu niveles=%u mrepro=%lu blobs=%lu raiz=", (unsigned long)info.generation,
           (unsigned long)info.keys, (unsigned long)info.page_count, info.height, (unsigned long)store_mrepro_count(&st),
           (unsigned long)st.blobs);
    for (unsigned i = 0; i < SOTDB_HASH_LEN; i++) {
        printf("%02x", info.root[i]);
    }
    printf("\n");
    return verifies() ? 0 : 1;
}

/* ---- un trozo suelto, y el contador de los paquetes de evidencia ---- */

static void test_chunks(void)
{
    uint8_t piece[STORE_CHUNK];
    store_blob_info_t info;
    uint32_t len = 0, whole = 0;
    fresh(ZONE_PAGES);
    CHECK(store_blob_put(&st, "imagen", big_a, sizeof big_a) == STORE_OK, "hay un blob de varios trozos");
    for (uint32_t i = 0; store_blob_chunk(&st, "imagen", i, piece, &len, &info) == STORE_OK; i++) {
        CHECK(info.len == sizeof big_a && !memcmp(piece, big_a + i * STORE_CHUNK, len), "cada trozo es el suyo, con el largo del blob");
        whole += len;
    }
    CHECK(whole == sizeof big_a, "y entre todos son el blob entero");
    CHECK(store_blob_chunk(&st, "imagen", info.chunks, piece, &len, &info) == STORE_E_NOTFOUND && len == 0, "pasado el ultimo no hay mas");
    CHECK(store_blob_chunk(&st, "otra", 0, piece, &len, &info) == STORE_E_NOTFOUND, "de un blob que no esta, tampoco");
    CHECK(store_blob_chunk(&st, "a/b", 0, piece, &len, &info) == STORE_E_INVAL, "y el nombre se valida");
}

/* Con la luz cortada en cada operación del disco: si el numero se dio por confirmado, quedo; y al
 * volver, el ultimo es el anterior o el nuevo, cada uno con su SHA-256. */
static void test_export_counter(void)
{
    static image_t baseline;
    uint8_t digest[32], of[8][32];
    uint64_t last = 99;
    unsigned kept = 0, lost = 0, wrong = 0;
    fresh(ZONE_PAGES);
    CHECK(store_export_last(&st, &last, digest) == STORE_OK && last == 0, "un disco nuevo no uso ninguno");
    for (unsigned i = 0; i < 8; i++) fill(of[i], 32, 100 + i);
    CHECK(store_export_commit(&st, 2, of[2]) == STORE_E_INVAL && store_export_commit(&st, 0, of[0]) == STORE_E_INVAL, "solo se acepta el que sigue");
    for (uint64_t n = 1; n <= 3; n++) CHECK(store_export_commit(&st, n, of[n]) == STORE_OK, "de a uno");
    CHECK(store_export_commit(&st, 3, of[3]) == STORE_E_INVAL, "uno usado no se repite");
    CHECK(reboot() == STORE_OK && store_export_last(&st, &last, digest) == STORE_OK && last == 3 && !memcmp(digest, of[3], 32),
          "y sobrevive a un reinicio");
    memcpy(baseline, image, sizeof baseline);
    for (long at = 0; at < 64; at++) {
        memcpy(image, baseline, sizeof image);
        if (reboot() != STORE_OK) { wrong++; continue; }
        dev.ops = 0;
        dev.fail_at = at;
        store_err_t said = store_export_commit(&st, 4, of[4]);
        bool cut = dev.powered_off;
        dev_reset();
        bool back = reboot() == STORE_OK && store_export_last(&st, &last, digest) == STORE_OK && (last == 3 || last == 4)
                    && !memcmp(digest, of[last], 32) && !(said == STORE_OK && last != 4);
        wrong += back ? 0u : 1u;
        kept += last == 4;
        lost += last == 3;
        if (!cut) break;
    }
    CHECK(wrong == 0 && kept > 0 && lost > 0, "cortando la luz en cada operacion nunca vuelve atras un numero confirmado");
}

int main(int argc, char **argv)
{
    fill(big_a, sizeof big_a, 1);
    fill(big_b, sizeof big_b, 2);
    fill(big_c, sizeof big_c, 3);
    if (argc == 3 && !strcmp(argv[1], "--dump")) return dump(argv[2]);
    test_mrepro();
    test_trace();
    test_payloads();
    test_blobs();
    test_interrupted_writes();
    test_bit_flips();
    test_rollback();
    test_snapshots();
    test_full_zone();
    test_closed_and_foreign();
    test_boundary();
    test_panic();
    test_stack();
    test_chunks();
    test_export_counter();
    printf("store_test: %s\n", fails ? "FALLA" : "ok");
    return fails ? 1 : 0;
}
