/* SPDX-License-Identifier: MIT
 * Prueba de host de core/sotfs: el WAL con CRC64 y el almacén de blobs.
 *
 * Corre el mismo sotfs.c del PD contra un dispositivo de bloques que es un
 * archivo, y le hace al archivo lo que un disco real puede hacerle a sotFS:
 * cortar una escritura por la mitad (en cada sector posible), persistir los
 * sectores fuera de orden, cambiar un bit, informar una escritura que no hizo,
 * fallar, o llenarse. Un "reinicio" es volver a montar el mismo archivo con un
 * sotfs_t nuevo.
 *
 * También hace de atacante que puede escribir el disco y recalcular los CRC64
 * (con su propia lectura del formato, que no comparte código con sotfs.c):
 * muestra qué detiene el SHA-256 de un blob y qué NO detiene el CRC de un
 * registro común.
 *
 * Límite: el dispositivo de la prueba escribe cada sector entero o no lo
 * escribe. Un medio que deje sectores a medio escribir no está modelado acá
 * (sotfs.h dice qué pasa en ese caso).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sotfs.h"
#include "crc64.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s (linea %d)\n", msg, __LINE__); fails++; } } while (0)

#define IO_BLOCKS 16u
#define SOTFS_SECTOR 512u       /* la unidad que este dispositivo de prueba escribe entera o no escribe */
#define DISK_BLOCKS 64u

/* ------------------------------------------------------------------ */
/* El dispositivo: un archivo, con las fallas que se le piden           */
/* ------------------------------------------------------------------ */

typedef struct disk {
    int fd;
    uint64_t blocks;
    long cut_after_sectors;     /* >= 0: la próxima escritura persiste solo esa cantidad de sectores y se corta la luz */
    long only_sector;           /* >= 0: de la próxima escritura persiste solo ese sector, y se corta la luz */
    bool powered_off;           /* después de un corte, toda operación falla */
    bool fail_writes;           /* el dispositivo informa error en cada escritura */
    bool lose_writes;           /* el dispositivo informa éxito y no escribe */
    unsigned writes;
} disk_t;

static uint8_t io_buf[IO_BLOCKS * SOTFS_BLOCK];

static void disk_create(disk_t *d, uint64_t blocks)
{
    char path[512];
    const char *dir = getenv("TMPDIR");
    snprintf(path, sizeof path, "%s/sotfs-test-XXXXXX", dir && *dir ? dir : "/tmp");
    memset(d, 0, sizeof *d);
    d->fd = mkstemp(path);
    if (d->fd < 0 || ftruncate(d->fd, (off_t)(blocks * SOTFS_BLOCK)) != 0) {
        perror("disco de prueba");
        exit(2);
    }
    unlink(path);
    d->blocks = blocks;
    d->cut_after_sectors = d->only_sector = -1;
}

static void disk_power_on(disk_t *d)
{
    d->powered_off = d->fail_writes = d->lose_writes = false;
    d->cut_after_sectors = d->only_sector = -1;
}

static bool disk_write(disk_t *d, const sotfs_io_t *io)
{
    uint64_t sectors = (uint64_t)io->count * (SOTFS_BLOCK / SOTFS_SECTOR);
    off_t base = (off_t)(io->block * SOTFS_BLOCK);
    d->writes++;
    if (d->fail_writes) return false;
    if (d->lose_writes) return true;
    for (uint64_t s = 0; s < sectors; s++) {
        bool torn = (d->cut_after_sectors >= 0 && s >= (uint64_t)d->cut_after_sectors)
                    || (d->only_sector >= 0 && s != (uint64_t)d->only_sector);
        if (torn) continue;
        if (pwrite(d->fd, io_buf + s * SOTFS_SECTOR, SOTFS_SECTOR, base + (off_t)(s * SOTFS_SECTOR)) != SOTFS_SECTOR) {
            exit(2);
        }
    }
    if (d->cut_after_sectors >= 0 || d->only_sector >= 0) {
        d->powered_off = true;
        return false;
    }
    return true;
}

static bool disk_do(disk_t *d, const sotfs_io_t *io)
{
    if (d->powered_off || io->block + io->count > d->blocks || io->count > IO_BLOCKS) return false;
    if (io->op == SOTFS_IO_WRITE) return disk_write(d, io);
    size_t bytes = (size_t)io->count * SOTFS_BLOCK;
    return pread(d->fd, io_buf, bytes, (off_t)(io->block * SOTFS_BLOCK)) == (ssize_t)bytes;
}

static void disk_peek(disk_t *d, uint64_t off, void *out, size_t len)
{
    if (pread(d->fd, out, len, (off_t)off) != (ssize_t)len) exit(2);
}

static void disk_poke(disk_t *d, uint64_t off, const void *in, size_t len)
{
    if (pwrite(d->fd, in, len, (off_t)off) != (ssize_t)len) exit(2);
}

static void disk_flip_bit(disk_t *d, uint64_t off)
{
    uint8_t byte;
    disk_peek(d, off, &byte, 1);
    byte ^= 0x10;
    disk_poke(d, off, &byte, 1);
}

/* ------------------------------------------------------------------ */
/* Manejo del almacén                                                  */
/* ------------------------------------------------------------------ */

/* Hace toda la E/S que sotfs pida, hasta que no pida más. */
static void pump(sotfs_t *fs, disk_t *d)
{
    sotfs_io_t io;
    while (sotfs_next_io(fs, &io)) {
        sotfs_io_done(fs, disk_do(d, &io));
    }
}

static void mount(sotfs_t *fs, disk_t *d)
{
    sotfs_init(fs, io_buf, IO_BLOCKS, d->blocks);
    pump(fs, d);
}

/* El contenido de prueba del registro número `n`: su longitud y sus bytes dependen de n. */
static uint32_t sample(uint32_t n, uint8_t *out)
{
    uint32_t len = 40 + (n * 97) % 900;
    for (uint32_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(n * 31 + i * 7);
    }
    return len;
}

static sotfs_err_t append_sample(sotfs_t *fs, uint32_t n)
{
    uint8_t payload[SOTFS_PAYLOAD_MAX];
    uint32_t len = sample(n, payload);
    return sotfs_append(fs, SOTFS_T_EVENT, payload, len);
}

/* Lee del disco el registro de tipo EVENT más nuevo número `index` (0 = el más viejo
 * que se conserva) y dice si es la muestra `n`. */
static bool recent_is_sample(sotfs_t *fs, disk_t *d, uint32_t index, uint32_t n)
{
    sotfs_cursor_t at;
    const sotfs_record_t *rec;
    uint8_t want[SOTFS_PAYLOAD_MAX];
    uint32_t len = sample(n, want);
    if (!sotfs_recent_at(fs, SOTFS_T_EVENT, index, &at) || sotfs_read_record(fs, &at) != SOTFS_OK) return false;
    pump(fs, d);
    if (sotfs_record_result(fs, &rec) != SOTFS_OK) return false;
    return rec->type == SOTFS_T_EVENT && rec->len == len && !memcmp(rec->payload, want, len);
}

/* Los `count` eventos más nuevos que el disco conserva son las muestras first..first+count-1. */
static bool tail_is_samples(sotfs_t *fs, disk_t *d, uint32_t first, uint32_t count)
{
    uint32_t have = sotfs_recent_count(fs, SOTFS_T_EVENT);
    if (have < count) return false;
    for (uint32_t i = 0; i < count; i++) {
        if (!recent_is_sample(fs, d, have - count + i, first + i)) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Una segunda lectura del formato, independiente de sotfs.c            */
/* (la usa el "atacante" que recalcula los CRC)                         */
/* ------------------------------------------------------------------ */

static uint64_t le(const uint8_t *p, int bytes)
{
    uint64_t v = 0;
    for (int i = bytes - 1; i >= 0; i--) {
        v = (v << 8) | p[i];
    }
    return v;
}

static void le_put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

static uint64_t chained_crc(uint64_t chain, const uint8_t *record, uint32_t len)
{
    uint8_t previous[8];
    le_put64(previous, chain);
    uint64_t c = sotfs_crc64_init();
    c = sotfs_crc64_update(c, previous, 8);
    c = sotfs_crc64_update(c, record, 24);
    c = sotfs_crc64_update(c, record + 32, len);
    return sotfs_crc64_final(c);
}

/* Recorre la bitácora en el archivo. Para cada registro válido llama a `edit`
 * (que puede cambiarle el contenido). Con WALK_FLIP el cambio se guarda tal
 * cual; con WALK_RESEAL además se reescriben los CRC de ese registro y de los
 * que siguen, como lo haría quien puede escribir el disco. Devuelve cuántos
 * registros recorrió. */
typedef void (*edit_fn)(uint8_t *record, uint16_t type, uint32_t len, void *arg);
typedef enum { WALK_READ, WALK_FLIP, WALK_RESEAL } walk_mode_t;

static unsigned walk_log(disk_t *d, walk_mode_t mode, edit_fn edit, void *arg)
{
    static uint8_t image[DISK_BLOCKS * SOTFS_BLOCK];
    uint64_t size = d->blocks * SOTFS_BLOCK;
    disk_peek(d, 0, image, size);
    uint64_t chain = le(image + 48, 8);         /* la cadena tal como está en el disco */
    uint64_t resealed = chain;                  /* la cadena que va quedando al reescribir los CRC */
    uint64_t pos = SOTFS_BLOCK;
    uint64_t seq = 1;
    unsigned n = 0;
    while (pos + 32 <= size) {
        uint8_t *r = image + pos;
        uint32_t len = (uint32_t)le(r + 8, 4);
        bool looks = le(r, 4) == 0x43455253u && le(r + 16, 8) == seq && len <= SOTFS_PAYLOAD_MAX
                     && pos + 32 + len <= size && chained_crc(chain, r, len) == le(r + 24, 8);
        if (!looks) break;
        chain = le(r + 24, 8);
        if (edit) {
            edit(r, (uint16_t)le(r + 4, 2), len, arg);
        }
        if (mode == WALK_RESEAL) {
            resealed = chained_crc(resealed, r, len);
            le_put64(r + 24, resealed);
        }
        pos += 32 + (len + 7) / 8 * 8;
        seq++;
        n++;
    }
    if (mode != WALK_READ) {
        disk_poke(d, 0, image, size);
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* Casos                                                               */
/* ------------------------------------------------------------------ */

static void test_crc64(void)
{
    CHECK(sotfs_crc64("123456789", 9) == 0x995DC9BBDF1939FAull, "CRC-64/XZ: valor de control publicado");
    uint64_t c = sotfs_crc64_update(sotfs_crc64_update(sotfs_crc64_init(), "1234", 4), "56789", 5);
    CHECK(sotfs_crc64_final(c) == 0x995DC9BBDF1939FAull, "y calculado por partes da lo mismo");
}

static void test_write_and_remount(void)
{
    disk_t d;
    static sotfs_t fs;
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);
    CHECK(fs.state == SOTFS_ST_READY && fs.formatted && fs.stats.mounts == 1 && fs.stats.replayed == 0,
          "un disco en blanco recibe formato y queda montado");
    CHECK(sotfs_settled(&fs), "y el registro de montaje ya esta persistido");
    for (uint32_t n = 0; n < 40; n++) {
        CHECK(append_sample(&fs, n) == SOTFS_OK, "un evento se agrega");
        if (n % 7 == 0) {
            pump(&fs, &d);                      /* grupos de distinto tamaño */
        }
    }
    CHECK(sotfs_recent_count(&fs, SOTFS_T_EVENT) < 16 || !sotfs_settled(&fs),
          "lo agregado y todavia no escrito no cuenta como persistido");
    pump(&fs, &d);
    CHECK(sotfs_settled(&fs) && tail_is_samples(&fs, &d, 24, 16), "despues de escribir, los ultimos 16 se releen del disco intactos");

    static sotfs_t again;
    mount(&again, &d);
    CHECK(again.state == SOTFS_ST_READY && !again.formatted && again.stats.replayed == 41 && again.stats.mounts == 2,
          "al volver a montar aparecen los 40 eventos y el montaje anterior, y no se reformatea");
    CHECK(again.stats.torn_tail == 0 && again.stats.by_type[SOTFS_T_EVENT] == 40, "sin restos sin verificar");
    CHECK(tail_is_samples(&again, &d, 24, 16), "y su contenido verifica y es el que se escribio");
    CHECK(walk_log(&d, WALK_READ, NULL, NULL) == 42, "la lectura independiente del formato encuentra los mismos registros (40 + 2 montajes)");
    close(d.fd);
}

/* El punto de durabilidad: lo que no se llegó a escribir y releer, no está. */
static void test_durability_point(void)
{
    disk_t d;
    static sotfs_t fs, after;
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);
    append_sample(&fs, 0);
    pump(&fs, &d);
    append_sample(&fs, 1);                      /* agregado, nunca escrito: se "apaga" acá */
    mount(&after, &d);
    CHECK(after.stats.by_type[SOTFS_T_EVENT] == 1, "un registro agregado pero no escrito no sobrevive al reinicio");
    CHECK(tail_is_samples(&after, &d, 0, 1), "y el anterior, que si se escribio, esta");
    close(d.fd);
}

/* Corte de luz en cada sector posible de una escritura de varios bloques. */
static void test_torn_write_every_sector(void)
{
    enum { COMMITTED = 9, GROUP = 6 };
    for (long cut = 0; cut < 24; cut++) {
        disk_t d;
        static sotfs_t fs, after, later;
        disk_create(&d, DISK_BLOCKS);
        mount(&fs, &d);
        for (uint32_t n = 0; n < COMMITTED; n++) {
            append_sample(&fs, n);
        }
        pump(&fs, &d);
        for (uint32_t n = COMMITTED; n < COMMITTED + GROUP; n++) {
            append_sample(&fs, n);
        }
        d.cut_after_sectors = cut;              /* la escritura del grupo se corta tras `cut` sectores */
        pump(&fs, &d);
        disk_power_on(&d);
        mount(&after, &d);
        uint64_t events = after.stats.by_type[SOTFS_T_EVENT];
        CHECK(after.state == SOTFS_ST_READY, "tras un corte a mitad de escritura el disco se monta");
        CHECK(events >= COMMITTED && events <= COMMITTED + GROUP, "no se pierde ningun registro persistido antes del corte");
        CHECK(tail_is_samples(&after, &d, 0, (uint32_t)events),
              "y todo lo que se acepta es, en orden, exactamente lo que se habia agregado: ningun registro a medias");
        /* Se sigue escribiendo sobre lo recuperado y vuelve a montar bien. */
        for (uint32_t n = 0; n < 3; n++) {
            append_sample(&after, 100 + n);
        }
        pump(&after, &d);
        mount(&later, &d);
        CHECK(later.stats.by_type[SOTFS_T_EVENT] == events + 3 && later.stats.torn_tail == 0
              && tail_is_samples(&later, &d, 100, 3), "despues del corte se sigue agregando y lo nuevo persiste");
        CHECK(walk_log(&d, WALK_READ, NULL, NULL) == later.stats.replayed + 1,
              "la lectura independiente del formato ve lo mismo (lo recorrido mas este montaje)");
        close(d.fd);
    }
}

/* El dispositivo persiste un sector posterior y no los anteriores: lo que quedó
 * más adelante no puede reaparecer como continuación de lo que se escriba después. */
static void test_out_of_order_sector(void)
{
    disk_t d;
    static sotfs_t fs, after, later;
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);
    append_sample(&fs, 0);
    pump(&fs, &d);
    for (uint32_t n = 1; n < 8; n++) {
        append_sample(&fs, n);
    }
    d.only_sector = 6;                          /* solo llega al disco un sector del medio del grupo */
    pump(&fs, &d);
    disk_power_on(&d);
    mount(&after, &d);
    CHECK(after.stats.by_type[SOTFS_T_EVENT] == 1 && tail_is_samples(&after, &d, 0, 1),
          "con un sector suelto mas adelante, la bitacora termina donde terminaba");
    for (uint32_t n = 0; n < 12; n++) {
        append_sample(&after, 200 + n);
    }
    pump(&after, &d);
    mount(&later, &d);
    CHECK(later.stats.by_type[SOTFS_T_EVENT] == 13 && tail_is_samples(&later, &d, 200, 12),
          "y lo que se escribe despues no se mezcla con el sector viejo");
    close(d.fd);
}

static void test_bit_flip_detected(void)
{
    disk_t d;
    static sotfs_t fs, after;
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);
    for (uint32_t n = 0; n < 20; n++) {
        append_sample(&fs, n);
    }
    pump(&fs, &d);

    /* Releer un registro cuyo bloque cambió después de montar. */
    sotfs_cursor_t at;
    const sotfs_record_t *rec;
    sotfs_recent_at(&fs, SOTFS_T_EVENT, 10, &at);
    disk_flip_bit(&d, SOTFS_BLOCK + at.off + SOTFS_REC_HDR + 5);
    CHECK(sotfs_read_record(&fs, &at) == SOTFS_OK, "se pide releer un registro");
    pump(&fs, &d);
    CHECK(sotfs_record_result(&fs, &rec) == SOTFS_E_CORRUPT && fs.stats.read_errors == 1,
          "un bit cambiado en su contenido se detecta al releerlo (CRC64) y se cuenta");
    CHECK(recent_is_sample(&fs, &d, 9, 13), "los registros vecinos siguen leyendose bien");

    /* Al montar: la bitácora termina en el registro dañado. */
    mount(&after, &d);
    uint64_t events = after.stats.by_type[SOTFS_T_EVENT];
    CHECK(after.state == SOTFS_ST_READY && events == 14 && after.stats.torn_tail == 1,
          "al montar, la bitacora termina en el registro dañado y lo que seguia no se lee");
    CHECK(tail_is_samples(&after, &d, 0, 14), "lo anterior al daño esta intacto");

    /* En el encabezado del registro (su longitud) también. */
    disk_t e;
    static sotfs_t fs2, after2;
    disk_create(&e, DISK_BLOCKS);
    mount(&fs2, &e);
    for (uint32_t n = 0; n < 6; n++) {
        append_sample(&fs2, n);
    }
    pump(&fs2, &e);
    sotfs_recent_at(&fs2, SOTFS_T_EVENT, 3, &at);
    disk_flip_bit(&e, SOTFS_BLOCK + at.off + 8);
    mount(&after2, &e);
    CHECK(after2.stats.by_type[SOTFS_T_EVENT] == 3, "un bit cambiado en la longitud de un registro tambien corta ahi");
    close(d.fd);
    close(e.fd);
}

static void test_superblock(void)
{
    disk_t d;
    static sotfs_t fs, after;
    static uint8_t before[DISK_BLOCKS * SOTFS_BLOCK], now[DISK_BLOCKS * SOTFS_BLOCK];
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);
    append_sample(&fs, 0);
    pump(&fs, &d);
    disk_flip_bit(&d, 20);
    disk_peek(&d, 0, before, sizeof before);
    unsigned writes = d.writes;
    mount(&after, &d);
    disk_peek(&d, 0, now, sizeof now);
    CHECK(after.state == SOTFS_ST_UNUSABLE && after.why == SOTFS_WHY_BAD_SUPER,
          "un superbloque que no verifica deja el disco sin montar");
    CHECK(d.writes == writes && !memcmp(before, now, sizeof now), "y no se le escribe nada: no se reformatea encima de datos");
    CHECK(append_sample(&after, 1) == SOTFS_E_STATE && after.stats.dropped_state == 1, "agregar se rechaza y se cuenta");

    disk_t small;
    static sotfs_t tiny;
    disk_create(&small, 4);
    mount(&tiny, &small);
    CHECK(tiny.state == SOTFS_ST_UNUSABLE && tiny.why == SOTFS_WHY_TOO_SMALL, "un disco demasiado chico no se usa");
    close(d.fd);
    close(small.fd);
}

static void test_write_failures(void)
{
    disk_t d;
    static sotfs_t fs, after;
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);
    append_sample(&fs, 0);
    pump(&fs, &d);

    /* Un dispositivo que dice que escribió y no escribió: lo descubre la relectura. */
    d.lose_writes = true;
    append_sample(&fs, 1);
    pump(&fs, &d);
    CHECK(fs.stats.verify_errors == 3 && fs.state == SOTFS_ST_READONLY,
          "una escritura que el dispositivo informa bien pero no hizo se detecta al releer; a la tercera, solo lectura");
    CHECK(sotfs_recent_count(&fs, SOTFS_T_EVENT) == 1, "y ese registro nunca se dio por persistido");
    CHECK(append_sample(&fs, 2) == SOTFS_E_STATE, "en solo lectura no se agrega");
    CHECK(recent_is_sample(&fs, &d, 0, 0), "pero lo persistido se sigue leyendo");

    disk_power_on(&d);
    mount(&after, &d);
    CHECK(after.state == SOTFS_ST_READY && after.stats.by_type[SOTFS_T_EVENT] == 1, "al reiniciar esta lo que de verdad se escribio");
    after.stats.write_errors = 0;
    d.fail_writes = true;
    append_sample(&after, 3);
    pump(&after, &d);
    CHECK(after.stats.write_errors == 3 && after.state == SOTFS_ST_READONLY,
          "un dispositivo que informa error de escritura: tres intentos y solo lectura");
    close(d.fd);
}

static void test_full_disk(void)
{
    disk_t d;
    static sotfs_t fs, after;
    disk_create(&d, SOTFS_MIN_BLOCKS);
    mount(&fs, &d);
    uint32_t stored = 0;
    sotfs_err_t rc = SOTFS_OK;
    while (rc != SOTFS_E_FULL && stored < 10000) {
        rc = append_sample(&fs, stored);
        if (rc == SOTFS_OK) {
            stored++;
        } else if (rc == SOTFS_E_BUSY) {
            pump(&fs, &d);
        }
    }
    pump(&fs, &d);
    CHECK(rc == SOTFS_E_FULL && stored > 20 && fs.stats.dropped_full == 1, "el disco se llena: el registro que no entra se rechaza y se cuenta");
    CHECK(fs.state == SOTFS_ST_READY && sotfs_used_bytes(&fs) <= sotfs_capacity_bytes(&fs), "sin escribir fuera de la bitacora");
    CHECK(tail_is_samples(&fs, &d, stored - 16, 16), "lo que entro esta entero");
    mount(&after, &d);
    CHECK(after.state == SOTFS_ST_READY && after.stats.by_type[SOTFS_T_EVENT] == stored && tail_is_samples(&after, &d, stored - 16, 16),
          "y un disco lleno se vuelve a montar y se lee");
    close(d.fd);
}

static uint8_t blob_bytes[11000];

static void blob_fill(void)
{
    uint32_t x = 12345;
    for (size_t i = 0; i < sizeof blob_bytes; i++) {
        x = x * 1103515245u + 12345u;
        blob_bytes[i] = (uint8_t)(x >> 16);
    }
}

/* Registra un blob de a pedazos, con eventos intercalados, escribiendo cuando no entra. */
static sotfs_err_t put_blob(sotfs_t *fs, disk_t *d, const char *name, const uint8_t *data, uint32_t len)
{
    sotfs_err_t rc = sotfs_blob_begin(fs, name);
    uint32_t off = 0;
    uint32_t noise = 0;
    while (rc == SOTFS_OK && off < len) {
        uint32_t n = len - off < 1500 ? len - off : 1500;
        rc = sotfs_blob_data(fs, data + off, n);
        if (rc == SOTFS_E_BUSY) {
            pump(fs, d);
            rc = SOTFS_OK;
            continue;
        }
        off += n;
        append_sample(fs, 500 + noise++);       /* la frontera sigue registrando eventos en el medio */
    }
    while (rc == SOTFS_OK && (rc = sotfs_blob_end(fs)) == SOTFS_E_BUSY) {
        pump(fs, d);
        rc = SOTFS_OK;
    }
    pump(fs, d);
    return rc;
}

static sotfs_err_t get_blob(sotfs_t *fs, disk_t *d, const char *name, const sotfs_blob_info_t **info,
                            const uint8_t **data, uint32_t *len)
{
    sotfs_err_t rc = sotfs_read_blob(fs, name);
    if (rc != SOTFS_OK) return rc;
    pump(fs, d);
    return sotfs_blob_result(fs, info, data, len);
}

/* Cambia un bit del contenido del trozo de blob número `skip` (contando solo los grandes). */
typedef struct target {
    int skip;
    int done;
} target_t;

static void corrupt_blob_data(uint8_t *record, uint16_t type, uint32_t len, void *arg)
{
    target_t *t = arg;
    if (type != SOTFS_T_BLOB_DATA || len <= 100 || t->done) return;
    if (t->skip-- > 0) return;
    record[32 + 16 + 40] ^= 1;
    t->done = 1;
}

static void corrupt_event(uint8_t *record, uint16_t type, uint32_t len, void *arg)
{
    int *done = arg;
    if (type == SOTFS_T_EVENT && len > 10 && !*done) {
        record[32 + 3] ^= 1;
        *done = 1;
    }
}

static void test_blobs(void)
{
    disk_t d;
    static sotfs_t fs, after, forged;
    const sotfs_blob_info_t *info;
    const uint8_t *data;
    uint32_t len;
    uint8_t digest[32];
    blob_fill();
    mc_sha256(blob_bytes, sizeof blob_bytes, digest);
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);

    CHECK(put_blob(&fs, &d, "manifiesto.v1", blob_bytes, sizeof blob_bytes) == SOTFS_OK, "un blob de varios trozos se registra");
    CHECK(get_blob(&fs, &d, "manifiesto.v1", &info, &data, &len) == SOTFS_OK, "y se lee con su SHA-256 verificado");
    CHECK(info->len == sizeof blob_bytes && !memcmp(info->sha256, digest, 32), "el hash registrado es el SHA-256 del contenido");
    CHECK(len == SOTFS_BLOB_OUT_MAX && !memcmp(data, blob_bytes, len), "y lo que se entrega es el comienzo del contenido");
    CHECK(get_blob(&fs, &d, "no-existe", &info, &data, &len) == SOTFS_E_NOTFOUND, "un nombre que no existe no se encuentra");
    CHECK(sotfs_blob_begin(&fs, "con espacio") == SOTFS_E_INVAL && sotfs_blob_begin(&fs, "") == SOTFS_E_INVAL,
          "un nombre invalido se rechaza");

    /* Mismo nombre otra vez: vale el último. */
    CHECK(put_blob(&fs, &d, "manifiesto.v1", (const uint8_t *)"hola sotFS", 10) == SOTFS_OK
          && get_blob(&fs, &d, "manifiesto.v1", &info, &data, &len) == SOTFS_OK && len == 10 && !memcmp(data, "hola sotFS", 10),
          "registrar de nuevo el mismo nombre deja vigente el ultimo");
    CHECK(put_blob(&fs, &d, "imagen", blob_bytes, sizeof blob_bytes) == SOTFS_OK, "otro blob");

    /* Cerrado pero todavía no escrito: no se entrega hasta que esté persistido. */
    CHECK(sotfs_blob_begin(&fs, "reciente") == SOTFS_OK && sotfs_blob_data(&fs, "abc", 3) == SOTFS_OK
          && sotfs_blob_end(&fs) == SOTFS_OK, "un blob chico entra de una vez");
    CHECK(sotfs_read_blob(&fs, "reciente") == SOTFS_E_NOTFOUND, "antes de escribirse en el disco, no se puede leer");
    pump(&fs, &d);
    CHECK(get_blob(&fs, &d, "reciente", &info, &data, &len) == SOTFS_OK && len == 3, "una vez persistido, si");

    /* Un blob que no se llegó a cerrar no existe. */
    sotfs_blob_begin(&fs, "a-medias");
    sotfs_blob_data(&fs, blob_bytes, 700);
    pump(&fs, &d);
    mount(&after, &d);
    CHECK(sotfs_blob_count(&after) == 3, "al volver a montar estan los blobs cerrados");
    CHECK(get_blob(&after, &d, "a-medias", &info, &data, &len) == SOTFS_E_NOTFOUND, "y no el que quedo a medias");
    CHECK(get_blob(&after, &d, "imagen", &info, &data, &len) == SOTFS_OK && !memcmp(info->sha256, digest, 32)
          && !memcmp(data, blob_bytes, len), "el blob se lee verificado despues del reinicio");

    /* Un bit cambiado en el disco, sin tocar los CRC: lo frena el CRC64 del registro.
     * Los trozos grandes 0 a 14 son de la primera version de "manifiesto.v1" (11000 bytes
     * en pedazos de 1500, cada uno en trozos de hasta 1024); el 16 es el segundo de "imagen". */
    static uint8_t saved[DISK_BLOCKS * SOTFS_BLOCK];
    target_t flip = { .skip = 16 };
    disk_peek(&d, 0, saved, sizeof saved);
    walk_log(&d, WALK_FLIP, corrupt_blob_data, &flip);
    CHECK(flip.done && get_blob(&after, &d, "imagen", &info, &data, &len) == SOTFS_E_CORRUPT && len == 0,
          "un bit cambiado en un trozo del blob: no verifica y no se entrega nada");
    disk_poke(&d, 0, saved, sizeof saved);
    CHECK(get_blob(&after, &d, "imagen", &info, &data, &len) == SOTFS_OK, "restaurado el bit, vuelve a verificar");

    /* Quien puede escribir el disco cambia un bit del blob Y recalcula todos los CRC64:
     * la bitácora queda válida. Lo que lo delata es el SHA-256. */
    flip = (target_t){ .skip = 16 };
    unsigned records = walk_log(&d, WALK_RESEAL, corrupt_blob_data, &flip);
    mount(&forged, &d);
    CHECK(flip.done && forged.state == SOTFS_ST_READY && forged.stats.replayed == records,
          "con los CRC64 recalculados la bitacora alterada se monta entera (el CRC no es una firma)");
    CHECK(get_blob(&forged, &d, "imagen", &info, &data, &len) == SOTFS_E_HASH && len == 0,
          "pero el blob alterado no pasa su SHA-256 y no se entrega");
    CHECK(get_blob(&forged, &d, "manifiesto.v1", &info, &data, &len) == SOTFS_OK, "y el que no se toco sigue verificando");

    /* El mismo atacante sobre un registro común: acá NO hay nada que lo delate. Es el
     * límite que documenta sotfs.h; la prueba lo fija para que no se afirme otra cosa. */
    int done = 0;
    walk_log(&d, WALK_RESEAL, corrupt_event, &done);
    mount(&after, &d);
    CHECK(done && after.state == SOTFS_ST_READY && after.stats.replayed == forged.stats.replayed + 1 && after.stats.torn_tail == 0,
          "limite conocido: un evento alterado con su CRC64 recalculado se acepta");
    close(d.fd);
}

int main(void)
{
    test_crc64();
    test_write_and_remount();
    test_durability_point();
    test_torn_write_every_sector();
    test_out_of_order_sector();
    test_bit_flip_detected();
    test_superblock();
    test_write_failures();
    test_full_disk();
    test_blobs();
    printf("sotfs_test: %s\n", fails ? "FALLA" : "ok");
    return fails ? 1 : 0;
}
