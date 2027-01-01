/* SPDX-License-Identifier: MIT
 * Prueba de host de core/sotfs/sotfs.c: el reparto del disco y el WAL con CRC64.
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
 * muestra qué NO detiene el CRC de un registro.
 *
 * Y vigila el reparto: el dispositivo de la prueba cuenta toda operación que
 * caiga fuera del superbloque y de la zona de la bitácora, y cada disco nace
 * con la zona de sotDB llena de un patrón que al final tiene que seguir igual.
 * Lo que vive en esa zona (los `.mrepro` y los blobs) se prueba en
 * tests/host/store_test.c.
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
    unsigned outside_log;       /* operaciones pedidas fuera del superbloque y de la zona de la bitácora */
    sotfs_layout_t zones;       /* el reparto que le toca a un disco de este tamaño */
    bool has_zones;
} disk_t;

#define DB_ZONE_PATTERN 0xDBu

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
    d->has_zones = sotfs_layout(blocks, &d->zones);
    /* La zona de sotDB nace con un patrón: sotfs.c no la puede tocar (db_zone_untouched). */
    for (uint64_t b = d->has_zones ? d->zones.db_first : blocks; b < blocks; b++) {
        uint8_t pattern[SOTFS_BLOCK];
        memset(pattern, DB_ZONE_PATTERN, sizeof pattern);
        if (pwrite(d->fd, pattern, sizeof pattern, (off_t)(b * SOTFS_BLOCK)) != (ssize_t)sizeof pattern) exit(2);
    }
}

/* ¿La zona de sotDB sigue como nació, y nadie pidió una operación fuera de la bitácora? */
static bool db_zone_untouched(disk_t *d)
{
    for (uint64_t b = d->zones.db_first; d->has_zones && b < d->blocks; b++) {
        uint8_t block[SOTFS_BLOCK];
        if (pread(d->fd, block, sizeof block, (off_t)(b * SOTFS_BLOCK)) != (ssize_t)sizeof block) exit(2);
        for (uint32_t i = 0; i < sizeof block; i++) {
            if (block[i] != DB_ZONE_PATTERN) return false;
        }
    }
    return d->outside_log == 0;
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
    uint64_t log_end = d->has_zones ? d->zones.log_first + d->zones.log_blocks : 1;
    if (io->block + io->count > log_end) {
        d->outside_log++;
        return false;
    }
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

/* Un u64 del superbloque, leído del archivo. */
static uint64_t le_at(disk_t *d, uint64_t off)
{
    uint8_t raw[8];
    disk_peek(d, off, raw, sizeof raw);
    return le(raw, 8);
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
    uint64_t size = (1 + le_at(d, 32)) * SOTFS_BLOCK;     /* el superbloque y la zona de la bitácora */
    disk_peek(d, 0, image, size);
    uint64_t chain = le(image + 64, 8);         /* la cadena tal como está en el disco */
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
    CHECK(db_zone_untouched(&d), "y nada de esto toco la zona de sotDB");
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
    disk_create(&small, SOTFS_MIN_BLOCKS - 1);
    mount(&tiny, &small);
    CHECK(tiny.state == SOTFS_ST_UNUSABLE && tiny.why == SOTFS_WHY_TOO_SMALL && small.writes == 0,
          "un disco demasiado chico no se usa ni se escribe");
    close(d.fd);
    close(small.fd);
}

/* El reparto del disco: dos zonas fijas, que no se pisan y lo cubren entero. */
static void test_layout(void)
{
    sotfs_layout_t z;
    bool sound = true;
    for (uint64_t blocks = SOTFS_MIN_BLOCKS; blocks < 5000; blocks++) {
        sound = sound && sotfs_layout(blocks, &z) && z.total == blocks && z.log_first == 1 && z.log_blocks >= 7
                && z.db_first == z.log_first + z.log_blocks && z.db_first + z.db_blocks == blocks && z.db_blocks >= 8
                && z.db_blocks == blocks / 2;
    }
    CHECK(sound, "para todo tamaño: superbloque, bitacora y sotDB contiguos, sin pisarse, hasta el final del disco");
    CHECK(!sotfs_layout(SOTFS_MIN_BLOCKS - 1, &z) && !sotfs_layout(0, &z), "un disco demasiado chico no tiene reparto");

    disk_t d;
    static sotfs_t fs, moved;
    uint64_t first = 0, blocks = 0;
    disk_create(&d, DISK_BLOCKS);
    CHECK(!sotfs_db_zone(&fs, &first, &blocks), "sin montar no se sabe donde esta la zona de sotDB");
    mount(&fs, &d);
    CHECK(sotfs_db_zone(&fs, &first, &blocks) && first == 32 && blocks == 32 && sotfs_capacity_bytes(&fs) == 31 * SOTFS_BLOCK,
          "en un disco de 64 bloques: bitacora 1..31, sotDB 32..63");
    CHECK(le_at(&d, 48) == 32 && le_at(&d, 56) == 32, "y el superbloque lo dice");

    /* Quien puede escribir el disco corre la frontera entre las zonas y recalcula el CRC
     * del superbloque: no se acepta otro reparto que el que le toca a ese tamaño. */
    uint8_t super[SOTFS_BLOCK];
    disk_peek(&d, 0, super, sizeof super);
    le_put64(super + 32, 40);
    le_put64(super + 48, 41);
    le_put64(super + 56, 23);
    le_put64(super + 64, sotfs_crc64(super, 64));
    disk_poke(&d, 0, super, sizeof super);
    mount(&moved, &d);
    CHECK(moved.state == SOTFS_ST_UNUSABLE && moved.why == SOTFS_WHY_BAD_SUPER && db_zone_untouched(&d),
          "un superbloque con las zonas corridas y su CRC recalculado no se monta: la bitacora no entra en la zona de sotDB");
    close(d.fd);
}

/* Un disco escrito por v0.3 a v0.5: el formato 1, con la bitácora ocupando todo el disco. */
static void test_old_format_is_refused(void)
{
    disk_t d;
    static sotfs_t fs;
    static uint8_t before[DISK_BLOCKS * SOTFS_BLOCK], now[DISK_BLOCKS * SOTFS_BLOCK];
    uint8_t super[SOTFS_BLOCK];
    disk_create(&d, DISK_BLOCKS);
    memset(super, 0, sizeof super);
    memcpy(super, "SOTFS\0v1", 8);
    super[8] = 1;                               /* versión 1 */
    super[13] = 0x10;                           /* bloques de 4096 */
    le_put64(super + 16, DISK_BLOCKS);
    le_put64(super + 24, 1);
    le_put64(super + 32, DISK_BLOCKS - 1);
    le_put64(super + 40, 1);
    le_put64(super + 48, sotfs_crc64(super, 48));
    disk_poke(&d, 0, super, sizeof super);
    disk_peek(&d, 0, before, sizeof before);
    mount(&fs, &d);
    disk_peek(&d, 0, now, sizeof now);
    CHECK(fs.state == SOTFS_ST_UNUSABLE && fs.why == SOTFS_WHY_OLD_FORMAT, "un disco con el formato 1 no se monta, y se dice por que");
    CHECK(d.writes == 0 && !memcmp(before, now, sizeof now), "y no se le escribe nada: ni se migra ni se reformatea");
    CHECK(append_sample(&fs, 1) == SOTFS_E_STATE, "agregar se rechaza");
    close(d.fd);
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
    CHECK(db_zone_untouched(&d), "la bitacora llena no le pide lugar a la zona de sotDB: ni una operacion cae ahi");
    CHECK(tail_is_samples(&fs, &d, stored - 16, 16), "lo que entro esta entero");
    mount(&after, &d);
    CHECK(after.state == SOTFS_ST_READY && after.stats.by_type[SOTFS_T_EVENT] == stored && tail_is_samples(&after, &d, stored - 16, 16),
          "y un disco lleno se vuelve a montar y se lee");
    close(d.fd);
}

static void corrupt_event(uint8_t *record, uint16_t type, uint32_t len, void *arg)
{
    int *done = arg;
    if (type == SOTFS_T_EVENT && len > 10 && !*done) {
        record[32 + 3] ^= 1;
        *done = 1;
    }
}

static void retire_type(uint8_t *record, uint16_t type, uint32_t len, void *arg)
{
    int *done = arg;
    (void)len;
    if (type == SOTFS_T_EVENT && !*done) {
        record[4] = 3;                          /* el tipo que tenían los `.mrepro` en el formato 1 */
        *done = 1;
    }
}

/* Quien puede escribir el disco y recalcula los CRC64. */
static void test_forged_records(void)
{
    disk_t d;
    static sotfs_t fs, after;
    int done = 0;
    disk_create(&d, DISK_BLOCKS);
    mount(&fs, &d);
    for (uint32_t n = 0; n < 12; n++) {
        append_sample(&fs, n);
    }
    pump(&fs, &d);

    /* Un evento alterado con toda la cadena recalculada: acá NO hay nada que lo delate. Es
     * el límite que documenta sotfs.h; la prueba lo fija para que no se afirme otra cosa. */
    unsigned records = walk_log(&d, WALK_RESEAL, corrupt_event, &done);
    mount(&after, &d);
    CHECK(done && after.state == SOTFS_ST_READY && after.stats.replayed == records && after.stats.torn_tail == 0,
          "limite conocido: un evento alterado con su CRC64 recalculado se acepta");

    /* Un registro con un tipo retirado (3 a 6, del formato 1), también con su CRC al día:
     * la bitácora termina ahí. Esos artefactos ya no viven en la bitácora. */
    done = 0;
    walk_log(&d, WALK_RESEAL, retire_type, &done);
    mount(&after, &d);
    CHECK(done && after.state == SOTFS_ST_READY && after.stats.by_type[SOTFS_T_EVENT] == 0 && after.stats.torn_tail == 1,
          "un registro de un tipo retirado no se acepta aunque su CRC64 cierre");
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
    test_layout();
    test_old_format_is_refused();
    test_write_failures();
    test_full_disk();
    test_forged_records();
    printf("sotfs_test: %s\n", fails ? "FALLA" : "ok");
    return fails ? 1 : 0;
}
