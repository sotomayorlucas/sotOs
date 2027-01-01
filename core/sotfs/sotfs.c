/* SPDX-License-Identifier: MIT
 * sotfs · implementación. El formato y las garantías están en sotfs.h.
 *
 * Orden del archivo: codificación, reparto del disco y superbloque, lectura de
 * un registro, montaje (recorrido), agregar y escribir grupos, trabajos de
 * lectura, y al final el ciclo de E/S que los une (sotfs_next_io /
 * sotfs_io_done).
 */
#include "sotfs.h"
#include <string.h>
#include "crc64.h"

static const uint8_t SUPER_MAGIC[8] = { 'S', 'O', 'T', 'F', 'S', 0, 'v', '2' };
static const uint8_t SUPER_MAGIC_V1[8] = { 'S', 'O', 'T', 'F', 'S', 0, 'v', '1' };
#define SUPER_CRC_AT 64u
#define SUPER_V1_CRC_AT 48u
#define REC_MAGIC 0x43455253u       /* "SREC" */
#define REC_CRC_AT 24u

enum { PH_NONE = 0, PH_SUPER, PH_FORMAT_WRITE, PH_FORMAT_VERIFY, PH_SCAN, PH_TAIL, PH_FLUSH_WRITE, PH_FLUSH_VERIFY,
       PH_JOB };
enum { JOB_NONE = 0, JOB_RECORD };
typedef enum { PARSE_OK, PARSE_BAD, PARSE_MORE } parse_t;

#define FLUSH_TRIES 3

/* ------------------------------------------------------------------ */
/* Codificación little-endian                                          */
/* ------------------------------------------------------------------ */

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    put16(p, (uint16_t)v);
    put16(p + 2, (uint16_t)(v >> 16));
}

static void put64(uint8_t *p, uint64_t v)
{
    put32(p, (uint32_t)v);
    put32(p + 4, (uint32_t)(v >> 32));
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)get16(p) | ((uint32_t)get16(p + 2) << 16);
}

static uint64_t get64(const uint8_t *p)
{
    return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

static uint64_t align_up(uint64_t v, uint64_t unit)
{
    return (v + unit - 1) / unit * unit;
}

static bool all_zero(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        if (p[i]) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* Pedidos de E/S                                                      */
/* ------------------------------------------------------------------ */

static void request(sotfs_t *fs, sotfs_io_op_t op, uint64_t block, uint32_t count, int phase)
{
    fs->last_io = (sotfs_io_t){ .op = op, .block = block, .count = count };
    fs->phase = phase;
    fs->have_request = true;
}

static void job_finish(sotfs_t *fs, sotfs_err_t status)
{
    fs->job_status = status;
    fs->job_done = true;
}

static void unusable(sotfs_t *fs, sotfs_why_t why)
{
    fs->state = SOTFS_ST_UNUSABLE;
    fs->why = why;
    fs->phase = PH_NONE;
}

/* ------------------------------------------------------------------ */
/* Reparto del disco y superbloque                                     */
/* ------------------------------------------------------------------ */

bool sotfs_layout(uint64_t dev_blocks, sotfs_layout_t *out)
{
    if (dev_blocks < SOTFS_MIN_BLOCKS) return false;
    out->total = dev_blocks;
    out->db_blocks = dev_blocks / 2;
    out->log_first = 1;
    out->log_blocks = dev_blocks - 1 - out->db_blocks;
    out->db_first = out->log_first + out->log_blocks;
    return true;
}

bool sotfs_db_zone(const sotfs_t *fs, uint64_t *first, uint64_t *blocks)
{
    if (fs->state != SOTFS_ST_READY && fs->state != SOTFS_ST_READONLY) return false;
    *first = fs->db_first;
    *blocks = fs->db_blocks;
    return true;
}

static void super_build(uint8_t *block, const sotfs_layout_t *layout, uint64_t epoch)
{
    memset(block, 0, SOTFS_BLOCK);
    memcpy(block, SUPER_MAGIC, sizeof SUPER_MAGIC);
    put32(block + 8, SOTFS_VERSION);
    put32(block + 12, SOTFS_BLOCK);
    put64(block + 16, layout->total);
    put64(block + 24, layout->log_first);
    put64(block + 32, layout->log_blocks);
    put64(block + 40, epoch);
    put64(block + 48, layout->db_first);
    put64(block + 56, layout->db_blocks);
    put64(block + SUPER_CRC_AT, sotfs_crc64(block, SUPER_CRC_AT));
}

/* Carga el superbloque si es válido para este dispositivo. El reparto que trae
 * tiene que ser, campo por campo, el que sotfs_layout() le da a un disco de ese
 * tamaño: no se acepta otra forma de partirlo. */
static bool super_load(sotfs_t *fs, const uint8_t *block)
{
    sotfs_layout_t want;
    if (memcmp(block, SUPER_MAGIC, sizeof SUPER_MAGIC) != 0) return false;
    if (get32(block + 8) != SOTFS_VERSION || get32(block + 12) != SOTFS_BLOCK) return false;
    if (get64(block + SUPER_CRC_AT) != sotfs_crc64(block, SUPER_CRC_AT)) return false;
    if (!all_zero(block + SUPER_CRC_AT + 8, SOTFS_BLOCK - SUPER_CRC_AT - 8)) return false;
    uint64_t total = get64(block + 16);
    if (total > fs->dev_blocks || !sotfs_layout(total, &want)) return false;
    bool same = get64(block + 24) == want.log_first && get64(block + 32) == want.log_blocks
                && get64(block + 48) == want.db_first && get64(block + 56) == want.db_blocks;
    if (!same) return false;
    fs->log_first = want.log_first;
    fs->log_blocks = want.log_blocks;
    fs->db_first = want.db_first;
    fs->db_blocks = want.db_blocks;
    fs->epoch = get64(block + 40);
    fs->super_crc = get64(block + SUPER_CRC_AT);
    return true;
}

/* ¿Es un superbloque íntegro del formato 1? Solo para poder decirlo: no se usa. */
static bool super_is_v1(const uint8_t *block)
{
    return memcmp(block, SUPER_MAGIC_V1, sizeof SUPER_MAGIC_V1) == 0 && get32(block + 8) == 1
           && get64(block + SUPER_V1_CRC_AT) == sotfs_crc64(block, SUPER_V1_CRC_AT);
}

/* ------------------------------------------------------------------ */
/* Un registro                                                         */
/* ------------------------------------------------------------------ */

static uint32_t record_size(uint32_t payload_len)
{
    return SOTFS_REC_HDR + (uint32_t)align_up(payload_len, 8);
}

static uint64_t record_crc(uint64_t chain, const uint8_t *header, const uint8_t *payload, uint32_t len)
{
    uint8_t previous[8];
    put64(previous, chain);
    uint64_t crc = sotfs_crc64_init();
    crc = sotfs_crc64_update(crc, previous, sizeof previous);
    crc = sotfs_crc64_update(crc, header, REC_CRC_AT);
    crc = sotfs_crc64_update(crc, payload, len);
    return sotfs_crc64_final(crc);
}

/* Intenta leer el registro que `at` dice que está en buf[rel..avail). Copia
 * primero y verifica después, sobre la copia: el buffer de E/S es memoria que
 * el dispositivo también puede escribir. */
static parse_t record_parse(const uint8_t *buf, uint64_t avail, uint64_t rel, const sotfs_cursor_t *at,
                            sotfs_record_t *rec)
{
    uint8_t header[SOTFS_REC_HDR];
    if (rel + SOTFS_REC_HDR > avail) return PARSE_MORE;
    memcpy(header, buf + rel, sizeof header);
    if (get32(header) != REC_MAGIC || get16(header + 6) != 0 || get32(header + 12) != 0) return PARSE_BAD;
    uint16_t type = get16(header + 4);
    uint32_t len = get32(header + 8);
    if (type == 0 || type >= SOTFS_TYPES || len > SOTFS_PAYLOAD_MAX || get64(header + 16) != at->seq) return PARSE_BAD;
    if (rel + record_size(len) > avail) return PARSE_MORE;
    memcpy(rec->payload, buf + rel + SOTFS_REC_HDR, len);
    rec->crc = get64(header + REC_CRC_AT);
    if (record_crc(at->chain, header, rec->payload, len) != rec->crc) return PARSE_BAD;
    rec->type = type;
    rec->len = len;
    rec->seq = at->seq;
    return PARSE_OK;
}

static void cursor_advance(sotfs_cursor_t *c, const sotfs_record_t *rec)
{
    c->off += record_size(rec->len);
    c->chain = rec->crc;
    c->seq++;
}

/* ------------------------------------------------------------------ */
/* Índices en memoria                                                  */
/* ------------------------------------------------------------------ */

/* Anota un registro válido (recién leído al montar, o recién agregado). */
static void visit(sotfs_t *fs, const sotfs_cursor_t *at, const sotfs_record_t *rec)
{
    fs->recent[rec->type][fs->stats.by_type[rec->type] % SOTFS_RECENT] = *at;
    fs->stats.by_type[rec->type]++;
}

static uint64_t durable_end(const sotfs_t *fs)
{
    return fs->stage_block * SOTFS_BLOCK + fs->durable_len;
}

/* ------------------------------------------------------------------ */
/* Montaje: recorrer la bitácora hasta el primer registro que no verifica */
/* ------------------------------------------------------------------ */

static void scan_end(sotfs_t *fs);

static void scan_request(sotfs_t *fs)
{
    uint64_t first = fs->tail.off / SOTFS_BLOCK;
    if (first >= fs->log_blocks) {
        scan_end(fs);
        return;
    }
    uint64_t left = fs->log_blocks - first;
    uint32_t count = left < fs->io_blocks ? (uint32_t)left : fs->io_blocks;
    request(fs, SOTFS_IO_READ, fs->log_first + first, count, PH_SCAN);
}

/* Procesa el tramo recién leído. Sale cuando hace falta leer más adelante o
 * cuando encontró el final. */
static void scan_chunk(sotfs_t *fs)
{
    uint64_t first = fs->last_io.block - fs->log_first;
    uint64_t base = first * SOTFS_BLOCK;
    uint64_t avail = (uint64_t)fs->last_io.count * SOTFS_BLOCK;
    bool at_log_end = first + fs->last_io.count >= fs->log_blocks;
    for (;;) {
        uint64_t rel = fs->tail.off - base;
        parse_t parsed = rel < avail ? record_parse(fs->io, avail, rel, &fs->tail, &fs->job_rec) : PARSE_MORE;
        if (parsed == PARSE_OK) {
            visit(fs, &fs->tail, &fs->job_rec);
            cursor_advance(&fs->tail, &fs->job_rec);
            fs->valid_end = fs->tail.off;
            fs->stats.replayed++;
            continue;
        }
        if (parsed == PARSE_MORE && !at_log_end && rel >= SOTFS_BLOCK) {
            scan_request(fs);                       /* el registro sigue en bloques que no se leyeron */
            return;
        }
        /* No hay registro válido acá: es el final. Si lo que hay no son ceros, es un resto
         * (una escritura cortada, un bloque dañado) y queda anotado. */
        uint32_t look = rel >= avail ? 0 : (avail - rel < SOTFS_REC_HDR ? (uint32_t)(avail - rel) : SOTFS_REC_HDR);
        if (!all_zero(fs->io + (look ? rel : 0), look)) {
            fs->stats.torn_tail = 1;
        }
        scan_end(fs);
        return;
    }
}

static void mount_finish(sotfs_t *fs)
{
    uint8_t payload[8];
    fs->state = SOTFS_ST_READY;
    fs->phase = PH_NONE;
    fs->stats.mounts = fs->stats.by_type[SOTFS_T_MOUNT] + 1;
    put64(payload, fs->stats.mounts);
    (void)sotfs_append(fs, SOTFS_T_MOUNT, payload, sizeof payload);     /* con el disco lleno no entra: queda contado */
}

/* El recorrido terminó: valid_end es el fin del último registro válido, y ahí
 * mismo va el próximo que se agregue. */
static void scan_end(sotfs_t *fs)
{
    uint32_t in_block = (uint32_t)(fs->valid_end % SOTFS_BLOCK);
    fs->tail.off = fs->valid_end;
    fs->stage_block = fs->valid_end / SOTFS_BLOCK;
    fs->stage_len = in_block;
    fs->durable_len = in_block;
    memset(fs->stage, 0, sizeof fs->stage);
    if (in_block == 0) {
        mount_finish(fs);
        return;
    }
    /* El bloque del final tiene registros válidos: hace falta su contenido para reescribirlo. */
    request(fs, SOTFS_IO_READ, fs->log_first + fs->stage_block, 1, PH_TAIL);
}

static void tail_loaded(sotfs_t *fs)
{
    uint32_t in_block = (uint32_t)(fs->valid_end % SOTFS_BLOCK);
    memcpy(fs->stage, fs->io, in_block);            /* lo que seguía en el bloque no es válido: queda en cero */
    mount_finish(fs);
}

static void super_read(sotfs_t *fs)
{
    sotfs_layout_t layout;
    if (all_zero(fs->io, SOTFS_BLOCK) && sotfs_layout(fs->dev_blocks, &layout)) {
        /* Disco en blanco: se le da formato. Un bloque 0 con cualquier otra cosa no se toca. */
        super_build(fs->stage, &layout, 1);
        memcpy(fs->io, fs->stage, SOTFS_BLOCK);
        fs->formatted = true;
        request(fs, SOTFS_IO_WRITE, 0, 1, PH_FORMAT_WRITE);
    } else if (super_load(fs, fs->io)) {
        fs->tail = (sotfs_cursor_t){ .off = 0, .chain = fs->super_crc, .seq = 1 };
        scan_request(fs);
    } else {
        unusable(fs, super_is_v1(fs->io) ? SOTFS_WHY_OLD_FORMAT : SOTFS_WHY_BAD_SUPER);
    }
}

static void format_verified(sotfs_t *fs)
{
    if (memcmp(fs->io, fs->stage, SOTFS_BLOCK) != 0 || !super_load(fs, fs->io)) {
        unusable(fs, SOTFS_WHY_IO);
        return;
    }
    fs->tail = (sotfs_cursor_t){ .off = 0, .chain = fs->super_crc, .seq = 1 };
    scan_request(fs);
}

/* ------------------------------------------------------------------ */
/* Agregar registros y escribir grupos                                 */
/* ------------------------------------------------------------------ */

uint32_t sotfs_stage_room(const sotfs_t *fs)
{
    return SOTFS_STAGE_BYTES - fs->stage_len;
}

sotfs_err_t sotfs_append(sotfs_t *fs, uint16_t type, const void *payload, uint32_t len)
{
    if (type == 0 || type >= SOTFS_TYPES || len > SOTFS_PAYLOAD_MAX) return SOTFS_E_INVAL;
    if (fs->state != SOTFS_ST_READY) {
        fs->stats.dropped_state++;
        return SOTFS_E_STATE;
    }
    uint32_t size = record_size(len);
    if (fs->tail.off + size > fs->log_blocks * SOTFS_BLOCK) {
        fs->stats.dropped_full++;
        return SOTFS_E_FULL;
    }
    if (size > sotfs_stage_room(fs)) return SOTFS_E_BUSY;

    uint8_t *header = fs->stage + fs->stage_len;
    sotfs_record_t summary = { .type = type, .len = len, .seq = fs->tail.seq };
    put32(header, REC_MAGIC);
    put16(header + 4, type);
    put16(header + 6, 0);
    put32(header + 8, len);
    put32(header + 12, 0);
    put64(header + 16, fs->tail.seq);
    memcpy(header + SOTFS_REC_HDR, payload, len);
    summary.crc = record_crc(fs->tail.chain, header, header + SOTFS_REC_HDR, len);
    put64(header + REC_CRC_AT, summary.crc);
    memcpy(summary.payload, payload, len);
    visit(fs, &fs->tail, &summary);
    cursor_advance(&fs->tail, &summary);
    fs->stage_len += size;
    fs->stats.appended++;
    return SOTFS_OK;
}

bool sotfs_settled(const sotfs_t *fs)
{
    return fs->stage_len == fs->durable_len && !fs->io_pending && !fs->have_request;
}

/* Arma el grupo con todo lo que espera y pide escribir los bloques que toca. El
 * primero puede tener registros ya persistidos: van con los mismos bytes. Lo
 * que se agregue mientras tanto va detrás y sale en el grupo siguiente. */
static void flush_request(sotfs_t *fs)
{
    fs->flush_len = fs->stage_len;
    uint32_t blocks = (uint32_t)(align_up(fs->flush_len, SOTFS_BLOCK) / SOTFS_BLOCK);
    memcpy(fs->io, fs->stage, (size_t)blocks * SOTFS_BLOCK);
    request(fs, SOTFS_IO_WRITE, fs->log_first + fs->stage_block, blocks, PH_FLUSH_WRITE);
}

/* El grupo está en el disco y releído: es el punto de durabilidad. Los bloques
 * completos salen de la memoria; el del final se conserva para reescribirlo. */
static void flush_commit(sotfs_t *fs)
{
    uint32_t whole = fs->flush_len / SOTFS_BLOCK * SOTFS_BLOCK;
    fs->durable_len = fs->flush_len;
    fs->flush_len = 0;
    fs->retries = 0;
    fs->stats.groups++;
    fs->phase = PH_NONE;
    if (whole == 0) return;
    memmove(fs->stage, fs->stage + whole, fs->stage_len - whole);
    memset(fs->stage + fs->stage_len - whole, 0, whole);
    fs->stage_block += whole / SOTFS_BLOCK;
    fs->stage_len -= whole;
    fs->durable_len -= whole;
}

/* Una escritura falló o no se pudo releer igual. Se reintenta el mismo grupo;
 * a la tercera el almacén queda en solo lectura. */
static void flush_failed(sotfs_t *fs)
{
    fs->flush_len = 0;
    fs->phase = PH_NONE;
    if (++fs->retries >= FLUSH_TRIES) {
        fs->state = SOTFS_ST_READONLY;
    }
}

/* ------------------------------------------------------------------ */
/* Trabajos de lectura: volver a leer del disco lo persistido          */
/* ------------------------------------------------------------------ */

uint32_t sotfs_recent_count(const sotfs_t *fs, uint16_t type)
{
    if (type >= SOTFS_TYPES) return 0;
    uint64_t total = fs->stats.by_type[type];
    uint32_t kept = total < SOTFS_RECENT ? (uint32_t)total : SOTFS_RECENT;
    uint32_t durable = 0;
    for (uint32_t i = 0; i < kept; i++) {
        durable += fs->recent[type][(total - kept + i) % SOTFS_RECENT].off < durable_end(fs) ? 1u : 0u;
    }
    return durable;         /* los no persistidos son siempre los más nuevos */
}

bool sotfs_recent_at(const sotfs_t *fs, uint16_t type, uint32_t index, sotfs_cursor_t *out)
{
    if (index >= sotfs_recent_count(fs, type)) return false;
    uint64_t total = fs->stats.by_type[type];
    uint32_t kept = total < SOTFS_RECENT ? (uint32_t)total : SOTFS_RECENT;
    *out = fs->recent[type][(total - kept + index) % SOTFS_RECENT];
    return true;
}

static bool readable(const sotfs_t *fs)
{
    return fs->state == SOTFS_ST_READY || fs->state == SOTFS_ST_READONLY;
}

sotfs_err_t sotfs_read_record(sotfs_t *fs, const sotfs_cursor_t *at)
{
    if (!readable(fs)) return SOTFS_E_STATE;
    if (fs->job != JOB_NONE) return SOTFS_E_BUSY;
    if (at->off + SOTFS_REC_HDR > durable_end(fs)) return SOTFS_E_NOTFOUND;
    fs->job = JOB_RECORD;
    fs->job_done = false;
    fs->job_cursor = *at;
    return SOTFS_OK;
}

bool sotfs_job_busy(const sotfs_t *fs)
{
    return fs->job != JOB_NONE;
}

bool sotfs_job_done(const sotfs_t *fs)
{
    return fs->job != JOB_NONE && fs->job_done;
}

sotfs_err_t sotfs_record_result(sotfs_t *fs, const sotfs_record_t **rec)
{
    if (fs->job != JOB_RECORD || !fs->job_done) return SOTFS_E_BUSY;
    fs->job = JOB_NONE;
    *rec = &fs->job_rec;
    return fs->job_status;
}

static void job_request(sotfs_t *fs)
{
    uint64_t first = fs->job_cursor.off / SOTFS_BLOCK;
    uint64_t left = fs->log_blocks - first;
    request(fs, SOTFS_IO_READ, fs->log_first + first, left < 2 ? (uint32_t)left : 2, PH_JOB);
}

/* Procesa lo leído para el trabajo en curso. */
static void job_chunk(sotfs_t *fs)
{
    uint64_t base = (fs->last_io.block - fs->log_first) * SOTFS_BLOCK;
    uint64_t avail = (uint64_t)fs->last_io.count * SOTFS_BLOCK;
    uint64_t rel = fs->job_cursor.off - base;
    fs->phase = PH_NONE;
    if (record_parse(fs->io, avail, rel, &fs->job_cursor, &fs->job_rec) != PARSE_OK
        || fs->job_cursor.off + SOTFS_REC_HDR + fs->job_rec.len > durable_end(fs)) {
        fs->stats.read_errors++;
        job_finish(fs, SOTFS_E_CORRUPT);
        return;
    }
    cursor_advance(&fs->job_cursor, &fs->job_rec);
    job_finish(fs, SOTFS_OK);
}

/* ------------------------------------------------------------------ */
/* Ciclo de E/S                                                        */
/* ------------------------------------------------------------------ */

void sotfs_init(sotfs_t *fs, uint8_t *io, uint32_t io_blocks, uint64_t dev_blocks)
{
    memset(fs, 0, sizeof *fs);
    fs->io = io;
    fs->io_blocks = io_blocks;
    fs->dev_blocks = dev_blocks;
}

/* Si no hay nada en vuelo ni pedido, decide qué toca: montar, escribir un
 * grupo o avanzar un trabajo de lectura. */
static void schedule(sotfs_t *fs)
{
    if (fs->state == SOTFS_ST_INIT) {
        if (fs->dev_blocks < SOTFS_MIN_BLOCKS || fs->io_blocks < SOTFS_STAGE_BLOCKS) {
            unusable(fs, SOTFS_WHY_TOO_SMALL);
            return;
        }
        fs->state = SOTFS_ST_MOUNTING;
        request(fs, SOTFS_IO_READ, 0, 1, PH_SUPER);
    } else if (fs->state == SOTFS_ST_READY && fs->stage_len > fs->durable_len) {
        flush_request(fs);
    } else if (readable(fs) && fs->job != JOB_NONE && !fs->job_done) {
        job_request(fs);
    }
}

bool sotfs_next_io(sotfs_t *fs, sotfs_io_t *io)
{
    if (fs->io_pending) return false;
    if (!fs->have_request) {
        schedule(fs);
    }
    if (!fs->have_request) return false;
    fs->have_request = false;
    fs->io_pending = true;
    *io = fs->last_io;
    return true;
}

/* Una lectura que falla durante el montaje deja el almacén sin usar: no se
 * puede saber dónde termina la bitácora y escribir sería pisarla. */
static void mount_io_failed(sotfs_t *fs)
{
    fs->stats.read_errors++;
    unusable(fs, SOTFS_WHY_IO);
}

void sotfs_io_done(sotfs_t *fs, bool ok)
{
    if (!fs->io_pending) return;
    fs->io_pending = false;
    switch (fs->phase) {
    case PH_SUPER:
        if (ok) {
            super_read(fs);
        } else {
            mount_io_failed(fs);
        }
        break;
    case PH_FORMAT_WRITE:
        if (ok) {
            request(fs, SOTFS_IO_READ, 0, 1, PH_FORMAT_VERIFY);
        } else {
            mount_io_failed(fs);
        }
        break;
    case PH_FORMAT_VERIFY:
        if (ok) {
            format_verified(fs);
        } else {
            mount_io_failed(fs);
        }
        break;
    case PH_SCAN:
        if (ok) {
            scan_chunk(fs);
        } else {
            mount_io_failed(fs);
        }
        break;
    case PH_TAIL:
        if (ok) {
            tail_loaded(fs);
        } else {
            mount_io_failed(fs);
        }
        break;
    case PH_FLUSH_WRITE:
        if (ok) {
            request(fs, SOTFS_IO_READ, fs->last_io.block, fs->last_io.count, PH_FLUSH_VERIFY);
        } else {
            fs->stats.write_errors++;
            flush_failed(fs);
        }
        break;
    case PH_FLUSH_VERIFY:
        if (ok && memcmp(fs->io, fs->stage, fs->flush_len) == 0) {
            flush_commit(fs);
        } else {
            fs->stats.verify_errors++;
            flush_failed(fs);
        }
        break;
    case PH_JOB:
        if (ok) {
            job_chunk(fs);
        } else {
            fs->phase = PH_NONE;
            fs->stats.read_errors++;
            job_finish(fs, SOTFS_E_CORRUPT);
        }
        break;
    default:
        break;
    }
}

uint64_t sotfs_used_bytes(const sotfs_t *fs)
{
    return durable_end(fs);
}

uint64_t sotfs_capacity_bytes(const sotfs_t *fs)
{
    return fs->log_blocks * SOTFS_BLOCK;
}
