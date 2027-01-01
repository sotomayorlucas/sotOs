/* SPDX-License-Identifier: MIT
 * store · implementación. Las claves, el troceo y las garantías están en store.h.
 *
 * Orden del archivo: codificación, claves, errores, abrir, transacciones,
 * `.mrepro`, blobs (manifiesto, escribir, leer, listar) y generaciones.
 */
#include "store.h"
#include <string.h>
#include "sha256.h"

static const char K_MREPRO[] = "mrepro/";
static const char K_EXPORT[] = "meta/export";
static const char K_NEXT[] = "meta/mrepro-next";
static const char K_MANIFEST[] = "manifest/";
static const char K_BLOB[] = "blob/";
static const char K_TRACE[] = "trace/";
static const char K_TRACE_NEXT[] = "meta/trace-next";
static const char K_PAYLOAD[] = "payload/";
static const char K_PAYLOAD_NEXT[] = "meta/payload-next";

/* Una clave en armado: nunca pasa de SOTDB_KEY_MAX porque sus partes están acotadas
 * (un prefijo fijo, un nombre de hasta STORE_NAME_MAX y un número). */
typedef struct key {
    uint8_t bytes[SOTDB_KEY_MAX];
    uint32_t len;
} key_t;

_Static_assert(sizeof K_BLOB + STORE_NAME_MAX + 1 + 4 <= SOTDB_KEY_MAX, "la clave más larga entra");
_Static_assert(STORE_CHUNK <= SOTDB_VAL_MAX && STORE_MANIFEST_BYTES <= SOTDB_VAL_MAX, "un trozo entra en un valor");

/* ------------------------------------------------------------------ */
/* Codificación                                                        */
/* ------------------------------------------------------------------ */

static void put32le(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

static uint32_t get32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put64le(uint8_t *p, uint64_t v)
{
    put32le(p, (uint32_t)v);
    put32le(p + 4, (uint32_t)(v >> 32));
}

static uint64_t get64le(const uint8_t *p)
{
    return (uint64_t)get32le(p) | ((uint64_t)get32le(p + 4) << 32);
}

/* ------------------------------------------------------------------ */
/* Claves                                                              */
/* ------------------------------------------------------------------ */

static void key_text(key_t *k, const char *text)
{
    size_t n = strlen(text);
    memcpy(k->bytes + k->len, text, n);
    k->len += (uint32_t)n;
}

static void key_be(key_t *k, uint64_t v, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; i++) {
        k->bytes[k->len++] = (uint8_t)(v >> (8 * (bytes - 1 - i)));
    }
}

static void key_mrepro(key_t *k, uint64_t seq)
{
    k->len = 0;
    key_text(k, K_MREPRO);
    key_be(k, seq, 8);
}

static void key_manifest(key_t *k, const char *name)
{
    k->len = 0;
    key_text(k, K_MANIFEST);
    key_text(k, name);
}

static void key_chunk(key_t *k, const char *name, uint32_t index)
{
    k->len = 0;
    key_text(k, K_BLOB);
    key_text(k, name);
    key_text(k, "/");
    key_be(k, index, 4);
}

static bool name_ok(const char *name)
{
    size_t n = 0;
    while (n <= STORE_NAME_MAX && name[n]) {
        char c = name[n++];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_'
                  || c == '-';
        if (!ok) return false;
    }
    return n >= 1 && n <= STORE_NAME_MAX;
}

/* ------------------------------------------------------------------ */
/* Errores                                                             */
/* ------------------------------------------------------------------ */

/* El error de este módulo para un código de sotDB, contándolo. */
static store_err_t fail(store_t *st, int rc)
{
    switch (rc) {
    case SOTDB_E_CORRUPT:
        st->stats.corrupt_reads++;
        return STORE_E_CORRUPT;
    case SOTDB_E_FULL:
        st->stats.full++;
        return STORE_E_FULL;
    case SOTDB_E_IO:
    case SOTDB_E_REOPEN:
        st->stats.io_errors++;
        return STORE_E_IO;
    case SOTDB_E_TOO_LONG:
    case SOTDB_E_INVALID:
        return STORE_E_INVAL;
    default:
        return STORE_E_STATE;
    }
}

/* ------------------------------------------------------------------ */
/* Abrir                                                               */
/* ------------------------------------------------------------------ */

static int load_next_mrepro(store_t *st)
{
    uint8_t val[8];
    uint32_t len = 0;
    int rc = sotdb_get((const uint8_t *)K_NEXT, sizeof K_NEXT - 1, val, sizeof val, &len);
    if (rc < 0) return rc == SOTDB_E_BUFFER ? SOTDB_E_CORRUPT : rc;
    if (rc == 1 && len != sizeof val) return SOTDB_E_CORRUPT;
    st->mrepro_next = rc == 1 ? get64le(val) : 1;
    return st->mrepro_next >= 1 ? SOTDB_OK : SOTDB_E_CORRUPT;
}

static int count_blobs(store_t *st)
{
    store_blob_info_t info;
    char after[STORE_NAME_MAX + 1] = "";
    st->blobs = 0;
    for (;;) {
        store_err_t rc = store_blob_next(st, after, &info);
        if (rc == STORE_E_NOTFOUND) return SOTDB_OK;
        if (rc != STORE_OK) return rc == STORE_E_CORRUPT ? SOTDB_E_CORRUPT : SOTDB_E_IO;
        memcpy(after, info.name, sizeof after);
        st->blobs++;
    }
}

/* Lee de la base lo que este módulo recuerda de ella. */
static int load_next_trace(store_t *st)
{
    uint8_t val[8];
    uint32_t len = 0;
    int rc = sotdb_get((const uint8_t *)K_TRACE_NEXT, sizeof K_TRACE_NEXT - 1, val, sizeof val, &len);
    if (rc < 0) return rc == SOTDB_E_BUFFER ? SOTDB_E_CORRUPT : rc;
    if (rc == 1 && len != sizeof val) return SOTDB_E_CORRUPT;
    st->trace_next = rc == 1 ? get64le(val) : 1;
    return st->trace_next >= 1 ? SOTDB_OK : SOTDB_E_CORRUPT;
}

static int load_next_payload(store_t *st)
{
    uint8_t val[8];
    uint32_t len = 0;
    int rc = sotdb_get((const uint8_t *)K_PAYLOAD_NEXT, sizeof K_PAYLOAD_NEXT - 1, val, sizeof val, &len);
    if (rc < 0) return rc;
    if (rc == 1 && len != sizeof val) return SOTDB_E_CORRUPT;
    st->payload_next = rc == 1 ? get64le(val) : 1;
    return st->payload_next >= 1 ? SOTDB_OK : SOTDB_E_CORRUPT;
}

static int load_counts(store_t *st)
{
    st->state = STORE_ST_OPEN;          /* las lecturas de abajo la necesitan abierta */
    st->mrepro_next = 1;
    st->trace_next = 1;
    st->payload_next = 1;
    int rc = load_next_mrepro(st);
    if (rc == SOTDB_OK) {
        rc = load_next_trace(st);
    }
    if (rc == SOTDB_OK) {
        rc = load_next_payload(st);
    }
    if (rc == SOTDB_OK) {
        rc = count_blobs(st);
    }
    return rc;
}

/* Deja `st` como corresponde al resultado de abrir (o formatear) la base. Si la base abrió
 * y lo que no verifica son las cuentas de este módulo, queda dañada: legible, no escribible. */
static store_err_t opened(store_t *st, int rc, uint64_t pages, store_state_t on_failure)
{
    st->pages = pages;
    st->why = rc;
    if (rc != SOTDB_OK) {
        st->state = on_failure;
        return fail(st, rc);
    }
    rc = load_counts(st);
    if (rc == SOTDB_OK) return STORE_OK;
    st->state = rc == SOTDB_E_CORRUPT ? STORE_ST_DAMAGED : on_failure;
    st->why = rc;
    st->mrepro_next = 1;
    st->trace_next = 1;
    st->payload_next = 1;
    st->blobs = 0;
    return fail(st, rc);
}

static bool readable(const store_t *st)
{
    return st->state == STORE_ST_OPEN || st->state == STORE_ST_DAMAGED;
}

store_err_t store_format(store_t *st, uint64_t pages)
{
    memset(st, 0, sizeof *st);
    st->formatted = true;
    return opened(st, sotdb_format(pages), pages, STORE_ST_CLOSED);
}

store_err_t store_open(store_t *st, uint64_t pages)
{
    memset(st, 0, sizeof *st);
    return opened(st, sotdb_open(pages), pages, STORE_ST_CLOSED);
}

/* ------------------------------------------------------------------ */
/* Transacciones                                                       */
/* ------------------------------------------------------------------ */

/* Una escritura no se confirmó. Si sotDB ya no sabe qué generación quedó en el
 * disco, se reabre (eso relee las cuentas); si no se puede, queda fuera de servicio. */
static store_err_t write_failed(store_t *st, int rc)
{
    store_stats_t stats = st->stats;
    sotdb_abort();
    stats.failed_writes++;
    if (rc == SOTDB_E_REOPEN) {
        stats.reopens++;
        (void)opened(st, sotdb_open(st->pages), st->pages, STORE_ST_FAILED);
    }
    st->stats = stats;
    return fail(st, rc);
}

static store_err_t commit(store_t *st)
{
    int rc = sotdb_commit(NULL);
    if (rc != SOTDB_OK) return write_failed(st, rc);
    st->stats.commits++;
    return STORE_OK;
}

/* ------------------------------------------------------------------ */
/* `.mrepro`                                                           */
/* ------------------------------------------------------------------ */

store_err_t store_mrepro_put(store_t *st, const uint8_t *artifact, uint32_t len, uint64_t *seq)
{
    key_t key;
    uint8_t next[8];
    if (st->state != STORE_ST_OPEN) return STORE_E_STATE;
    if (len == 0 || len > STORE_MREPRO_MAX) return STORE_E_INVAL;
    uint64_t mine = st->mrepro_next;
    key_mrepro(&key, mine);
    put64le(next, mine + 1);
    int rc = sotdb_begin();
    if (rc == SOTDB_OK) {
        rc = sotdb_put(key.bytes, key.len, artifact, len);
    }
    if (rc == SOTDB_OK) {
        rc = sotdb_put((const uint8_t *)K_NEXT, sizeof K_NEXT - 1, next, sizeof next);
    }
    if (rc != SOTDB_OK) return write_failed(st, rc);
    store_err_t done = commit(st);
    /* Tras un commit dudoso se reabrió y `mrepro_next` es el del disco: si avanzó, quedó. */
    if (done != STORE_OK && !(st->state == STORE_ST_OPEN && st->mrepro_next == mine + 1)) return done;
    st->mrepro_next = mine + 1;
    *seq = mine;
    return STORE_OK;
}

uint64_t store_mrepro_count(const store_t *st)
{
    return st->state == STORE_ST_OPEN ? st->mrepro_next - 1 : 0;
}

store_err_t store_mrepro_get(store_t *st, uint64_t seq, uint8_t *out, uint32_t cap, uint32_t *len)
{
    key_t key;
    if (!readable(st)) return STORE_E_STATE;
    key_mrepro(&key, seq);
    int rc = sotdb_get(key.bytes, key.len, out, cap, len);
    if (rc < 0) return fail(st, rc);
    return rc == 1 ? STORE_OK : STORE_E_NOTFOUND;
}

/* ------------------------------------------------------------------ */
/* Registros de sotTrace                                               */
/* ------------------------------------------------------------------ */

static void key_trace(key_t *k, uint64_t position)
{
    k->len = 0;
    key_text(k, K_TRACE);
    key_be(k, position, 8);
}

store_err_t store_trace_put(store_t *st, const uint8_t *records, uint32_t n)
{
    key_t key;
    uint8_t next[8];
    if (st->state != STORE_ST_OPEN) return STORE_E_STATE;
    if (n == 0 || n > STORE_TRACE_BATCH) return STORE_E_INVAL;
    uint64_t first = st->trace_next;
    int rc = sotdb_begin();
    for (uint32_t i = 0; rc == SOTDB_OK && i < n; i++) {
        key_trace(&key, first + i);
        rc = sotdb_put(key.bytes, key.len, records + i * STORE_TRACE_BYTES, STORE_TRACE_BYTES);
    }
    if (rc == SOTDB_OK) {
        put64le(next, first + n);
        rc = sotdb_put((const uint8_t *)K_TRACE_NEXT, sizeof K_TRACE_NEXT - 1, next, sizeof next);
    }
    if (rc != SOTDB_OK) return write_failed(st, rc);
    store_err_t done = commit(st);
    /* Como con los `.mrepro`: tras un commit dudoso vale lo que dice el disco. */
    if (done != STORE_OK && !(st->state == STORE_ST_OPEN && st->trace_next == first + n)) return done;
    st->trace_next = first + n;
    return STORE_OK;
}

uint64_t store_trace_count(const store_t *st)
{
    return st->state == STORE_ST_OPEN ? st->trace_next - 1 : 0;
}

store_err_t store_trace_get(store_t *st, uint64_t position, uint8_t out[STORE_TRACE_BYTES])
{
    key_t key;
    uint32_t len = 0;
    if (!readable(st)) return STORE_E_STATE;
    key_trace(&key, position);
    int rc = sotdb_get(key.bytes, key.len, out, STORE_TRACE_BYTES, &len);
    if (rc < 0) return fail(st, rc);
    if (rc == 1 && len != STORE_TRACE_BYTES) return fail(st, SOTDB_E_CORRUPT);
    return rc == 1 ? STORE_OK : STORE_E_NOTFOUND;
}

/* ------------------------------------------------------------------ */
/* Cargas de señuelos (v1.3)                                           */
/* ------------------------------------------------------------------ */

static void key_payload(key_t *k, uint64_t position)
{
    k->len = 0;
    key_text(k, K_PAYLOAD);
    key_be(k, position, 8);
}

store_err_t store_payload_put(store_t *st, const uint8_t *payload, uint32_t len)
{
    key_t key;
    uint8_t next[8];
    if (st->state != STORE_ST_OPEN) return STORE_E_STATE;
    if (len == 0 || len > STORE_MREPRO_MAX) return STORE_E_INVAL;
    uint64_t mine = st->payload_next;
    key_payload(&key, mine);
    put64le(next, mine + 1);
    int rc = sotdb_begin();
    if (rc == SOTDB_OK) {
        rc = sotdb_put(key.bytes, key.len, payload, len);
    }
    if (rc == SOTDB_OK) {
        rc = sotdb_put((const uint8_t *)K_PAYLOAD_NEXT, sizeof K_PAYLOAD_NEXT - 1, next, sizeof next);
    }
    if (rc != SOTDB_OK) return write_failed(st, rc);
    store_err_t done = commit(st);
    /* Como con los `.mrepro`: tras un commit dudoso vale lo que dice el disco. */
    if (done != STORE_OK && !(st->state == STORE_ST_OPEN && st->payload_next == mine + 1)) return done;
    st->payload_next = mine + 1;
    return STORE_OK;
}

uint64_t store_payload_count(const store_t *st)
{
    return st->state == STORE_ST_OPEN ? st->payload_next - 1 : 0;
}

store_err_t store_payload_get(store_t *st, uint64_t position, uint8_t *out, uint32_t cap, uint32_t *len)
{
    key_t key;
    if (!readable(st)) return STORE_E_STATE;
    key_payload(&key, position);
    int rc = sotdb_get(key.bytes, key.len, out, cap, len);
    if (rc < 0) return fail(st, rc);
    return rc == 1 ? STORE_OK : STORE_E_NOTFOUND;
}

/* ------------------------------------------------------------------ */
/* Blobs: el manifiesto                                                */
/* ------------------------------------------------------------------ */

static uint32_t chunks_of(uint32_t len)
{
    return (len + STORE_CHUNK - 1) / STORE_CHUNK;
}

static void manifest_encode(uint8_t *out, uint32_t len, const uint8_t sha256[32])
{
    put32le(out, len);
    put32le(out + 4, chunks_of(len));
    memcpy(out + 8, sha256, 32);
}

/* Acepta solo lo que manifest_encode pudo haber escrito. */
static bool manifest_decode(const uint8_t *val, uint32_t val_len, store_blob_info_t *info)
{
    if (val_len != STORE_MANIFEST_BYTES) return false;
    info->len = get32le(val);
    info->chunks = get32le(val + 4);
    memcpy(info->sha256, val + 8, 32);
    return info->len <= STORE_BLOB_MAX && info->chunks == chunks_of(info->len);
}

/* STORE_OK y el manifiesto, STORE_E_NOTFOUND, o el error de leerlo. */
static store_err_t manifest_read(store_t *st, const char *name, store_blob_info_t *info)
{
    key_t key;
    uint8_t val[STORE_MANIFEST_BYTES];
    uint32_t len = 0;
    key_manifest(&key, name);
    int rc = sotdb_get(key.bytes, key.len, val, sizeof val, &len);
    if (rc == 0) return STORE_E_NOTFOUND;
    if (rc < 0) return fail(st, rc == SOTDB_E_BUFFER ? SOTDB_E_CORRUPT : rc);
    memset(info, 0, sizeof *info);
    memcpy(info->name, name, strlen(name));
    return manifest_decode(val, len, info) ? STORE_OK : fail(st, SOTDB_E_CORRUPT);
}

/* ------------------------------------------------------------------ */
/* Blobs: escribir                                                     */
/* ------------------------------------------------------------------ */

static int chunks_write(const char *name, const uint8_t *data, uint32_t len)
{
    key_t key;
    int rc = SOTDB_OK;
    for (uint32_t i = 0; i < chunks_of(len) && rc == SOTDB_OK; i++) {
        uint32_t off = i * STORE_CHUNK;
        key_chunk(&key, name, i);
        rc = sotdb_put(key.bytes, key.len, data + off, len - off < STORE_CHUNK ? len - off : STORE_CHUNK);
    }
    return rc;
}

/* Borra los trozos [from, to) que dejó la versión anterior del blob. */
static int chunks_delete(const char *name, uint32_t from, uint32_t to)
{
    key_t key;
    int rc = 0;
    for (uint32_t i = from; i < to && rc >= 0; i++) {
        key_chunk(&key, name, i);
        rc = sotdb_delete(key.bytes, key.len);
    }
    return rc < 0 ? rc : SOTDB_OK;
}

store_err_t store_blob_put(store_t *st, const char *name, const uint8_t *data, uint32_t len)
{
    key_t key;
    store_blob_info_t old;
    uint8_t manifest[STORE_MANIFEST_BYTES];
    uint8_t digest[32];
    if (st->state != STORE_ST_OPEN) return STORE_E_STATE;
    if (!name_ok(name) || len > STORE_BLOB_MAX) return STORE_E_INVAL;
    store_err_t had = manifest_read(st, name, &old);
    if (had != STORE_OK && had != STORE_E_NOTFOUND) return had;
    mc_sha256(data, len, digest);
    manifest_encode(manifest, len, digest);
    key_manifest(&key, name);
    int rc = sotdb_begin();
    if (rc == SOTDB_OK) {
        rc = chunks_write(name, data, len);
    }
    if (rc == SOTDB_OK && had == STORE_OK) {
        rc = chunks_delete(name, chunks_of(len), old.chunks);
    }
    if (rc == SOTDB_OK) {
        rc = sotdb_put(key.bytes, key.len, manifest, sizeof manifest);
    }
    if (rc != SOTDB_OK) return write_failed(st, rc);
    store_err_t done = commit(st);
    if (done == STORE_OK && had == STORE_E_NOTFOUND) {
        st->blobs++;
    }
    return done;
}

/* ------------------------------------------------------------------ */
/* Blobs: leer                                                         */
/* ------------------------------------------------------------------ */

/* Lee los trozos en orden, acumula su SHA-256 y copia el principio a `out`.
 * Cada trozo tiene que estar y medir exactamente lo que le toca. */
static store_err_t chunks_read(store_t *st, const store_blob_info_t *info, uint8_t *out, uint32_t cap,
                               uint8_t digest[32])
{
    key_t key;
    uint8_t chunk[STORE_CHUNK];
    mc_sha256_t sha;
    mc_sha256_init(&sha);
    for (uint32_t i = 0; i < info->chunks; i++) {
        uint32_t off = i * STORE_CHUNK;
        uint32_t want = info->len - off < STORE_CHUNK ? info->len - off : STORE_CHUNK;
        uint32_t got = 0;
        key_chunk(&key, info->name, i);
        int rc = sotdb_get(key.bytes, key.len, chunk, sizeof chunk, &got);
        if (rc < 0) return fail(st, rc == SOTDB_E_BUFFER ? SOTDB_E_CORRUPT : rc);
        if (rc == 0 || got != want) return fail(st, SOTDB_E_CORRUPT);
        mc_sha256_update(&sha, chunk, got);
        if (off < cap) {
            memcpy(out + off, chunk, cap - off < got ? cap - off : got);
        }
    }
    mc_sha256_final(&sha, digest);
    return STORE_OK;
}

store_err_t store_blob_get(store_t *st, const char *name, uint8_t *out, uint32_t cap, uint32_t *out_len,
                           store_blob_info_t *info)
{
    uint8_t digest[32];
    *out_len = 0;
    if (!readable(st)) return STORE_E_STATE;
    if (!name_ok(name)) return STORE_E_INVAL;
    store_err_t rc = manifest_read(st, name, info);
    if (rc == STORE_OK) {
        rc = chunks_read(st, info, out, cap, digest);
    }
    if (rc == STORE_OK && mc_ct_diff(digest, info->sha256, 32) != 0) {
        rc = STORE_E_HASH;
    }
    if (rc != STORE_OK) {
        memset(out, 0, cap);            /* sin verificar no se entrega nada */
        return rc;
    }
    *out_len = info->len < cap ? info->len : cap;
    return STORE_OK;
}

store_err_t store_blob_chunk(store_t *st, const char *name, uint32_t index, uint8_t *out, uint32_t *out_len,
                             store_blob_info_t *info)
{
    key_t key;
    *out_len = 0;
    if (!readable(st)) return STORE_E_STATE;
    if (!name_ok(name)) return STORE_E_INVAL;
    store_err_t found = manifest_read(st, name, info);
    if (found != STORE_OK) return found;
    if (index >= info->chunks) return STORE_E_NOTFOUND;
    uint32_t off = index * STORE_CHUNK;
    uint32_t want = info->len - off < STORE_CHUNK ? info->len - off : STORE_CHUNK;
    key_chunk(&key, name, index);
    int rc = sotdb_get(key.bytes, key.len, out, STORE_CHUNK, out_len);
    if (rc == 1 && *out_len == want) return STORE_OK;
    *out_len = 0;
    return fail(st, rc < 0 && rc != SOTDB_E_BUFFER ? rc : SOTDB_E_CORRUPT);
}

/* ------------------------------------------------------------------ */
/* Paquetes de evidencia                                               */
/* ------------------------------------------------------------------ */

#define EXPORT_BYTES 40u        /* número (u64 LE) y SHA-256 */

store_err_t store_export_last(store_t *st, uint64_t *counter, uint8_t digest[32])
{
    uint8_t val[EXPORT_BYTES];
    uint32_t len = 0;
    *counter = 0;
    memset(digest, 0, 32);
    if (st->state != STORE_ST_OPEN) return STORE_E_STATE;
    int rc = sotdb_get((const uint8_t *)K_EXPORT, sizeof K_EXPORT - 1, val, sizeof val, &len);
    if (rc == 0) return STORE_OK;
    if (rc < 0 || len != sizeof val) return fail(st, rc < 0 && rc != SOTDB_E_BUFFER ? rc : SOTDB_E_CORRUPT);
    *counter = get64le(val);
    memcpy(digest, val + 8, 32);
    return STORE_OK;
}

store_err_t store_export_commit(store_t *st, uint64_t counter, const uint8_t digest[32])
{
    uint64_t last;
    uint8_t val[EXPORT_BYTES], ignored[32];
    store_err_t had = store_export_last(st, &last, ignored);
    if (had != STORE_OK) return had;
    if (counter != last + 1) return STORE_E_INVAL;
    put64le(val, counter);
    memcpy(val + 8, digest, 32);
    int rc = sotdb_begin();
    if (rc == SOTDB_OK) {
        rc = sotdb_put((const uint8_t *)K_EXPORT, sizeof K_EXPORT - 1, val, sizeof val);
    }
    return rc == SOTDB_OK ? commit(st) : write_failed(st, rc);
}

/* ------------------------------------------------------------------ */
/* Blobs: listar                                                       */
/* ------------------------------------------------------------------ */

/* ¿`key` es "manifest/" + un nombre válido? Si lo es, lo copia a `name`. */
static bool manifest_key_name(const key_t *key, char *name)
{
    uint32_t prefix = sizeof K_MANIFEST - 1;
    if (key->len <= prefix || key->len > prefix + STORE_NAME_MAX || memcmp(key->bytes, K_MANIFEST, prefix) != 0) {
        return false;
    }
    memcpy(name, key->bytes + prefix, key->len - prefix);
    name[key->len - prefix] = 0;
    return name_ok(name);
}

store_err_t store_blob_next(store_t *st, const char *after, store_blob_info_t *info)
{
    key_t key;
    uint8_t val[SOTDB_VAL_MAX];
    uint32_t val_len = 0;
    uint32_t prefix = sizeof K_MANIFEST - 1;
    if (!readable(st)) return STORE_E_STATE;
    if (after[0] && !name_ok(after)) return STORE_E_INVAL;
    key_manifest(&key, after);
    /* Con `after` vacío la clave es el prefijo solo, que no es de ningún manifiesto. */
    int rc = sotdb_scan(key.bytes, key.len, 0, key.bytes, sizeof key.bytes, &key.len, val, sizeof val, &val_len);
    if (rc < 0) return fail(st, rc);
    if (rc == 0 || key.len < prefix || memcmp(key.bytes, K_MANIFEST, prefix) != 0) return STORE_E_NOTFOUND;
    memset(info, 0, sizeof *info);
    if (!manifest_key_name(&key, info->name) || !manifest_decode(val, val_len, info)) return fail(st, SOTDB_E_CORRUPT);
    return STORE_OK;
}

/* ------------------------------------------------------------------ */
/* Generaciones                                                        */
/* ------------------------------------------------------------------ */

void store_info(const store_t *st, sotdb_info_t *info)
{
    memset(info, 0, sizeof *info);
    if (readable(st)) {
        sotdb_info(info);
    }
}

int store_snapshot(store_t *st, sotdb_info_t *info)
{
    if (!readable(st)) return STORE_E_STATE;
    int rc = sotdb_snapshot(info);
    if (rc == SOTDB_E_SNAPSHOTS) return STORE_E_FULL;
    return rc < 0 ? fail(st, rc) : rc;
}

uint32_t store_release_all(store_t *st)
{
    uint32_t released = 0;
    if (!readable(st)) return 0;
    for (int i = 0; i < SOTDB_SNAPSHOTS_MAX; i++) {
        released += sotdb_release(i) == SOTDB_OK ? 1u : 0u;
    }
    return released;
}

store_err_t store_verify(store_t *st, int snapshot, sotdb_info_t *info)
{
    if (!readable(st)) return STORE_E_STATE;
    int rc = sotdb_verify(snapshot, info);
    if (rc == SOTDB_E_SNAPSHOTS) return STORE_E_NOTFOUND;
    return rc == SOTDB_OK ? STORE_OK : fail(st, rc);
}
