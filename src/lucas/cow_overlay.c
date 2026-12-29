/* Per-session copy-on-write-lite overlay.
 *
 * At Tier-2 (the SSH attacker) a file write is "contained" — the base canary
 * file is NEVER mutated.  But silently dropping the write is a honeypot tell:
 * an attacker who edits a file with vim, `:w`-saves, then re-reads it would see
 * the OLD content.  This overlay holds the attacker's writes per SSH session so
 * read-back is coherent within the session, while the base stays pristine; the
 * VFS layer reaps the session's entries when the SSH session ends.
 *
 * The orch is a freestanding sotKernel process: NO host malloc.  This module is a
 * fixed static pool (16 * 64 KiB = 1 MiB BSS), pure C string/mem ops, no sotKernel
 * deps — so it compiles standalone with `cc` for the host unit test.
 *
 * An attacker controls both `path` and `content`, so EVERY copy is bounded.
 */
#include "lucas/cow_overlay.h"
#include <string.h>

typedef struct {
    uint8_t  used;
    uint32_t session;
    char     path[LUCAS_COW_MAX_PATH];
    uint32_t len;
    uint8_t  data[LUCAS_COW_MAX_BYTES];
} cow_entry_t;

static cow_entry_t g_cow[LUCAS_COW_MAX_ENTRIES];

void lucas_cow_init(void)
{
    for (int i = 0; i < LUCAS_COW_MAX_ENTRIES; i++) {
        g_cow[i].used = 0;
    }
}

/* Linear scan for a used entry matching BOTH session and path (exact). */
static cow_entry_t *lucas_cow_find(uint32_t session, const char *path)
{
    if (!path) {
        return 0;
    }
    for (int i = 0; i < LUCAS_COW_MAX_ENTRIES; i++) {
        cow_entry_t *e = &g_cow[i];
        if (e->used && e->session == session && strcmp(e->path, path) == 0) {
            return e;
        }
    }
    return 0;
}

int lucas_cow_has(uint32_t session, const char *path)
{
    return lucas_cow_find(session, path) ? 1 : 0;
}

/* La entrada de (session, path), o una nueva y VACIA.  NULL si la tabla esta
 * llena o si la ruta no entra.
 *
 * Antes la ruta se cortaba a la capacidad del campo y se buscaba entera: una de
 * 96 bytes o mas se guardaba y no se encontraba nunca.  El write devolvia exito,
 * la relectura daba lo viejo, y cada write a la misma ruta gastaba otra entrada
 * hasta agotar la tabla. */
static cow_entry_t *lucas_cow_claim(uint32_t session, const char *path)
{
    cow_entry_t *e = lucas_cow_find(session, path);
    if (e) {
        return e;
    }
    size_t plen = strlen(path);
#ifndef MUT_COW_PATH_CUT
    if (plen >= LUCAS_COW_MAX_PATH) {
        return 0;
    }
#else
    if (plen >= LUCAS_COW_MAX_PATH) plen = LUCAS_COW_MAX_PATH - 1;
#endif
    int room = 0;
    e = 0;
    for (int i = 0; i < LUCAS_COW_MAX_ENTRIES; i++) {
        if (!g_cow[i].used) {
            room++;
            if (!e) e = &g_cow[i];
        }
    }
#ifndef MUT_COW_NO_RESERVE
    if ((session & LUCAS_COW_GROUP) && room <= LUCAS_COW_RESERVED) {
        return 0;
    }
#endif
    if (!e) {
        return 0;
    }
    e->used = 1;
    e->session = session;
    memcpy(e->path, path, plen);
    e->path[plen] = '\0';
    e->len = 0;
    return e;
}

int lucas_cow_write(uint32_t session, const char *path,
                    const uint8_t *src, uint32_t n)
{
    if (!path || (n && !src)) {
        return -28; /* -ENOSPC: refuse a malformed write the same as no-space */
    }
    if (n > LUCAS_COW_MAX_BYTES) {
        return -28; /* -ENOSPC: per-entry cap → believable for a big :w */
    }

    /* Overwrite an existing (session,path) entry, else claim a free slot. */
    cow_entry_t *e = lucas_cow_claim(session, path);
    if (!e) {
        return -28; /* -ENOSPC: overlay table full, or a path no entry can name */
    }
    /* Bound the attacker-controlled content (n already <= MAX_BYTES). */
    if (n) {
        memcpy(e->data, src, n);
    }
    e->len = n;
    return 0;
}

/* La entrada de (session, path), con la base adentro si es nueva. */
static cow_entry_t *lucas_cow_copy_up(uint32_t session, const char *path,
                                      const uint8_t *base, uint64_t base_len)
{
    cow_entry_t *e = lucas_cow_find(session, path);
    if (e) {
        return e;
    }
#ifdef MUT_COW_BASE_CUT
    if (base_len > LUCAS_COW_MAX_BYTES) base_len = LUCAS_COW_MAX_BYTES;
#endif
    if (base_len > LUCAS_COW_MAX_BYTES || (base_len && !base)) {
        return 0;
    }
    e = lucas_cow_claim(session, path);
    if (e && base_len) {
        memcpy(e->data, base, (size_t)base_len);
        e->len = (uint32_t)base_len;
    }
    return e;
}

int lucas_cow_splice(uint32_t session, const char *path,
                     const uint8_t *base, uint64_t base_len,
                     uint64_t off, const uint8_t *src, uint32_t n)
{
    if (!path || (n && !src)) {
        return -28;
    }
    if (n == 0) {
        return 0;               /* write(fd, buf, 0) no cambia el archivo */
    }
    /* El tope se mira ANTES de copiar la base: una negativa no deja rastro. */
    if (off > LUCAS_COW_MAX_BYTES || n > LUCAS_COW_MAX_BYTES - off) {
        return -28;
    }
    cow_entry_t *e = lucas_cow_copy_up(session, path, base, base_len);
    if (!e) {
        return -28;
    }
    if (off > e->len) {
        memset(e->data + e->len, 0, (size_t)(off - e->len));   /* el hueco se lee como ceros */
    }
    memcpy(e->data + off, src, n);
    if (off + n > e->len) {
        e->len = (uint32_t)(off + n);
    }
    return (int)n;
}

int lucas_cow_read(uint32_t session, const char *path,
                   uint8_t *dst, uint32_t max)
{
    cow_entry_t *e = lucas_cow_find(session, path);
    if (!e) {
        return -1;
    }
    if (!dst || max == 0) {
        return 0;
    }
    uint32_t n = e->len < max ? e->len : max;
    memcpy(dst, e->data, n);
    return (int)n;
}

int lucas_cow_truncate(uint32_t session, const char *path,
                       const uint8_t *base, uint64_t base_len, uint64_t newlen)
{
    if (!path || newlen > LUCAS_COW_MAX_BYTES) {
        return -28; /* -ENOSPC */
    }
    /* Vaciar no necesita la base: `> archivo` sirve tambien para uno que no entra. */
#ifndef MUT_COW_TRUNCATE_FORGETS
    cow_entry_t *e = newlen ? lucas_cow_copy_up(session, path, base, base_len)
                            : lucas_cow_claim(session, path);
    if (!e) {
        return -28;
    }
#else
    cow_entry_t *e = lucas_cow_find(session, path);     /* lo que hacia antes: sin entrada, exito y nada mas */
    (void)base; (void)base_len;
    if (!e) return 0;
#endif
    if (newlen > e->len) {
        memset(e->data + e->len, 0, (size_t)(newlen - e->len)); /* extend → zero-fill */
    }
    e->len = (uint32_t)newlen;              /* shrink → drop the tail (the F3 fix) */
    return 0;
}

void lucas_cow_reap(uint32_t session)
{
    for (int i = 0; i < LUCAS_COW_MAX_ENTRIES; i++) {
        if (g_cow[i].used && g_cow[i].session == session) {
            g_cow[i].used = 0;
        }
    }
}

void lucas_cow_drop(const char *path)
{
    for (int i = 0; i < LUCAS_COW_MAX_ENTRIES; i++) {
        if (g_cow[i].used && strcmp(g_cow[i].path, path) == 0) {
            g_cow[i].used = 0;
        }
    }
}

/* Largo del contenido de la sesion para `path`, o -1 si no lo reescribio. */
int lucas_cow_len(uint32_t session, const char *path)
{
    cow_entry_t *e = lucas_cow_find(session, path);
    return e ? (int)e->len : -1;
}
