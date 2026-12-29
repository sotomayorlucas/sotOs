/* Host unit · LEY 1 del ADR 0013 sobre el overlay de sesion.
 *
 * Una sesion modifica un archivo de la base y lo vuelve a mirar.  Todo lo que se le
 * contesta lo tiene que poder explicar una maquina honesta, asi que al lado del
 * overlay corre una: un archivo comun en memoria con la semantica de Linux.  Se
 * recorren TODAS las secuencias de DEPTH operaciones desde varias bases y despues de
 * cada operacion se comparan el largo y el contenido.
 *
 * Una negativa (-ENOSPC) es una respuesta honesta y no cambia ninguno de los dos.
 * Lo que no puede pasar es exito y que la relectura lo desmienta. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lucas/cow_overlay.h"

#ifndef DEPTH
#define DEPTH 5
#endif
#define CAP  LUCAS_COW_MAX_BYTES
#define SESS 7u

typedef struct { uint32_t len; uint8_t b[CAP + 8]; } file_t;

static const char  *g_path;
static uint8_t      g_base[CAP + 8];
static uint32_t     g_base_len;
static file_t       g_honest;
static uint8_t      g_seen[CAP + 8];
static unsigned long g_histories, g_checks, g_denied;

/* Lo que hacen los backends: el overlay si hay, si no la base. */
static uint32_t session_read(uint8_t *out)
{
    if (lucas_cow_has(SESS, g_path)) {
        int n = lucas_cow_read(SESS, g_path, out, CAP);
        return n < 0 ? 0u : (uint32_t)n;
    }
    memcpy(out, g_base, g_base_len);
    return g_base_len;
}

static uint32_t session_size(void)
{
    int n = lucas_cow_len(SESS, g_path);
    return n >= 0 ? (uint32_t)n : g_base_len;
}

enum { W_START, W_APPEND, W_HOLE, W_EMPTY, T_ZERO, T_SHRINK, T_GROW, OPS };
static const char *const OPNAME[OPS] = {
    "write(0,\"XY\")", "append(\"z\")", "write(fin+3,\"H\")", "write(0,\"\",0)",
    "truncate(0)", "truncate(2)", "truncate(9)" };

static int honest_write(uint64_t off, const char *s, uint32_t n)
{
    if (n == 0) return 0;
    if (off > g_honest.len) memset(g_honest.b + g_honest.len, 0, (size_t)(off - g_honest.len));
    memcpy(g_honest.b + off, s, n);
    if (off + n > g_honest.len) g_honest.len = (uint32_t)(off + n);
    return (int)n;
}

static int apply(int op)
{
    const char *s = ""; uint64_t off = 0, newlen = 0; uint32_t n = 0; int trunc = 0;
    switch (op) {
    case W_START:  s = "XY"; n = 2; break;
    case W_APPEND: s = "z";  n = 1; off = session_size(); break;       /* O_APPEND pregunta el tamaño */
    case W_HOLE:   s = "H";  n = 1; off = session_size() + 3u; break;
    case W_EMPTY:  break;
    case T_ZERO:   trunc = 1; break;
    case T_SHRINK: trunc = 1; newlen = 2; break;
    case T_GROW:   trunc = 1; newlen = 9; break;
    }
    int rc = trunc ? lucas_cow_truncate(SESS, g_path, g_base, g_base_len, newlen)
                   : lucas_cow_splice(SESS, g_path, g_base, g_base_len, off, (const uint8_t *)s, n);
    if (rc < 0) { ++g_denied; return rc; }
    if (trunc) {
        if (newlen > g_honest.len) memset(g_honest.b + g_honest.len, 0, (size_t)(newlen - g_honest.len));
        g_honest.len = (uint32_t)newlen;
    } else if (honest_write(off, s, n) != rc) {
        return 1;
    }
    return 0;
}

static int run(const int *ops, int n)
{
    lucas_cow_init();
    g_honest.len = g_base_len;
    memcpy(g_honest.b, g_base, g_base_len);
    ++g_histories;
    for (int i = 0; i < n; ++i) {
        int bad = apply(ops[i]) == 1;
        const uint32_t len = session_read(g_seen);
        ++g_checks;
        if (bad || len != g_honest.len || session_size() != len ||
            memcmp(g_seen, g_honest.b, len) != 0) {
            printf("[cow-honest] CONTRADICCION · base de %u bytes, ruta de %zu:", g_base_len, strlen(g_path));
            for (int k = 0; k <= i; ++k) printf(" %s", OPNAME[ops[k]]);
            printf(" · la sesion ve %u bytes, una maquina honesta %u\n", len, g_honest.len);
            return 1;
        }
    }
    return 0;
}

int main(void)
{
    static char longest[LUCAS_COW_MAX_PATH], toolong[LUCAS_COW_MAX_PATH + 1];
    memset(longest, 'a', sizeof(longest) - 1); longest[0] = '/';
    memset(toolong, 'a', sizeof(toolong) - 1); toolong[0] = '/';
    const char *paths[] = { "/etc/motd", longest, toolong };
    const uint32_t bases[] = { 0, 1, 5, CAP - 1, CAP, CAP + 1 };
    int ops[DEPTH];

    for (size_t i = 0; i < sizeof(g_base); ++i) g_base[i] = (uint8_t)(i * 31u + 7u);  /* con ceros adentro */

    for (size_t p = 0; p < sizeof(paths) / sizeof(paths[0]); ++p)
        for (size_t b = 0; b < sizeof(bases) / sizeof(bases[0]); ++b) {
            g_path = paths[p]; g_base_len = bases[b];
            /* 64 KiB por comprobacion: las bases grandes van con historias mas cortas */
            const int depth = bases[b] > 64 ? 3 : DEPTH;
            unsigned long total = 1;
            for (int i = 0; i < depth; ++i) total *= OPS;
            for (unsigned long h = 0; h < total; ++h) {
                unsigned long x = h;
                for (int i = 0; i < depth; ++i) { ops[i] = (int)(x % OPS); x /= OPS; }
                if (run(ops, depth)) return 1;
            }
        }

    /* La tabla llena es una negativa, y reescribir la misma ruta no la llena. */
    lucas_cow_init();
    for (int i = 0; i < 4 * LUCAS_COW_MAX_ENTRIES; ++i)
        if (lucas_cow_splice(SESS, longest, NULL, 0, 0, (const uint8_t *)"q", 1) != 1) {
            printf("[cow-honest] reescribir una ruta agoto la tabla en la vuelta %d\n", i); return 1; }
    for (int i = 1; i < LUCAS_COW_MAX_ENTRIES; ++i) {
        char q[16]; snprintf(q, sizeof(q), "/f%d", i);
        if (lucas_cow_truncate(SESS, q, NULL, 0, 0) != 0) { printf("[cow-honest] entrada %d negada\n", i); return 1; }
    }
    if (lucas_cow_truncate(SESS, "/una-mas", (const uint8_t *)"abc", 3, 0) != -28 ||
        lucas_cow_has(SESS, "/una-mas")) {
        printf("[cow-honest] la tabla llena no se nego\n"); return 1; }

    printf("[cow-honest] %lu historias, %lu comprobaciones, %lu negativas: ninguna contradiccion\n",
           g_histories, g_checks, g_denied);
    return 0;
}
