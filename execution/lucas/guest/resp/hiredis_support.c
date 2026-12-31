/* SPDX-License-Identifier: MIT
 * La memoria de hiredis en el invitado: el Makefile compila read.c y sds.c con
 * malloc, calloc, realloc y free renombrados a estas (-D), sin tocar los fuentes.
 *
 * Hace falta porque el asignador de la libc mínima solo avanza (linux_libc.c), y
 * este servidor crea y tira un lector por conexión. Acá es una arena fija con
 * los bloques en línea: se toma el primero libre que alcance y, al soltar, se
 * juntan los vecinos libres. Recorrerlos es lineal; son unos pocos.
 */
#include <mlibc.h>

#define ARENA_BYTES 65536u

typedef struct block {
    size_t size;                    /* de los datos, múltiplo de 16 */
    size_t used;
} block_t;
_Static_assert(sizeof(block_t) == 16, "los datos quedan alineados a 16");

static _Alignas(16) unsigned char arena[ARENA_BYTES];

static block_t *first(void)
{
    block_t *b = (block_t *)arena;
    if (b->size == 0) {
        b->size = ARENA_BYTES - sizeof *b;
    }
    return b;
}

static block_t *next(block_t *b)
{
    unsigned char *at = (unsigned char *)(b + 1) + b->size;
    return at < arena + ARENA_BYTES ? (block_t *)at : NULL;
}

void kv_free(void *p)
{
    if (!p) return;
    ((block_t *)p - 1)->used = 0;
    for (block_t *b = first(), *n; b && (n = next(b)) != NULL;) {
        if (b->used || n->used) {
            b = n;
        } else {
            b->size += sizeof *n + n->size;
        }
    }
}

void *kv_malloc(size_t n)
{
    n = (n + 15) & ~(size_t)15;
    for (block_t *b = first(); b; b = next(b)) {
        if (b->used || b->size < n) continue;
        if (b->size >= n + 2 * sizeof *b) {
            block_t *rest = (block_t *)((unsigned char *)(b + 1) + n);
            rest->size = b->size - n - sizeof *rest;
            rest->used = 0;
            b->size = n;
        }
        b->used = 1;
        return b + 1;
    }
    errno = ENOMEM;
    return NULL;
}

void *kv_calloc(size_t count, size_t size)
{
    if (size && count > ARENA_BYTES / size) return NULL;
    void *p = kv_malloc(count * size);
    return p ? memset(p, 0, count * size) : NULL;
}

void *kv_realloc(void *p, size_t n)
{
    if (!p) return kv_malloc(n);
    size_t had = ((block_t *)p - 1)->size;
    if (n <= had) return p;
    void *q = kv_malloc(n);
    if (!q) return NULL;
    memcpy(q, p, had);
    kv_free(p);
    return q;
}
