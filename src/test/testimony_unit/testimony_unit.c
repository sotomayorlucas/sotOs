/* Host unit · el indice de testimonio contra un oraculo de fuerza bruta (ADR 0013).
 *
 * Universo: un archivo de hasta 4 bytes sobre {0, 1}, 31 contenidos.  El oraculo no
 * razona: guarda TODOS los contenidos iniciales que explican lo contestado hasta aca,
 * con lo que el proceso escribio aplicado encima.  Se recorren todas las historias de
 * DEPTH operaciones desde cada contenido real.
 *
 *   A · maquina honesta.  En cada nodo se prueba cada contenido como señuelo.
 *       SEGURIDAD: si el indice lo deja pasar, el oraculo lo explica.  Sin excepcion.
 *       Lo contrario se cuenta: es lo que cuesta no buscar un mundo falso.
 *       Y una maquina honesta nunca se contradice.
 *   B · Tier 1 de hoy: el write devuelve exito y no se guarda.  Si el indice dice
 *       CONTRADICE, el oraculo se quedo sin ningun mundo; y se cuenta cuantas ve. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Inyectivo hasta 7 bytes · la exhaustiva mide la logica, no SHA-256 (eso, abajo). */
static uint64_t tiny_digest(const void *p, size_t n)
{
    uint64_t h = n;
    for (size_t i = 0; i < n; ++i) h = (h << 8) | ((const uint8_t *)p)[i];
    return h;
}
#ifndef REAL_DIGEST
#define TESTIMONY_DIGEST(p, n) tiny_digest((p), (n))
#endif
#include "../../lucas/testimony.c"

#ifndef DEPTH
#define DEPTH 4
#endif
#define MAXLEN 4
#define WORLDS 31
#define WHO    9u
#define OBJ    "f"

typedef struct { uint8_t len, b[MAXLEN]; } file_t;
typedef struct { file_t now[WORLDS]; uint32_t alive; } oracle_t;

enum { READ, STAT, WRITE, TRUNC, MAP };
typedef struct { uint8_t kind, off, n; uint8_t b[2]; } op_t;
static op_t g_ops[40];
static int  g_nops;
static file_t g_world[WORLDS];

static unsigned long n_nodes, n_fits, n_frozen_ok, n_frozen_extra, n_unsound, n_false;
static unsigned long n_contra, n_contra_seen;
static op_t g_trail[DEPTH];

static int same(const file_t *a, const file_t *b)
{
    return a->len == b->len && memcmp(a->b, b->b, a->len) == 0;
}

static void f_write(file_t *f, const op_t *o)
{
    for (int i = f->len; i < o->off; ++i) f->b[i] = 0;
    memcpy(f->b + o->off, o->b, o->n);
    if (o->off + o->n > f->len) f->len = (uint8_t)(o->off + o->n);
}

static void f_trunc(file_t *f, int len)
{
    for (int i = f->len; i < len; ++i) f->b[i] = 0;
    f->len = (uint8_t)len;
}

/* Lo que contesta `f` a una lectura · largo y bytes. */
static int f_read(const file_t *f, const op_t *o, uint8_t *out)
{
    if (o->off >= f->len) return 0;
    int n = f->len - o->off;
    if (n > o->n) n = o->n;
    memcpy(out, f->b + o->off, (size_t)n);
    return n;
}

static void show(const char *what, int depth, const file_t *real)
{
    printf("[testimony] %s · archivo real de %u bytes:", what, real->len);
    for (int i = 0; i < depth; ++i) {
        const op_t *o = &g_trail[i];
        static const char *const K[] = { "read", "stat", "write", "truncate", "mmap" };
        printf(" %s(%u,%u)", K[o->kind], o->off, o->n);
    }
    printf("\n");
}

static void filter(oracle_t *or, const op_t *o, const file_t *truth)
{
    uint8_t t[MAXLEN], w[MAXLEN];
    const int tn = f_read(truth, o, t);
    for (int i = 0; i < WORLDS; ++i) {
        if (!(or->alive & (1u << i))) continue;
        int ok = 1;
        if (o->kind == STAT) ok = or->now[i].len == truth->len;
        else if (o->kind == MAP) ok = same(&or->now[i], truth);
        else { const int wn = f_read(&or->now[i], o, w); ok = wn == tn && memcmp(w, t, (size_t)tn) == 0; }
        if (!ok) or->alive &= ~(1u << i);
    }
}

/* El mismo aviso que da el nucleo: un read corto dice donde termina el archivo. */
static testimony_answer_t tell(const op_t *o, const file_t *truth)
{
    uint8_t b[MAXLEN];
    if (o->kind == STAT) return testimony_saw_size(WHO, OBJ, truth->len);
    if (o->kind == MAP)  { testimony_saw_all(WHO, OBJ); return TESTIMONY_NEW; }
    const int n = f_read(truth, o, b);
    testimony_answer_t a = testimony_saw_bytes(WHO, OBJ, o->off, b, (uint32_t)n);
    if (n > 0 && n < o->n) a = worst(a, testimony_saw_end(WHO, OBJ, (uint64_t)o->off + (uint64_t)n));
    return a;
}

static void check_decoys(const oracle_t *or, int depth, const file_t *real)
{
    for (int c = 0; c < WORLDS; ++c) {
        int explained = 0;
        for (int i = 0; i < WORLDS && !explained; ++i)
            explained = (or->alive & (1u << i)) && same(&or->now[i], &g_world[c]);
        const int lets = testimony_room(WHO, OBJ, g_world[c].b, g_world[c].len) != TESTIMONY_FROZEN;
        if (lets && !explained && n_unsound++ == 0) {
            show("SEÑUELO INEXPLICABLE", depth, real);
            printf("[testimony]   señuelo de %u bytes: %u%u%u%u\n", g_world[c].len, g_world[c].b[0],
                   g_world[c].b[1], g_world[c].b[2], g_world[c].b[3]);
        }
        n_fits += (unsigned long)(lets && explained);
        n_frozen_ok += (unsigned long)(!lets && !explained);
        n_frozen_extra += (unsigned long)(!lets && explained);
    }
}

static void walk(const oracle_t *or, const file_t *truth, const file_t *real, int depth, int drops)
{
    ++n_nodes;
    if (!drops) check_decoys(or, depth, real);
    if (depth == DEPTH) return;
    const entry_t saved = g_entry[0];
    for (int k = 0; k < g_nops; ++k) {
        const op_t *o = &g_ops[k];
        oracle_t next = *or;
        file_t t = *truth;
        testimony_answer_t a = TESTIMONY_NEW;
        g_trail[depth] = *o;
        if (o->kind == WRITE || o->kind == TRUNC) {
            for (int i = 0; i < WORLDS; ++i)
                if (o->kind == WRITE) f_write(&next.now[i], o); else f_trunc(&next.now[i], o->n);
            if (!drops) { if (o->kind == WRITE) f_write(&t, o); else f_trunc(&t, o->n); }
            if (o->kind == WRITE) testimony_did_write(WHO, OBJ, o->off, o->b, o->n);
            else                  testimony_did_truncate(WHO, OBJ, o->n);
        } else {
            filter(&next, o, &t);
            a = tell(o, &t);
        }
        const int impossible = next.alive == 0;
        if (a == TESTIMONY_CONTRADICTS && !impossible && n_false++ == 0)
            show("ACUSACION FALSA", depth + 1, real);
        if (impossible) { ++n_contra; n_contra_seen += a == TESTIMONY_CONTRADICTS; }
        else            walk(&next, &t, real, depth + 1, drops);
        g_entry[0] = saved;
    }
}

static void sweep(int drops)
{
    for (int w = 0; w < WORLDS; ++w) {
        oracle_t or;
        memcpy(or.now, g_world, sizeof(g_world));
        or.alive = (1u << WORLDS) - 1u;
        testimony_reset();
        walk(&or, &g_world[w], &g_world[w], 0, drops);
    }
}

static void add(int kind, int off, int n, int b0, int b1)
{
    g_ops[g_nops++] = (op_t){ (uint8_t)kind, (uint8_t)off, (uint8_t)n, { (uint8_t)b0, (uint8_t)b1 } };
}

static int alive_none(uint32_t who) { return who == WHO; }

/* La tabla llena no puede volverse permiso para mentir. */
static int check_capacity(void)
{
    char name[16];
    testimony_reset();
    testimony_set_alive(NULL);
    for (int i = 0; i < TESTIMONY_OBJECTS; ++i) {
        snprintf(name, sizeof(name), "%d", i);
        testimony_saw_size(WHO, name, 3);
    }
    if (testimony_room(5, "otro", "abc", 3) != TESTIMONY_FREE) return 1;
    testimony_saw_size(WHO, "desborda", 3);          /* no entra: WHO queda perdido */
    if (testimony_room(WHO, "desborda", "ab", 2) != TESTIMONY_FROZEN) return 2;
    if (testimony_room(WHO, "nunca-visto", "ab", 2) != TESTIMONY_FROZEN) return 3;
    if (testimony_saw_size(WHO, "nunca-visto", 1) != TESTIMONY_UNDECIDED) return 4;
    if (testimony_room(5, "otro", "abc", 3) != TESTIMONY_FREE) return 5;   /* los demas, no */
    testimony_forget(WHO);
    if (testimony_room(WHO, "nunca-visto", "ab", 2) != TESTIMONY_FREE) return 6;

    /* Los grupos muertos se sueltan antes de perder a uno vivo. */
    for (int i = 0; i < TESTIMONY_OBJECTS; ++i) {
        snprintf(name, sizeof(name), "%d", i);
        testimony_saw_size(77, name, 3);
    }
    testimony_set_alive(alive_none);
    testimony_saw_size(WHO, "vivo", 3);
    testimony_stats_t s;
    testimony_stats(&s);
    if (s.lost != 0 || s.objects != 1) return 7;
    testimony_set_alive(NULL);

    /* Un cambio real libera a los demas y no al que lo hizo. */
    testimony_saw_size(5, "vivo", 3);
    testimony_truth_moved("vivo", WHO);
    if (testimony_room(5, "vivo", "x", 1) != TESTIMONY_FREE) return 8;
    if (testimony_room(WHO, "vivo", "x", 1) != TESTIMONY_FROZEN) return 9;
    /* Lo que puede cambiar solo queda congelado y no acusa a nadie. */
    testimony_saw_bytes(WHO, "mapa", 0, "aa", 2);
    testimony_untrack(WHO, "mapa");
    if (testimony_saw_bytes(WHO, "mapa", 0, "bb", 2) != TESTIMONY_UNDECIDED) return 11;
    testimony_did_truncate(WHO, "mapa", 0);
    if (testimony_room(WHO, "mapa", "", 0) != TESTIMONY_FROZEN) return 12;
    /* El grupo 0 es «no se quien pregunta»: no se le miente. */
    if (testimony_room(0, "vivo", "x", 1) != TESTIMONY_FROZEN) return 10;
    return 0;
}

int main(void)
{
    int w = 0;
    for (int len = 0; len <= MAXLEN; ++len)
        for (int v = 0; v < (1 << len); ++v, ++w) {
            g_world[w].len = (uint8_t)len;
            for (int i = 0; i < len; ++i) g_world[w].b[i] = (uint8_t)((v >> i) & 1);
        }
    for (int off = 0; off < 3; ++off) { add(READ, off, 1, 0, 0); add(READ, off, 2, 0, 0); }
    add(READ, 0, 4, 0, 0); add(READ, 0, 5, 0, 0);
    add(STAT, 0, 0, 0, 0);
    add(WRITE, 0, 1, 1, 0); add(WRITE, 0, 2, 0, 1); add(WRITE, 1, 1, 0, 0); add(WRITE, 2, 2, 1, 1);
    add(TRUNC, 0, 0, 0, 0); add(TRUNC, 0, 1, 0, 0); add(TRUNC, 0, 3, 0, 0);
    add(MAP, 0, 0, 0, 0);

#ifdef REAL_DIGEST      /* el modulo tal como entra en la imagen: capacidad y nada mas */
    (void)sweep; (void)tiny_digest;
    const int rcap = check_capacity();
    printf("[testimony] SHA-256 real · capacidad: %s\n", rcap ? "FALLA" : "ok");
    return rcap != 0;
#endif

    sweep(0);
    printf("[testimony] A · %lu nodos · señuelos que pasan %lu, congelados con razon %lu, "
           "congelados de mas %lu\n", n_nodes, n_fits, n_frozen_ok, n_frozen_extra);
    printf("[testimony] A · señuelos inexplicables %lu · contradicciones de una maquina honesta %lu\n",
           n_unsound, n_contra);
    const int bad_a = n_unsound || n_contra || n_false || !n_fits;

    n_nodes = n_contra = n_contra_seen = 0;
    sweep(1);
    printf("[testimony] B · Tier 1 · %lu nodos · contradicciones %lu, vistas %lu · acusaciones falsas %lu\n",
           n_nodes, n_contra, n_contra_seen, n_false);
    const int bad_b = n_false || !n_contra_seen;

    const int cap = check_capacity();
    if (cap) printf("[testimony] capacidad: fallo el paso %d\n", cap);
    if (bad_a || bad_b || cap) return 1;
    printf("[testimony] ALL PASS\n");
    return 0;
}
