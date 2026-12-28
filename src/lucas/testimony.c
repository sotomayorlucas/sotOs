/* sotOs · testimonio · el contrato esta en include/lucas/testimony.h */
#include "lucas/testimony.h"
#include <string.h>

/* La prueba exhaustiva lo reemplaza por uno inyectivo sobre su universo. */
#ifndef TESTIMONY_DIGEST
#include <sotos/sha256.h>
/* SHA-256 recortado y no una mezcla barata: el contenido lo elige el atacante, y con
 * una colision fabricada el indice daria por respetado un señuelo que no lo es. */
static uint64_t digest(const void *p, size_t n)
{
    uint8_t md[SOTOS_SHA256_DIGEST_SIZE];
    uint64_t h = 0;
    sotos_sha256(p, n, md);
    memcpy(&h, md, sizeof(h));
    return h;
}
#define TESTIMONY_DIGEST(p, n) digest((p), (n))
#endif

#define UNBOUNDED UINT64_MAX
#define LOST_MAX  16

typedef struct {
    uint64_t obj;                       /* resumen de la ruta */
    uint64_t size_min, size_max;
    uint64_t off[TESTIMONY_SPANS];
    uint64_t sum[TESTIMONY_SPANS];
    uint32_t len[TESTIMONY_SPANS];
    uint32_t who;                       /* 0 = libre */
    uint8_t  spans;
    uint8_t  opaque;
    uint8_t  untracked;
} entry_t;
_Static_assert(sizeof(entry_t) == 152, "cada objeto son 152 bytes fijos de orch");

static entry_t  g_entry[TESTIMONY_OBJECTS];
static uint32_t g_lost[LOST_MAX];
static uint8_t  g_lost_n, g_lost_all;
static uint32_t g_answers, g_count[4];
static int    (*g_alive)(uint32_t who);

static int is_lost(uint32_t who)
{
#ifdef MUT_TESTIMONY_LOST_IS_FREE
    (void)who;
    return 0;
#else
    if (g_lost_all) return 1;
    for (int i = 0; i < g_lost_n; ++i)
        if (g_lost[i] == who) return 1;
    return 0;
#endif
}

static entry_t *find(uint32_t who, uint64_t obj)
{
    for (int i = 0; i < TESTIMONY_OBJECTS; ++i)
        if (g_entry[i].who == who && g_entry[i].obj == obj) return &g_entry[i];
    return NULL;
}

static entry_t *free_slot(void)
{
    for (int i = 0; i < TESTIMONY_OBJECTS; ++i)
        if (g_entry[i].who == 0) return &g_entry[i];
    return NULL;
}

/* La entrada, o una nueva sin nada fijo.  NULL: no hay lugar y `who` quedo perdido. */
static entry_t *claim(uint32_t who, const char *obj)
{
    if (who == 0 || !obj) return NULL;
    const uint64_t id = TESTIMONY_DIGEST(obj, strlen(obj));
    entry_t *e = find(who, id);
    if (e || is_lost(who)) return e;
    e = free_slot();
    if (!e && g_alive) {
        for (int i = 0; i < TESTIMONY_OBJECTS; ++i)
            if (g_entry[i].who != who && !g_alive(g_entry[i].who)) g_entry[i].who = 0;
        e = free_slot();
    }
    if (!e) {
        if (g_lost_n < LOST_MAX) g_lost[g_lost_n++] = who;
        else                     g_lost_all = 1;
        return NULL;
    }
    memset(e, 0, sizeof(*e));
    e->who = who;
    e->obj = id;
    e->size_max = UNBOUNDED;
    return e;
}

static void drop_span(entry_t *e, int i)
{
    const int last = --e->spans;
    e->off[i] = e->off[last];
    e->len[i] = e->len[last];
    e->sum[i] = e->sum[last];
}

static void add_span(entry_t *e, uint64_t off, const void *bytes, uint32_t n)
{
    if (e->spans == TESTIMONY_SPANS) { e->opaque = 1; return; }
    const int i = e->spans++;
    e->off[i] = off;
    e->len[i] = n;
    e->sum[i] = TESTIMONY_DIGEST(bytes, n);
}

static testimony_answer_t tally(testimony_answer_t a)
{
    ++g_answers;
    ++g_count[a];
    return a;
}

static testimony_answer_t worst(testimony_answer_t a, testimony_answer_t b)
{
    return a > b ? a : b;
}

/* Lo que se contesta sin tener donde compararlo. */
static testimony_answer_t no_room(uint32_t who)
{
    return tally(who != 0 && is_lost(who) ? TESTIMONY_UNDECIDED : TESTIMONY_NEW);
}

testimony_answer_t testimony_saw_size(uint32_t who, const char *obj, uint64_t size)
{
    entry_t *e = claim(who, obj);
    if (!e) return no_room(who);
    if (e->untracked) return tally(TESTIMONY_UNDECIDED);
    testimony_answer_t a = TESTIMONY_NEW;
    if (size < e->size_min || size > e->size_max) a = TESTIMONY_CONTRADICTS;
    else if (e->size_min == e->size_max)          a = TESTIMONY_AGREES;
    e->size_min = e->size_max = size;
    for (int i = e->spans - 1; i >= 0; --i)       /* solo tras una contradiccion */
        if (e->off[i] + e->len[i] > size) drop_span(e, i);
    return tally(a);
}

testimony_answer_t testimony_saw_bytes(uint32_t who, const char *obj, uint64_t off,
                                       const void *bytes, uint32_t n)
{
    if (n == 0) return testimony_saw_end(who, obj, off);
    entry_t *e = claim(who, obj);
    if (!e) return no_room(who);
    if (e->untracked) return tally(TESTIMONY_UNDECIDED);
    const uint64_t end = off + n;
    testimony_answer_t a = e->opaque ? TESTIMONY_UNDECIDED : TESTIMONY_NEW;
    int covered = 0;                              /* ya hay un tramo que lo contiene */

    if (end > e->size_max) { a = TESTIMONY_CONTRADICTS; e->size_max = UNBOUNDED; }
    if (end > e->size_min) e->size_min = end;

    for (int i = e->spans - 1; i >= 0; --i) {
        const uint64_t s = e->off[i], t = s + e->len[i];
        if (t <= off || s >= end) continue;
        if (off <= s && t <= end) {
            const uint64_t h = TESTIMONY_DIGEST((const uint8_t *)bytes + (s - off), e->len[i]);
            a = worst(a, h == e->sum[i] ? TESTIMONY_AGREES : TESTIMONY_CONTRADICTS);
            drop_span(e, i);                      /* el nuevo lo contiene */
        } else {
            a = worst(a, TESTIMONY_UNDECIDED);
            if (s <= off && end <= t) covered = 1;
        }
    }
    if (!covered) add_span(e, off, bytes, n);
    return tally(a);
}

testimony_answer_t testimony_saw_end(uint32_t who, const char *obj, uint64_t off)
{
    entry_t *e = claim(who, obj);
    if (!e) return no_room(who);
    if (e->untracked) return tally(TESTIMONY_UNDECIDED);
    testimony_answer_t a = TESTIMONY_NEW;
    if (e->size_min > off)       { a = TESTIMONY_CONTRADICTS; e->size_min = 0; }
    else if (e->size_max <= off) a = TESTIMONY_AGREES;
    if (off < e->size_max) e->size_max = off;
    for (int i = e->spans - 1; i >= 0; --i)
        if (e->off[i] + e->len[i] > off) drop_span(e, i);
    return tally(a);
}

void testimony_saw_all(uint32_t who, const char *obj)
{
    entry_t *e = claim(who, obj);
    if (e) e->opaque = 1;
}

void testimony_untrack(uint32_t who, const char *obj)
{
    entry_t *e = claim(who, obj);
    if (e) e->opaque = e->untracked = 1;
}

/* Un cambio propio parte un tramo: lo que queda de el lo sigue sabiendo, y con un solo
 * resumen no se puede volver a comprobar.  Sabido y no comprobable es opaco. */
static void split_span(entry_t *e, int i)
{
#ifndef MUT_TESTIMONY_SPLIT_FORGETS
    e->opaque = 1;
#endif
    drop_span(e, i);
}

void testimony_did_write(uint32_t who, const char *obj, uint64_t off,
                         const void *bytes, uint32_t n)
{
    if (n == 0) return;
    entry_t *e = claim(who, obj);
    if (!e) return;
    const uint64_t end = off + n;
    for (int i = e->spans - 1; i >= 0; --i) {
        const uint64_t s = e->off[i], t = s + e->len[i];
        if (t <= off || s >= end) continue;
        if (off <= s && t <= end) drop_span(e, i);
        else                      split_span(e, i);
    }
#ifndef MUT_TESTIMONY_HOLE_IS_UNKNOWN
    if (e->size_max < off) e->opaque = 1;         /* sabe que el hueco son ceros */
#endif
    if (end > e->size_min) e->size_min = end;
    if (end > e->size_max) e->size_max = end;
    add_span(e, off, bytes, n);
}

void testimony_did_truncate(uint32_t who, const char *obj, uint64_t len)
{
    entry_t *e = claim(who, obj);
    if (!e) return;
    for (int i = e->spans - 1; i >= 0; --i) {
        if (e->off[i] >= len)                  drop_span(e, i);
        else if (e->off[i] + e->len[i] > len)  split_span(e, i);
    }
    if (e->size_max < len) e->opaque = 1;         /* lo agregado son ceros, y lo sabe */
    if (len == 0 && !e->untracked) e->opaque = 0; /* de un archivo vacio no hay mas que saber */
    e->size_min = e->size_max = len;
}

void testimony_truth_moved(const char *obj, uint32_t except)
{
    if (!obj) return;
    const uint64_t id = TESTIMONY_DIGEST(obj, strlen(obj));
    for (int i = 0; i < TESTIMONY_OBJECTS; ++i)
        if (g_entry[i].who != except && g_entry[i].obj == id) g_entry[i].who = 0;
}

testimony_room_t testimony_room(uint32_t who, const char *obj,
                                const void *bytes, uint64_t len)
{
    if (who == 0 || !obj || (len && !bytes)) return TESTIMONY_FROZEN;
    const entry_t *e = find(who, TESTIMONY_DIGEST(obj, strlen(obj)));
    if (is_lost(who)) return TESTIMONY_FROZEN;
    if (!e)           return TESTIMONY_FREE;
    if (e->opaque)    return TESTIMONY_FROZEN;
#ifndef MUT_TESTIMONY_SIZE_FREE
    if (len < e->size_min || len > e->size_max) return TESTIMONY_FROZEN;
#endif
    for (int i = 0; i < e->spans; ++i) {
        if (e->off[i] + e->len[i] > len) return TESTIMONY_FROZEN;
        if (TESTIMONY_DIGEST((const uint8_t *)bytes + e->off[i], e->len[i]) != e->sum[i])
            return TESTIMONY_FROZEN;
    }
    return TESTIMONY_FITS;
}

void testimony_forget(uint32_t who)
{
    if (who == 0) return;
    for (int i = 0; i < TESTIMONY_OBJECTS; ++i)
        if (g_entry[i].who == who) g_entry[i].who = 0;
    for (int i = g_lost_n - 1; i >= 0; --i)
        if (g_lost[i] == who) g_lost[i] = g_lost[--g_lost_n];
}

void testimony_zero_counters(void)
{
    memset(g_count, 0, sizeof(g_count));
    g_answers = 0;
}

void testimony_reset(void)
{
    memset(g_entry, 0, sizeof(g_entry));
    g_lost_n = g_lost_all = 0;
    testimony_zero_counters();
}

void testimony_set_alive(int (*alive)(uint32_t who)) { g_alive = alive; }

void testimony_stats(testimony_stats_t *out)
{
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < TESTIMONY_OBJECTS; ++i) {
        out->objects += g_entry[i].who != 0;
        out->opaque  += g_entry[i].who != 0 && g_entry[i].opaque;
    }
    out->lost         = g_lost_all ? UINT32_MAX : g_lost_n;
    out->answers      = g_answers;
    out->agreed       = g_count[TESTIMONY_AGREES];
    out->undecided    = g_count[TESTIMONY_UNDECIDED];
    out->contradicted = g_count[TESTIMONY_CONTRADICTS];
}
