/* sotOs · tabla de locks de registro · ver include/lucas/reclock_table.h. */
#include <lucas/reclock_table.h>
#include <lucas/file_view.h>        /* lucas_view_sees */
#include <string.h>

static int overlaps(int64_t a0, int64_t a1, int64_t b0, int64_t b1) {
    return a0 < b1 && b0 < a1;
}

int reclock_conflict(const reclock_table_t *t, int inode, uint32_t view, int64_t owner,
                     int is_write, int64_t start, int64_t end,
                     reclock_entry_t *out)
{
    if (!t || start >= end) return 0;
    for (int i = 0; i < RECLOCK_TABLE_MAX; ++i) {
        const reclock_entry_t *e = &t->e[i];
        if (!e->in_use || e->inode != inode || !lucas_view_sees(view, e->view)) continue;
        if (e->owner == owner) continue;            /* lo propio nunca choca */
        if (!overlaps(start, end, e->start, e->end)) continue;
        /* Lectura contra lectura convive.  Cualquier escritura, no. */
        if (!is_write && !e->is_write) continue;
        if (out) *out = *e;
        return 1;
    }
    return 0;
}

/* Saca [start,end) de las entradas de (inode,owner), partiendo si hace falta.
 * Devuelve -1 si al partir no hubo lugar (y entonces deja lo que pudo). */
static int carve(reclock_table_t *t, int inode, int64_t owner,
                 int64_t start, int64_t end)
{
    int rc = 0;
    for (int i = 0; i < RECLOCK_TABLE_MAX; ++i) {
        reclock_entry_t *e = &t->e[i];
        if (!e->in_use || e->inode != inode || e->owner != owner) continue;
        if (!overlaps(start, end, e->start, e->end)) continue;

        const int64_t os = e->start, oe = e->end;
        if (os < start && oe > end) {
            /* El rango cae en el medio: quedan dos pedazos. */
            e->end = start;
            int j = 0;
            for (; j < RECLOCK_TABLE_MAX; ++j) if (!t->e[j].in_use) break;
            if (j == RECLOCK_TABLE_MAX) { rc = -1; continue; }
            t->e[j] = *e;
            t->e[j].start = end;
            t->e[j].end   = oe;
        } else if (os < start) {
            e->end = start;
        } else if (oe > end) {
            e->start = end;
        } else {
            memset(e, 0, sizeof(*e));
        }
    }
    return rc;
}

int reclock_set(reclock_table_t *t, int inode, uint32_t view, int64_t owner, uint32_t display,
                int is_write, int64_t start, int64_t end)
{
    if (!t || start >= end) return 0;
    if (carve(t, inode, owner, start, end) != 0) return -1;

    /* Pegar con un vecino del mismo tipo evita que un programa que bloquea
     * byte por byte llene la tabla con rangos contiguos identicos. */
    for (int i = 0; i < RECLOCK_TABLE_MAX; ++i) {
        reclock_entry_t *e = &t->e[i];
        if (!e->in_use || e->inode != inode || e->owner != owner) continue;
        if (e->is_write != is_write || e->view != view) continue;
        if (e->end == start) { e->end = end;   start = e->start; memset(e,0,sizeof(*e)); break; }
        if (e->start == end) { e->start = start; end = e->end;   memset(e,0,sizeof(*e)); break; }
    }

    for (int i = 0; i < RECLOCK_TABLE_MAX; ++i) {
        reclock_entry_t *e = &t->e[i];
        if (e->in_use) continue;
        e->in_use = 1; e->inode = inode; e->view = view; e->owner = owner;
        e->display_pid = display; e->is_write = is_write;
        e->start = start; e->end = end;
        return 0;
    }
    return -1;   /* tabla llena · el lock NO queda puesto */
}

void reclock_unlock(reclock_table_t *t, int inode, int64_t owner,
                    int64_t start, int64_t end)
{
    if (!t || start >= end) return;
    (void)carve(t, inode, owner, start, end);
}

void reclock_release_owner(reclock_table_t *t, int64_t owner)
{
    if (!t) return;
    for (int i = 0; i < RECLOCK_TABLE_MAX; ++i)
        if (t->e[i].in_use && t->e[i].owner == owner)
            memset(&t->e[i], 0, sizeof(t->e[i]));
}

void reclock_release_owner_inode(reclock_table_t *t, int64_t owner, int inode)
{
    if (!t) return;
    for (int i = 0; i < RECLOCK_TABLE_MAX; ++i)
        if (t->e[i].in_use && t->e[i].owner == owner && t->e[i].inode == inode)
            memset(&t->e[i], 0, sizeof(t->e[i]));
}

int reclock_count(const reclock_table_t *t)
{
    int n = 0;
    if (!t) return 0;
    for (int i = 0; i < RECLOCK_TABLE_MAX; ++i) if (t->e[i].in_use) ++n;
    return n;
}
