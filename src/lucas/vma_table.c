/* sotOs · tabla de VMAs · ver include/lucas/vma_table.h.
 * Sin dependencias de sotOs: se compila igual dentro de lucas y en el test de
 * host (src/test/vma_unit/). */

#include <lucas/vma_table.h>
#include <string.h>

static int vma_libre(vma_table_t *t)
{
    for (int i = 0; i < VMA_TABLE_MAX; ++i)
        if (t->e[i].end == 0) return i;
    return -1;
}

/* Saca [start, end) de la entrada i, partiendola si hace falta.
 * Devuelve -1 si hacia falta una entrada nueva y no habia. */
static int vma_recortar(vma_table_t *t, int i, uint64_t start, uint64_t end)
{
    vma_entry_t *v = &t->e[i];
    if (v->end == 0) return 0;
    if (end <= v->start || start >= v->end) return 0;      /* no se cruzan */

    if (start <= v->start && end >= v->end) {              /* la cubre entera */
        memset(v, 0, sizeof(*v));
        return 0;
    }
    if (start > v->start && end < v->end) {                /* la parte en dos */
        int n = vma_libre(t);
        if (n < 0) return -1;
        t->e[n].start = end;
        t->e[n].end   = v->end;
        t->e[n].prot  = v->prot;
        v->end        = start;
        return 0;
    }
    if (start <= v->start) v->start = end;                 /* recorta por izq */
    else                   v->end   = start;               /* recorta por der */
    return 0;
}

int vma_table_set(vma_table_t *t, uint64_t start, uint64_t end, int prot)
{
    if (!t || end <= start) return 0;
    for (int i = 0; i < VMA_TABLE_MAX; ++i)
        if (vma_recortar(t, i, start, end) != 0) return -1;

    int n = vma_libre(t);
    if (n < 0) return -1;
    t->e[n].start = start;
    t->e[n].end   = end;
    t->e[n].prot  = prot;
    return 0;
}

void vma_table_clear(vma_table_t *t, uint64_t start, uint64_t end)
{
    if (!t || end <= start) return;
    for (int i = 0; i < VMA_TABLE_MAX; ++i)
        (void)vma_recortar(t, i, start, end);
}

int vma_table_prot(const vma_table_t *t, uint64_t va)
{
    if (!t) return VMA_PROT_DESCONOCIDO;
    for (int i = 0; i < VMA_TABLE_MAX; ++i)
        if (t->e[i].end != 0 && va >= t->e[i].start && va < t->e[i].end)
            return t->e[i].prot;
    return VMA_PROT_DESCONOCIDO;
}

uint64_t vma_table_total(const vma_table_t *t)
{
    uint64_t n = 0;
    if (!t) return 0;
    for (int i = 0; i < VMA_TABLE_MAX; ++i)
        if (t->e[i].end != 0) n += t->e[i].end - t->e[i].start;
    return n;
}

int vma_table_count(const vma_table_t *t)
{
    int n = 0;
    if (!t) return 0;
    for (int i = 0; i < VMA_TABLE_MAX; ++i) if (t->e[i].end != 0) ++n;
    return n;
}

int vma_table_any(const vma_table_t *t, uint64_t start, uint64_t end)
{
    if (!t || start >= end) return 0;
    for (int i = 0; i < VMA_TABLE_MAX; ++i) {
        if (t->e[i].end == 0) continue;
        if (start < t->e[i].end && t->e[i].start < end) return 1;
    }
    return 0;
}
