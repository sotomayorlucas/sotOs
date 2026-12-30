/* SPDX-License-Identifier: MIT
 * guest_shm · ver guest_shm.h.
 */
#include <string.h>
#include "guest_shm.h"

/* ------------------------------------------------------------------ */
/* Tramos de la arena                                                  */
/* ------------------------------------------------------------------ */

static uint64_t page_up(uint64_t v)
{
    return (v + GSHM_PAGE - 1) & ~(GSHM_PAGE - 1);
}

static bool range_is_free(const gshm_t *g, uint64_t addr, uint64_t len, const gshm_area_t *except)
{
    if (addr < g->base || len > g->size || addr - g->base > g->size - len) return false;
    for (int i = 0; i < GSHM_MAX_AREAS; i++) {
        const gshm_area_t *a = &g->area[i];
        if (a->used && a != except && addr < a->addr + a->len && a->addr < addr + len) return false;
    }
    return true;
}

/* Primer lugar libre: al principio de la arena o justo después de otro tramo. */
static bool find_room(const gshm_t *g, uint64_t len, uint64_t *addr)
{
    bool found = false;
    uint64_t best = 0;
    if (range_is_free(g, g->base, len, NULL)) {
        best = g->base;
        found = true;
    }
    for (int i = 0; i < GSHM_MAX_AREAS; i++) {
        const gshm_area_t *a = &g->area[i];
        uint64_t candidate = a->addr + a->len;
        if (a->used && range_is_free(g, candidate, len, NULL) && (!found || candidate < best)) {
            best = candidate;
            found = true;
        }
    }
    *addr = best;
    return found;
}

/* Reserva `len` bytes (múltiplo de página) y los deja en cero. -1 si no hay. */
static int area_alloc(gshm_t *g, uint64_t len)
{
    uint64_t addr;
    if (len == 0 || !find_room(g, len, &addr)) return -1;
    for (int i = 0; i < GSHM_MAX_AREAS; i++) {
        if (!g->area[i].used) {
            g->area[i] = (gshm_area_t){ true, addr, len };
            memset(guest_ptr(&g->mem, addr, len), 0, len);
            return i;
        }
    }
    return -1;
}

void gshm_init(gshm_t *g, const guest_mem_t *mem, uint64_t base, uint64_t size)
{
    memset(g, 0, sizeof *g);
    g->mem = *mem;
    if (guest_ptr(mem, base, size)) {
        g->base = base;
        g->size = size;
    }
}

/* ------------------------------------------------------------------ */
/* Archivos de memoria                                                 */
/* ------------------------------------------------------------------ */

static gshm_file_t *file_of(gshm_t *g, int file)
{
    if (file < 0 || file >= GSHM_MAX_FILES || !g->file[file].used) return NULL;
    return &g->file[file];
}

int gshm_file_new(gshm_t *g)
{
    for (int i = 0; i < GSHM_MAX_FILES; i++) {
        if (!g->file[i].used) {
            g->file[i] = (gshm_file_t){ .used = true, .area = -1, .refs = 1 };
            return i;
        }
    }
    return -1;
}

void gshm_file_retain(gshm_t *g, int file)
{
    gshm_file_t *f = file_of(g, file);
    if (f) {
        f->refs++;
    }
}

void gshm_file_release(gshm_t *g, int file)
{
    gshm_file_t *f = file_of(g, file);
    if (!f || --f->refs > 0) return;
    if (f->area >= 0) {
        g->area[f->area].used = false;
    }
    f->used = false;
}

bool gshm_file_resize(gshm_t *g, int file, uint64_t size)
{
    gshm_file_t *f = file_of(g, file);
    if (!f || size > g->size) return false;
    uint64_t want = page_up(size);
    if (f->area < 0 && size > 0) {
        f->area = area_alloc(g, want);
        if (f->area < 0) return false;
    } else if (f->area >= 0 && want > g->area[f->area].len) {
        gshm_area_t *a = &g->area[f->area];
        if (!range_is_free(g, a->addr, want, a)) return false;      /* no se puede mover: puede estar mapeado */
        memset(guest_ptr(&g->mem, a->addr + a->len, want - a->len), 0, want - a->len);
        a->len = want;
    }
    if (f->area >= 0 && size > f->size) {                           /* lo que crece se ve en cero, como en Linux */
        memset(guest_ptr(&g->mem, g->area[f->area].addr + f->size, size - f->size), 0, size - f->size);
    }
    f->size = size;
    return true;
}

uint64_t gshm_file_addr(const gshm_t *g, int file)
{
    if (file < 0 || file >= GSHM_MAX_FILES || !g->file[file].used || g->file[file].area < 0) return 0;
    return g->area[g->file[file].area].addr;
}

uint8_t *gshm_file_host(const gshm_t *g, int file, uint64_t *size)
{
    uint64_t addr = gshm_file_addr(g, file);
    *size = 0;
    if (!addr) return NULL;
    *size = g->file[file].size;
    return guest_ptr(&g->mem, addr, g->file[file].size);
}

int gshm_file_at(const gshm_t *g, uint64_t addr)
{
    for (int i = 0; i < GSHM_MAX_FILES; i++) {
        if (addr && gshm_file_addr(g, i) == addr) return i;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Mapeos anónimos                                                     */
/* ------------------------------------------------------------------ */

uint64_t gshm_anon_map(gshm_t *g, uint64_t len)
{
    if (len == 0 || len > g->size) return 0;
    int area = area_alloc(g, page_up(len));
    return area < 0 ? 0 : g->area[area].addr;
}

bool gshm_anon_unmap(gshm_t *g, uint64_t addr)
{
    if (gshm_file_at(g, addr) >= 0) return false;                   /* es de un archivo: no es anónimo */
    for (int i = 0; i < GSHM_MAX_AREAS; i++) {
        if (g->area[i].used && g->area[i].addr == addr) {
            g->area[i].used = false;
            return true;
        }
    }
    return false;
}
