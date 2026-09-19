/*
 * sotOs · aritmetica de invalidacion de mapeos de archivo.
 * El porque, y por que vive separado de handlers_mem.c, en fmap_invalidate.h.
 */
#include "fmap_invalidate.h"

static uint64_t page_down(uint64_t x) { return x & ~(uint64_t)(FMAP_PAGE_SIZE - 1); }

static uint64_t page_up(uint64_t x)
{
    /* Sin desbordar: un +4095 sobre un valor cerca de 2^64 daria una direccion
     * MENOR que la de entrada, y el rango quedaria vacio justo en el caso que
     * mas importa (truncar "hasta el fin"). */
    if (x > UINT64_MAX - (FMAP_PAGE_SIZE - 1)) return page_down(UINT64_MAX);
    return page_down(x + (FMAP_PAGE_SIZE - 1));
}

int fmap_invalidations(const fmap_ent_t *tab, int n, int inode,
                       uint64_t off, uint64_t len, int skip_pid,
                       fmap_inval_t *out, int max_out)
{
    if (!tab || !out || inode < 0 || n < 0 || max_out < 0) return -1;
    if (len == 0) return 0;

    /* [off, end) en bytes de archivo · saturado, no envuelto. */
    const uint64_t end = (len > UINT64_MAX - off) ? UINT64_MAX : off + len;

    int count = 0;
    for (int i = 0; i < n; ++i) {
        const fmap_ent_t *r = &tab[i];
        if (!r->in_use || r->inode != inode) continue;
        if (skip_pid >= 0 && r->owner_pid == skip_pid) continue;
        if (r->vend <= r->vstart) continue;

        /* Los bytes de archivo que ESTE mapeo cubre. */
        const uint64_t span    = r->vend - r->vstart;
        const uint64_t f_lo    = r->file_off;
        const uint64_t f_hi    = (span > UINT64_MAX - f_lo) ? UINT64_MAX : f_lo + span;

        const uint64_t ov_lo = off > f_lo ? off : f_lo;
        const uint64_t ov_hi = end < f_hi ? end : f_hi;
        if (ov_lo >= ov_hi) continue;               /* no se tocan */

        /* De byte de archivo a direccion, y de ahi a paginas enteras: se
         * desmapea la pagina COMPLETA que contiene el primer byte tocado, no
         * el byte.  Media pagina no se puede desmapear. */
        uint64_t va_lo = page_down(r->vstart + (ov_lo - f_lo));
        uint64_t va_hi = page_up  (r->vstart + (ov_hi - f_lo));
        if (va_lo < r->vstart) va_lo = r->vstart;   /* vstart puede no estar alineado */
        if (va_hi > r->vend)   va_hi = r->vend;
        if (va_lo >= va_hi) continue;

        if (count >= max_out) return -1;            /* todo o nada */
        out[count].owner_pid = r->owner_pid;
        out[count].va_start  = va_lo;
        out[count].va_end    = va_hi;
        count++;
    }
    return count;
}

int fmap_invalidations_truncate(const fmap_ent_t *tab, int n, int inode,
                                uint64_t new_size, int skip_pid,
                                fmap_inval_t *out, int max_out)
{
    const uint64_t from = page_down(new_size);
    return fmap_invalidations(tab, n, inode, from, UINT64_MAX - from,
                              skip_pid, out, max_out);
}
