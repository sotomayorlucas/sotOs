/*
 * daVE · memoria virtual del proceso NT · el porque esta en vad.h.
 */
#include "vad.h"
#include "map_plan.h"   /* DAVE_PROT_* */
#include <string.h>

#define PG   ((uint64_t)DAVE_VM_PAGE)
#define GRAN ((uint64_t)DAVE_VM_GRANULARITY)

static uint64_t down(uint64_t v, uint64_t a) { return v & ~(a - 1); }
static uint64_t up(uint64_t v, uint64_t a)   { return (v + a - 1) & ~(a - 1); }

void dave_vm_init(dave_vm_t *v, uint64_t lo, uint64_t hi)
{
    if (!v) return;
    memset(v, 0, sizeof(*v));
    v->lo = up(lo, GRAN);
    v->hi = down(hi, GRAN);
    v->bump = v->lo;
}

int dave_vm_prot_valid(uint32_t p)
{
    if (p & ~(DAVE_PAGE_BASE_MASK | DAVE_PAGE_MOD_MASK)) return 0;
    uint32_t base = p & DAVE_PAGE_BASE_MASK;
    /* EXACTAMENTE uno de los ocho.  Cero (ningun bit) tampoco vale: NT no
     * tiene "sin proteccion", tiene PAGE_NOACCESS, que es un valor. */
    if (base == 0) return 0;
    return (base & (base - 1)) == 0;
}

int dave_vm_prot_to_page(uint32_t p)
{
    switch (p & DAVE_PAGE_BASE_MASK) {
    case DAVE_PAGE_NOACCESS:           return 0;
    case DAVE_PAGE_READONLY:           return DAVE_PROT_READ;
    case DAVE_PAGE_READWRITE:
    case DAVE_PAGE_WRITECOPY:          return DAVE_PROT_READ | DAVE_PROT_WRITE;
    case DAVE_PAGE_EXECUTE:            return DAVE_PROT_EXEC;
    case DAVE_PAGE_EXECUTE_READ:       return DAVE_PROT_READ | DAVE_PROT_EXEC;
    case DAVE_PAGE_EXECUTE_READWRITE:
    case DAVE_PAGE_EXECUTE_WRITECOPY:
        return DAVE_PROT_READ | DAVE_PROT_WRITE | DAVE_PROT_EXEC;
    default:                           return DAVE_PROT_READ;
    }
}

static int is_exec(uint32_t p)
{
    p &= DAVE_PAGE_BASE_MASK;
    return p == DAVE_PAGE_EXECUTE || p == DAVE_PAGE_EXECUTE_READ ||
           p == DAVE_PAGE_EXECUTE_READWRITE || p == DAVE_PAGE_EXECUTE_WRITECOPY;
}
static int is_write(uint32_t p)
{
    p &= DAVE_PAGE_BASE_MASK;
    return p == DAVE_PAGE_READWRITE || p == DAVE_PAGE_WRITECOPY ||
           p == DAVE_PAGE_EXECUTE_READWRITE || p == DAVE_PAGE_EXECUTE_WRITECOPY;
}

/* ── manipulacion del array ordenado ──────────────────────────────────────*/

static int find_at(const dave_vm_t *v, uint64_t addr)
{
    for (int i = 0; i < v->n; ++i)
        if (addr >= v->r[i].base && addr < v->r[i].base + v->r[i].size) return i;
    return -1;
}

static int insert_at(dave_vm_t *v, int idx, const dave_vm_region_t *r)
{
    if (v->n >= DAVE_VM_MAX_REGIONS) { v->n_exhausted++; return 0; }
    for (int i = v->n; i > idx; --i) v->r[i] = v->r[i - 1];
    v->r[idx] = *r;
    v->n++;
    return 1;
}

static void remove_at(dave_vm_t *v, int idx)
{
    for (int i = idx; i < v->n - 1; ++i) v->r[i] = v->r[i + 1];
    v->n--;
}

static int slot_for(const dave_vm_t *v, uint64_t base)
{
    int i = 0;
    while (i < v->n && v->r[i].base < base) ++i;
    return i;
}

/* Funde regiones contiguas con el MISMO estado, proteccion y reserva.
 *
 * No es cosmetica: sin fundir, un programa que comprometa pagina a pagina deja
 * mil regiones de una pagina, `VirtualQuery` devuelve RegionSize=4096 mil veces
 * y el que la recorre ve mil regiones donde NT ve una.  Eso es una HUELLA. */
static void coalesce(dave_vm_t *v)
{
    for (int i = 0; i + 1 < v->n; ) {
        dave_vm_region_t *a = &v->r[i], *b = &v->r[i + 1];
        if (a->base + a->size == b->base && a->state == b->state &&
            a->protect == b->protect && a->alloc_base == b->alloc_base &&
            a->type == b->type &&
            /* Y la MISMA vista, contigua tambien EN LA SECCION.  Pegar dos
             * trozos de secciones distintas —o del mismo objeto pero de
             * offsets que no se tocan— daria una region que dice venir de un
             * sitio del que la mitad no viene. */
            a->sec_id == b->sec_id &&
            (a->sec_id == 0 || a->sec_off + a->size == b->sec_off)) {
            a->size += b->size;
            remove_at(v, i + 1);
        } else ++i;
    }
}

/* Parte la region `idx` en `at` (que tiene que caer dentro).  Devuelve el
 * indice de la SEGUNDA mitad, o -1 si no hubo lugar. */
static int split(dave_vm_t *v, int idx, uint64_t at)
{
    dave_vm_region_t *r = &v->r[idx];
    if (at <= r->base || at >= r->base + r->size) return idx;
    dave_vm_region_t b = *r;
    b.base = at;
    b.size = r->base + r->size - at;
    /* Si era una VISTA, la mitad de arriba empieza mas adentro de la seccion.
     * Copiar el sec_off tal cual haria que las dos mitades dijeran venir del
     * mismo byte — y la de arriba se desmapearia contra las paginas
     * equivocadas, que es una corrupcion silenciosa y no un fallo. */
    if (b.sec_id) b.sec_off += at - r->base;
    r->size = at - r->base;
    if (!insert_at(v, idx + 1, &b)) return -1;
    return idx + 1;
}

/* ¿El rango [base, base+size) esta libre? */
static int range_free(const dave_vm_t *v, uint64_t base, uint64_t size)
{
    for (int i = 0; i < v->n; ++i)
        if (base < v->r[i].base + v->r[i].size && v->r[i].base < base + size)
            return 0;
    return 1;
}

static uint32_t vm_register_ex(dave_vm_t *v, uint64_t base, uint64_t size,
                               uint32_t protect, uint32_t type,
                               uint64_t sec_id, uint64_t sec_off);

uint32_t dave_vm_register(dave_vm_t *v, uint64_t base, uint64_t size,
                          uint32_t protect, uint32_t type)
{ return vm_register_ex(v, base, size, protect, type, 0, 0); }

uint32_t dave_vm_register_view(dave_vm_t *v, uint64_t base, uint64_t size,
                               uint32_t protect, uint64_t sec_id,
                               uint64_t sec_off)
{
    /* Una vista SIN seccion no es una vista · seria una region MEM_MAPPED que
     * nadie puede desmapear, porque no se sabe que desmapear. */
    if (!sec_id) return DAVE_STATUS_INVALID_PARAMETER;
    return vm_register_ex(v, base, size, protect, DAVE_MEM_MAPPED,
                          sec_id, sec_off);
}

uint32_t dave_vm_mark_view(dave_vm_t *v, uint64_t base, uint64_t size,
                           uint64_t sec_id, uint64_t sec_off)
{
    if (!v || !sec_id || !size) return DAVE_STATUS_INVALID_PARAMETER;
    for (int i = 0; i < v->n; ++i) {
        if (v->r[i].base != base || v->r[i].size != size) continue;
        v->r[i].type    = DAVE_MEM_MAPPED;
        v->r[i].sec_id  = sec_id;
        v->r[i].sec_off = sec_off;
        return DAVE_STATUS_SUCCESS;
    }
    return DAVE_STATUS_CONFLICTING_ADDRESSES;
}

const dave_vm_region_t *dave_vm_view_at(const dave_vm_t *v, uint64_t addr)
{
    if (!v) return 0;
    for (int i = 0; i < v->n; ++i)
        if (v->r[i].sec_id && addr >= v->r[i].base &&
            addr < v->r[i].base + v->r[i].size) return &v->r[i];
    return 0;
}

static uint32_t vm_register_ex(dave_vm_t *v, uint64_t base, uint64_t size,
                               uint32_t protect, uint32_t type,
                               uint64_t sec_id, uint64_t sec_off)
{
    if (!v || !size) return DAVE_STATUS_INVALID_PARAMETER;
    uint64_t b = down(base, PG), e = up(base + size, PG);
    if (b < v->lo || e > v->hi) return DAVE_STATUS_CONFLICTING_ADDRESSES;
    if (!range_free(v, b, e - b)) return DAVE_STATUS_CONFLICTING_ADDRESSES;

    dave_vm_region_t r;
    memset(&r, 0, sizeof(r));
    r.base = b; r.size = e - b;
    r.alloc_base = b;
    r.alloc_protect = protect;
    r.state = DAVE_MEM_COMMIT;
    r.protect = protect;
    r.type = type;
    r.sec_id = sec_id;
    r.sec_off = sec_off;
    if (!insert_at(v, slot_for(v, b), &r)) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    coalesce(v);
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_vm_alloc(dave_vm_t *v, uint64_t *base, uint64_t *size,
                       uint64_t zero_bits, uint32_t type, uint32_t protect)
{
    if (!v || !base || !size) return DAVE_STATUS_INVALID_PARAMETER;
    if (*size == 0) return DAVE_STATUS_INVALID_PARAMETER;
    if (!(type & (DAVE_MEM_RESERVE | DAVE_MEM_COMMIT)))
        return DAVE_STATUS_INVALID_PARAMETER;
    if (!dave_vm_prot_valid(protect)) return DAVE_STATUS_INVALID_PAGE_PROTECTION;

    if (protect & DAVE_PAGE_GUARD) v->n_guard++;
    if ((protect & DAVE_PAGE_BASE_MASK) == DAVE_PAGE_EXECUTE_READWRITE &&
        (type & DAVE_MEM_RESERVE))
        v->n_rwx_alloc++;   /* RWX de entrada · la firma mas directa */

    if (type & DAVE_MEM_RESERVE) {
        /* Una RESERVA se alinea a la granularidad (64 KiB), no a la pagina.
         * El tamaño, en cambio, se redondea a pagina · son dos redondeos
         * distintos y NT hace los dos. */
        uint64_t b = *base ? down(*base, GRAN) : 0;
        uint64_t sz = up(*base ? (*base - b) + *size : *size, PG);

        if (b == 0) {
            /* Sin base pedida · se busca un hueco.  Se avanza en granularidad
             * para que dos reservas seguidas no compartan bloque de 64 KiB. */
            uint64_t want = up(sz, GRAN);

            /* El techo que impone zero_bits · la direccion tiene que entrar en
             * (32 - zero_bits) bits.  Con 21 o mas no queda nada por debajo de
             * una pagina, y ahi NT devuelve NO_MEMORY — que es lo que el
             * oraculo acepta. */
            uint64_t ceiling = v->hi;
            if (zero_bits) {
                if (zero_bits >= 32) return DAVE_STATUS_NO_MEMORY;
                uint64_t lim = 1ull << (32 - zero_bits);
                if (lim <= PG) return DAVE_STATUS_NO_MEMORY;
                if (lim < ceiling) ceiling = lim;
            }

            /* La busqueda arranca del BUMP salvo que el techo lo deje fuera ·
             * una peticion con zero_bits no puede heredar el bump de una sin
             * el, o siempre fallaria despues de la primera reserva alta. */
            uint64_t at = (v->bump < ceiling) ? v->bump : v->lo;
            while (at + want <= ceiling && !range_free(v, at, want)) at += GRAN;
            if (at + want > ceiling)
                return zero_bits ? DAVE_STATUS_NO_MEMORY
                                 : DAVE_STATUS_INSUFFICIENT_RESOURCES;
            b = at;
            if (!zero_bits) v->bump = at + want;
        } else {
            if (b < v->lo || b + sz > v->hi)
                return DAVE_STATUS_CONFLICTING_ADDRESSES;
            if (!range_free(v, b, sz)) return DAVE_STATUS_CONFLICTING_ADDRESSES;
        }

        dave_vm_region_t r;
        memset(&r, 0, sizeof(r));
        r.base = b; r.size = sz;
        r.alloc_base = b;
        r.alloc_protect = protect;
        r.state = DAVE_MEM_RESERVE;
        r.protect = 0;
        r.type = DAVE_MEM_PRIVATE;
        if (!insert_at(v, slot_for(v, b), &r))
            return DAVE_STATUS_INSUFFICIENT_RESOURCES;

        *base = b;
        *size = sz;

        if (!(type & DAVE_MEM_COMMIT)) { coalesce(v); return DAVE_STATUS_SUCCESS; }
        /* Cae al commit de abajo, sobre lo que se acaba de reservar. */
    }

    /* COMMIT · sobre un rango que tiene que estar RESERVADO entero. */
    uint64_t cb = down(*base, PG);
    uint64_t ce = up(*base + *size, PG);
    if (cb < v->lo || ce > v->hi) return DAVE_STATUS_MEMORY_NOT_ALLOCATED;

    for (uint64_t a = cb; a < ce; ) {
        int i = find_at(v, a);
        if (i < 0) return DAVE_STATUS_MEMORY_NOT_ALLOCATED;
        uint64_t rend = v->r[i].base + v->r[i].size;
        a = (rend < ce) ? rend : ce;
    }

    for (uint64_t a = cb; a < ce; ) {
        int i = find_at(v, a);
        if (i < 0) return DAVE_STATUS_MEMORY_NOT_ALLOCATED;
        if (v->r[i].base < a) { i = split(v, i, a); if (i < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; }
        uint64_t rend = v->r[i].base + v->r[i].size;
        if (rend > ce) { if (split(v, i, ce) < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; rend = ce; }

        /* Comprometer lo ya comprometido NO es un error en NT · es idempotente,
         * y tratarlo como fallo rompe el patron normal de un allocator que
         * pide commit sobre un bloque que ya tenia parte comprometida. */
        if (v->r[i].state != DAVE_MEM_COMMIT) {
            v->r[i].state = DAVE_MEM_COMMIT;
            v->r[i].protect = protect;
        } else if (is_write(v->r[i].protect) && is_exec(protect)) {
            v->n_wx_transition++;
            v->r[i].protect = protect;
        } else {
            v->r[i].protect = protect;
        }
        a = rend;
    }
    *base = cb;
    *size = ce - cb;
    coalesce(v);
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_vm_free(dave_vm_t *v, uint64_t *base, uint64_t *size,
                      uint32_t free_type)
{
    if (!v || !base || !size) return DAVE_STATUS_INVALID_PARAMETER;
    int both = (free_type & DAVE_MEM_RELEASE) && (free_type & DAVE_MEM_DECOMMIT);
    if (both || !(free_type & (DAVE_MEM_RELEASE | DAVE_MEM_DECOMMIT)))
        return DAVE_STATUS_INVALID_PARAMETER;

    uint64_t b = down(*base, PG);
    int i = find_at(v, b);
    if (i < 0) return DAVE_STATUS_MEMORY_NOT_ALLOCATED;

    if (free_type & DAVE_MEM_RELEASE) {
        /* NT exige base EXACTA de la reserva y tamaño 0.  Aceptar otra cosa
         * dejaria media reserva viva con el programa creyendo que la solto
         * entera — y la siguiente reserva fallaria por un conflicto que el
         * programa no puede explicar. */
        if (b != v->r[i].alloc_base) return DAVE_STATUS_FREE_VM_NOT_AT_BASE;
        if (*size != 0) return DAVE_STATUS_UNABLE_TO_FREE_VM;

        uint64_t ab = v->r[i].alloc_base;
        uint64_t released = 0;
        for (int j = 0; j < v->n; ) {
            if (v->r[j].alloc_base == ab) { released += v->r[j].size; remove_at(v, j); }
            else ++j;
        }
        *base = ab;
        *size = released;
        return DAVE_STATUS_SUCCESS;
    }

    /* DECOMMIT · vuelve a MEM_RESERVE.  El espacio de direcciones NO se
     * libera: esa es toda la diferencia con RELEASE, y confundirlas hace que
     * una reserva grande desaparezca cuando el programa solo queria soltar el
     * respaldo de una parte. */
    uint64_t db = b;
    uint64_t de = *size ? up(*base + *size, PG) : v->r[i].base + v->r[i].size;
    for (uint64_t a = db; a < de; ) {
        int k = find_at(v, a);
        if (k < 0) { a += PG; continue; }
        if (v->r[k].base < a) { k = split(v, k, a); if (k < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; }
        uint64_t rend = v->r[k].base + v->r[k].size;
        if (rend > de) { if (split(v, k, de) < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; rend = de; }
        v->r[k].state = DAVE_MEM_RESERVE;
        v->r[k].protect = 0;
        a = rend;
    }
    *base = db;
    *size = de - db;
    coalesce(v);
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_vm_protect(dave_vm_t *v, uint64_t *base, uint64_t *size,
                         uint32_t newprot, uint32_t *old)
{
    if (!v || !base || !size || *size == 0) return DAVE_STATUS_INVALID_PARAMETER;
    if (!dave_vm_prot_valid(newprot)) return DAVE_STATUS_INVALID_PAGE_PROTECTION;

    uint64_t pb = down(*base, PG);
    uint64_t pe = up(*base + *size, PG);

    /* TODO el rango tiene que estar COMPROMETIDO antes de tocar nada · si no,
     * se cambiaria la proteccion de la primera mitad y se fallaria en la
     * segunda, dejando al programa con un estado que el no pidio. */
    for (uint64_t a = pb; a < pe; ) {
        int i = find_at(v, a);
        if (i < 0) return DAVE_STATUS_MEMORY_NOT_ALLOCATED;
        if (v->r[i].state != DAVE_MEM_COMMIT) return DAVE_STATUS_NOT_COMMITTED;
        uint64_t rend = v->r[i].base + v->r[i].size;
        a = (rend < pe) ? rend : pe;
    }

    /* La proteccion ANTERIOR es la de la PRIMERA pagina · es lo que devuelve
     * NT, aunque el rango tuviera varias.  Devolver otra cosa (la ultima, o
     * una mezcla) hace que un programa que restaura la proteccion la restaure
     * mal. */
    int first = find_at(v, pb);
    if (old) *old = v->r[first].protect;

    if (newprot & DAVE_PAGE_GUARD) v->n_guard++;

    for (uint64_t a = pb; a < pe; ) {
        int i = find_at(v, a);
        if (v->r[i].base < a) { i = split(v, i, a); if (i < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; }
        uint64_t rend = v->r[i].base + v->r[i].size;
        if (rend > pe) { if (split(v, i, pe) < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; rend = pe; }

        /* W -> X · la firma del unpacker.  Se cuenta ANTES de escribir la
         * proteccion nueva, porque despues ya no se puede saber cual era. */
        if (is_write(v->r[i].protect) && is_exec(newprot)) v->n_wx_transition++;
        v->r[i].protect = newprot;
        a = rend;
    }
    *base = pb;
    *size = pe - pb;
    coalesce(v);
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_vm_query(const dave_vm_t *v, uint64_t addr, dave_vm_query_t *q)
{
    if (!v || !q) return DAVE_STATUS_INVALID_PARAMETER;
    memset(q, 0, sizeof(*q));
    uint64_t a = down(addr, PG);

    int i = find_at(v, a);
    if (i >= 0) {
        q->base = v->r[i].base;
        q->size = v->r[i].size;
        q->alloc_base = v->r[i].alloc_base;
        q->alloc_protect = v->r[i].alloc_protect;
        q->state = v->r[i].state;
        q->protect = v->r[i].protect;
        q->type = v->r[i].type;
        return DAVE_STATUS_SUCCESS;
    }

    /* Hueco · MEM_FREE, con el TAMAÑO del hueco.  Devolver 0 haria que un
     * programa que recorre el espacio con VirtualQuery no avance nunca — y
     * "el proceso se queda en bucle al enumerar memoria" no se parece en nada
     * a su causa. */
    if (a < v->lo || a >= v->hi) return DAVE_STATUS_INVALID_PARAMETER;
    uint64_t end = v->hi;
    for (int j = 0; j < v->n; ++j)
        if (v->r[j].base > a && v->r[j].base < end) end = v->r[j].base;
    q->base = a;
    q->size = end - a;
    q->state = DAVE_MEM_FREE;
    q->protect = DAVE_PAGE_NOACCESS;
    return DAVE_STATUS_SUCCESS;
}

int dave_vm_check(const dave_vm_t *v)
{
    if (!v) return 0;
    if (v->n < 0 || v->n > DAVE_VM_MAX_REGIONS) return 0;
    uint64_t prev_end = 0;
    for (int i = 0; i < v->n; ++i) {
        const dave_vm_region_t *r = &v->r[i];
        if (r->size == 0) return 0;                       /* region vacia */
        if (r->base < v->lo || r->base + r->size > v->hi) return 0;
        if (r->base + r->size <= r->base) return 0;       /* desbordamiento */
        if (i > 0 && r->base < prev_end) return 0;        /* solape o desorden */
        if (r->base & (PG - 1)) return 0;
        if (r->size & (PG - 1)) return 0;
        if (r->alloc_base > r->base) return 0;
        if (r->state != DAVE_MEM_RESERVE && r->state != DAVE_MEM_COMMIT) return 0;
        /* Una region reservada y no comprometida no tiene proteccion · si la
         * tuviera, VirtualQuery diria que una pagina sin respaldo es legible. */
        if (r->state == DAVE_MEM_RESERVE && r->protect != 0) return 0;
        if (r->state == DAVE_MEM_COMMIT && !dave_vm_prot_valid(r->protect)) return 0;
        prev_end = r->base + r->size;
    }
    return 1;
}
