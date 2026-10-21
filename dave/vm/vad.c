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
            a->placeholder == b->placeholder &&
            a->write_watch == b->write_watch &&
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

uint32_t dave_vm_register_run(dave_vm_t *v, uint64_t alloc_base,
                              uint32_t alloc_protect, uint64_t base,
                              uint64_t size, uint32_t protect, uint32_t type)
{
    if (!v || !size) return DAVE_STATUS_INVALID_PARAMETER;
    uint64_t b = down(base, PG), e = up(base + size, PG);
    if (b < v->lo || e > v->hi) return DAVE_STATUS_CONFLICTING_ADDRESSES;
    if (!range_free(v, b, e - b)) return DAVE_STATUS_CONFLICTING_ADDRESSES;

    dave_vm_region_t r;
    memset(&r, 0, sizeof(r));
    r.base = b; r.size = e - b;
    r.alloc_base = down(alloc_base, PG);
    r.alloc_protect = alloc_protect;
    r.state = DAVE_MEM_COMMIT;
    r.protect = protect;
    r.type = type;
    if (!insert_at(v, slot_for(v, b), &r)) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
    coalesce(v);
    return DAVE_STATUS_SUCCESS;
}

uint32_t dave_vm_alloc_in(dave_vm_t *v, uint64_t *base, uint64_t *size,
                          uint64_t zero_bits, uint32_t type, uint32_t protect,
                          uint64_t lo, uint64_t hi, uint64_t align);

uint32_t dave_vm_alloc(dave_vm_t *v, uint64_t *base, uint64_t *size,
                       uint64_t zero_bits, uint32_t type, uint32_t protect)
{ return dave_vm_alloc_in(v, base, size, zero_bits, type, protect, 0, 0, 0); }

uint32_t dave_vm_alloc_in(dave_vm_t *v, uint64_t *base, uint64_t *size,
                          uint64_t zero_bits, uint32_t type, uint32_t protect,
                          uint64_t lo, uint64_t hi, uint64_t align)
{
    if (!v || !base || !size) return DAVE_STATUS_INVALID_PARAMETER;
    if (*size == 0) return DAVE_STATUS_INVALID_PARAMETER;
    if (!(type & (DAVE_MEM_RESERVE | DAVE_MEM_COMMIT)))
        return DAVE_STATUS_INVALID_PARAMETER;
    if (!dave_vm_prot_valid(protect)) return DAVE_STATUS_INVALID_PAGE_PROTECTION;
    /* COMPROMETER SIN BASE ES RESERVAR Y COMPROMETER · NT lo hace asi (y Wine:
     * «reserve the memory if !base»).  `VirtualAlloc(NULL, n, MEM_COMMIT)` es
     * idiomatico: kernelbase lo usa en su DllMain para la tabla global de
     * handles, y daVE contestaba MEMORY_NOT_ALLOCATED (medido en el eco de
     * syscalls de whoami.exe).  Con base NO nula sigue exigiendo una reserva
     * previa, que es la regla. */
    if ((type & DAVE_MEM_COMMIT) && !(type & DAVE_MEM_RESERVE) && *base == 0 &&
        !(type & (DAVE_MEM_RESERVE_PLACEHOLDER | DAVE_MEM_REPLACE_PLACEHOLDER)))
        type |= DAVE_MEM_RESERVE;

    /* El conteo de `zero_bits` se VALIDA aun con base pedida · un conteo que no
     * deja ni una pagina es INVALID_PARAMETER, no «conflicto» (virtual.c:825).
     * La forma MASCARA (> 31) no es un conteo: se deja pasar. */
    if (zero_bits && zero_bits < 32) {
        uint64_t lim = 1ull << (32 - zero_bits);
        if (lim < PG) return DAVE_STATUS_INVALID_PARAMETER;
    }

    /* ── LOS PLACEHOLDERS · reservar ahora y ocupar despues ───────────────
     *
     * Es como los asignadores modernos piden espacio de direcciones: se
     * aparta un bloque con `MEM_RESERVE_PLACEHOLDER` y se va ocupando por
     * partes con `MEM_REPLACE_PLACEHOLDER`, devolviendolo a reserva vacia con
     * `MEM_PRESERVE_PLACEHOLDER` al liberar.
     *
     * Las dos banderas van SIEMPRE con `MEM_RESERVE`.  Sin el son una
     * contradiccion —«ocupa un hueco» sin decir cual— y NT contesta
     * INVALID_PARAMETER en vez de elegir uno.  El oraculo lo mide con
     * `MEM_REPLACE_PLACEHOLDER` solo y con `MEM_COMMIT|MEM_REPLACE`
     * (virtual.c:401, :406). */
    const int ph_reserve = (type & DAVE_MEM_RESERVE_PLACEHOLDER) != 0;
    const int ph_replace = (type & DAVE_MEM_REPLACE_PLACEHOLDER) != 0;
    if ((ph_reserve || ph_replace) && !(type & DAVE_MEM_RESERVE))
        return DAVE_STATUS_INVALID_PARAMETER;
    if (ph_reserve && ph_replace) return DAVE_STATUS_INVALID_PARAMETER;
    /* Un placeholder NACE sin acceso · es un hueco apartado, no memoria.
     * Pedirlo con cualquier otra proteccion es pedir dos cosas a la vez, y NT
     * lo rechaza (virtual.c:340). */
    if (ph_reserve && protect != DAVE_PAGE_NOACCESS)
        return DAVE_STATUS_INVALID_PARAMETER;

    if (ph_replace) {
        /* REEMPLAZAR EXIGE UN PLACEHOLDER, Y EXACTAMENTE ESE.
         *
         * Sobre una reserva NORMAL tiene que fallar: sin el bit, daVE dejaria
         * ocupar cualquier reserva ajena, que es justo la confusion que el
         * mecanismo existe para evitar.
         *
         * Y la coincidencia es EXACTA · ocupar media region pide ademas
         * `MEM_SPLIT_PLACEHOLDER`, que es otra operacion.  El oraculo lo mide
         * pidiendo 0x1000 sobre un placeholder de 0x10000 y exigiendo
         * CONFLICTING_ADDRESSES (virtual.c:391).
         *
         * La base va a PAGINA, no a granularidad de 64 KiB: un placeholder
         * puede arrancar en una direccion que no es multiplo de 64 KiB (el
         * trozo de abajo de un split, virtual.c:568), y reemplazarlo es legal. */
        uint64_t rb = down(*base, PG);
        uint64_t rs = up(*size, PG);
        int i = *base ? find_at(v, rb) : -1;
        if (i < 0 || v->r[i].placeholder != 1 ||
            v->r[i].base != rb || v->r[i].size != rs)
            return DAVE_STATUS_CONFLICTING_ADDRESSES;

        v->r[i].placeholder = 2;   /* OCUPADO · fue reemplazado */
        v->r[i].alloc_protect = protect;
        v->r[i].state = DAVE_MEM_RESERVE;
        v->r[i].protect = 0;
        v->r[i].write_watch = (type & DAVE_MEM_WRITE_WATCH) ? 1 : 0;
        *base = rb; *size = rs;
        if (!(type & DAVE_MEM_COMMIT)) return DAVE_STATUS_SUCCESS;
        /* Con COMMIT cae al bloque de abajo, sobre lo que acaba de dejar de
         * ser un placeholder. */
        type &= ~(uint32_t)DAVE_MEM_RESERVE;
        goto commit_path;
    }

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
            uint64_t floor_  = v->lo;
            /* La VENTANA pedida · `hi` es el ultimo byte utilizable, asi que
             * el techo exclusivo es `hi + 1`. */
            if (hi && hi + 1 < ceiling) ceiling = hi + 1;
            if (lo > floor_) floor_ = up(lo, GRAN);
            if (floor_ >= ceiling || ceiling - floor_ < want)
                return (lo || hi) ? DAVE_STATUS_INVALID_PARAMETER
                                  : DAVE_STATUS_INSUFFICIENT_RESOURCES;
            if (zero_bits) {
                /* La forma MASCARA (> 31) no puede alojar una reserva: el
                 * techo que impone es mas chico que una pagina.  NO_MEMORY, y
                 * solo cuando el SISTEMA elige la base —con base pedida la
                 * mascara no manda (virtual.c:1369 contra :831). */
                if (zero_bits >= 32) return DAVE_STATUS_NO_MEMORY;
                uint64_t lim = 1ull << (32 - zero_bits);
                if (lim < ceiling) ceiling = lim;
            }

            /* La busqueda arranca del BUMP salvo que el techo lo deje fuera ·
             * una peticion con zero_bits no puede heredar el bump de una sin
             * el, o siempre fallaria despues de la primera reserva alta. */
            uint64_t at = (v->bump > floor_ && v->bump < ceiling)
                            ? v->bump : floor_;
            /* LA ALINEACION se pide con `MEM_ADDRESS_REQUIREMENTS.Alignment`:
             * la base tiene que ser MULTIPLO de `align`.  Se redondea el arranque
             * hacia arriba y se avanza de a `align` —que ya es multiplo de la
             * granularidad, por la validacion de arriba— para que dos reservas
             * alineadas no se pisen el paso. */
            uint64_t step = align ? align : GRAN;
            if (align) at = (at + align - 1) & ~(align - 1);
            while (at + want <= ceiling && !range_free(v, at, want)) at += step;
            if (at + want > ceiling) {
                /* Con ventana, «no hay hueco» es CONFLICTING_ADDRESSES · el
                 * rango era posible y esta ocupado, que es otra cosa que un
                 * rango imposible.  PERO si lo que lo hace imposible es la
                 * ALINEACION (que empujo la base por encima del techo), la
                 * respuesta es NO_MEMORY: la peticion es valida y no cabe,
                 * como con zero_bits (virtual.c:874). */
                if ((lo || hi) && !align) return DAVE_STATUS_CONFLICTING_ADDRESSES;
                return (zero_bits || align) ? DAVE_STATUS_NO_MEMORY
                                            : DAVE_STATUS_INSUFFICIENT_RESOURCES;
            }
            b = at;
            /* El BUMP solo se mueve en las peticiones SIN restriccion · una
             * con ventana o con `zero_bits` que lo moviera dejaria a las
             * siguientes buscando desde un sitio que no les sirve. */
            if (!zero_bits && !lo && !hi) v->bump = at + want;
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
        r.placeholder = (uint8_t)ph_reserve;
        r.write_watch = (type & DAVE_MEM_WRITE_WATCH) ? 1 : 0;
        if (!insert_at(v, slot_for(v, b), &r))
            return DAVE_STATUS_INSUFFICIENT_RESOURCES;

        *base = b;
        *size = sz;

        if (!(type & DAVE_MEM_COMMIT)) { coalesce(v); return DAVE_STATUS_SUCCESS; }
        /* Cae al commit de abajo, sobre lo que se acaba de reservar. */
    }

commit_path:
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
            /* Un placeholder PURO no se compromete a secas: para ocuparlo hace
             * falta MEM_REPLACE_PLACEHOLDER (que ya se resolvio arriba y cayo
             * aqui con el estado OCUPADO).  Un MEM_COMMIT desnudo sobre un
             * hueco apartado es CONFLICTING_ADDRESSES (virtual.c:397). */
            if (v->r[i].placeholder == 1)
                return DAVE_STATUS_CONFLICTING_ADDRESSES;
            v->r[i].state = DAVE_MEM_COMMIT;
            v->r[i].protect = protect;
        } else if (is_write(v->r[i].protect) && is_exec(protect)) {
            v->n_wx_transition++;
            v->r[i].protect = protect;
        } else {
            v->r[i].protect = protect;
        }
        /* La vigilancia de escritura viaja en la RESERVA: si se pidio con
         * MEM_WRITE_WATCH se prende, y una commit posterior SIN el bit la
         * hereda.  Aqui solo se PRENDE, nunca se apaga — apagarla haria que
         * una commit desnuda de un rango vigilado dejara de vigilarlo. */
        if (type & DAVE_MEM_WRITE_WATCH) v->r[i].write_watch = 1;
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
    /* `MEM_COALESCE_PLACEHOLDERS` solo vale con `MEM_RELEASE` · sin el, el
     * argumento mal formado es el CUARTO (virtual.c:532).  Va ANTES del «ni
     * release ni decommit» porque COALESCE no es ninguna de las dos. */
    if ((free_type & DAVE_MEM_COALESCE_PLACEHOLDERS) &&
        !(free_type & DAVE_MEM_RELEASE))
        return DAVE_STATUS_INVALID_PARAMETER_4;
    int both = (free_type & DAVE_MEM_RELEASE) && (free_type & DAVE_MEM_DECOMMIT);
    if (both || !(free_type & (DAVE_MEM_RELEASE | DAVE_MEM_DECOMMIT)))
        return DAVE_STATUS_INVALID_PARAMETER;
    /* Las dos operaciones de placeholder (PRESERVE y COALESCE) exigen un
     * TAMAÑO · «hasta el final» no dice que trozo vuelve a hueco ni que
     * placeholders se funden (virtual.c:508, :549). */
    if ((free_type & (DAVE_MEM_PRESERVE_PLACEHOLDER |
                      DAVE_MEM_COALESCE_PLACEHOLDERS)) && *size == 0)
        return DAVE_STATUS_INVALID_PARAMETER_3;

    uint64_t b = down(*base, PG);
    int i = find_at(v, b);
    /* PRESERVE sobre un HUECO aparta un placeholder nuevo (virtual.c:562) —
     * no es «no hay nada», es el inverso del COALESCE.  Las demas operaciones
     * necesitan que YA exista una region. */
    if (i < 0 &&
        !((free_type & DAVE_MEM_RELEASE) &&
          (free_type & DAVE_MEM_PRESERVE_PLACEHOLDER)))
        return DAVE_STATUS_MEMORY_NOT_ALLOCATED;

    /* ── LIBERAR PRESERVANDO EL PLACEHOLDER ───────────────────────────────
     *
     * `MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER` no devuelve el espacio de
     * direcciones: lo devuelve al estado de HUECO APARTADO.  Es la otra mitad
     * del mecanismo — el asignador suelta lo que ocupaba y se queda con el
     * sitio — y tambien la operacion que PARTE un placeholder en varios cuando
     * el rango es un TROZO del todo.
     *
     * Los estados deciden el veredicto (virtual.c:354, :455, :471, :478):
     *   · reserva NORMAL · nunca fue placeholder · CONFLICTING
     *   · placeholder PURO + el TODO · no hay nada que partir · CONFLICTING
     *   · lo demas · se devuelve a PURO (partiendo si hace falta) · SUCCESS */
    if ((free_type & DAVE_MEM_RELEASE) &&
        (free_type & DAVE_MEM_PRESERVE_PLACEHOLDER)) {
        uint64_t rs = up(*size, PG);
        uint64_t rb = down(*base, PG);
        int k = find_at(v, rb);
        if (k < 0) {
            /* EL HUECO LIBRE SE CONVIERTE EN PLACEHOLDER · `MEM_RELEASE |
             * PRESERVE_PLACEHOLDER` sobre espacio libre no es un error: aparta
             * un hueco que no existia (virtual.c:562).  Es la operacion
             * inversa del COALESCE, y la usa el test justo despues de fundir
             * tres placeholders de vuelta a hueco. */
            if (!range_free(v, rb, rs)) return DAVE_STATUS_CONFLICTING_ADDRESSES;
            dave_vm_region_t r;
            memset(&r, 0, sizeof(r));
            r.base = rb;
            r.size = rs;
            r.alloc_base = rb;
            r.alloc_protect = DAVE_PAGE_NOACCESS;
            r.state = DAVE_MEM_RESERVE;
            r.placeholder = 1;
            if (!insert_at(v, slot_for(v, rb), &r))
                return DAVE_STATUS_INSUFFICIENT_RESOURCES;
            *base = rb;
            *size = rs;
            return DAVE_STATUS_SUCCESS;
        }
        int ph = v->r[k].placeholder;
        if (ph == 0) return DAVE_STATUS_CONFLICTING_ADDRESSES;
        if (ph == 1 && v->r[k].base == rb && v->r[k].size == rs)
            return DAVE_STATUS_CONFLICTING_ADDRESSES;

        /* Se parte el placeholder alrededor de [rb, rb+rs) si hace falta. */
        if (v->r[k].base < rb) { k = split(v, k, rb);
                                 if (k < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; }
        if (v->r[k].base + v->r[k].size > rb + rs) {
            if (split(v, k, rb + rs) < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
        }
        /* El trozo vuelve a ser un hueco PURO.  Se le da SU PROPIA base de
         * asignacion para que no se funda con los vecinos: un placeholder
         * partido en tres tiene que seguir siendo TRES regiones, que es lo que
         * el oraculo mide con check_region_size (virtual.c:482-484). */
        v->r[k].placeholder  = 1;
        v->r[k].state        = DAVE_MEM_RESERVE;
        v->r[k].protect      = 0;
        v->r[k].alloc_protect = DAVE_PAGE_NOACCESS;
        v->r[k].alloc_base   = rb;
        *base = rb;
        *size = rs;
        return DAVE_STATUS_SUCCESS;
    }

    /* ── FUNDIR PLACEHOLDERS AL LIBERAR · `MEM_COALESCE_PLACEHOLDERS` ──────
     *
     * Suelta un placeholder y, de paso, los placeholders PUROS contiguos que
     * tiene pegados.  El rango pedido tiene que empezar en la base de un
     * placeholder puro y medir EXACTAMENTE lo que miden el y sus vecinos
     * fundidos — el oraculo rechaza un trozo parcial (virtual.c:528-557). */
    if ((free_type & DAVE_MEM_RELEASE) &&
        (free_type & DAVE_MEM_COALESCE_PLACEHOLDERS)) {
        uint64_t cb = down(*base, PG);
        int k = find_at(v, cb);
        if (k < 0) return DAVE_STATUS_MEMORY_NOT_ALLOCATED;
        if (v->r[k].placeholder != 1 || v->r[k].base != cb)
            return DAVE_STATUS_CONFLICTING_ADDRESSES;

        /* Se extiende hacia arriba por los placeholders puros contiguos. */
        uint64_t cend = cb + v->r[k].size;
        for (int j = k + 1; j < v->n; ++j)
            if (v->r[j].placeholder == 1 && v->r[j].state == DAVE_MEM_RESERVE &&
                v->r[j].base == cend) cend += v->r[j].size;
            else break;
        uint64_t want = up(*size, PG);
        if (want != cend - cb)
            return DAVE_STATUS_CONFLICTING_ADDRESSES;

        /* Se FUNDEN en UNO · el primero crece y los demas desaparecen.  NO se
         * liberan: un placeholder fundido SIGUE SIENDO placeholder (virtual.c:568
         * lo reemplaza justo despues con MEM_REPLACE_PLACEHOLDER).  Devolverlos
         * a LIBRE aqui romperia ese reemplazo. */
        v->r[k].size = cend - cb;
        int j = k + 1;
        while (j < v->n && v->r[j].base < cend) remove_at(v, j);
        *base = cb;
        *size = cend - cb;
        return DAVE_STATUS_SUCCESS;
    }

    if (free_type & DAVE_MEM_RELEASE) {
        /* ── LIBERAR UN TROZO · `MEM_RELEASE` CON TAMAÑO ──────────────────
         *
         * Con tamaño CERO se suelta la reserva entera y la base tiene que ser
         * la suya.  Con tamaño distinto de cero NT suelta SOLO ESE TROZO, y
         * ahi la base NO tiene que ser la de la reserva: puede ser cualquier
         * pagina de adentro.
         *
         * Son dos operaciones bajo una bandera, y el tamaño es lo que las
         * distingue.  daVE tenia solo la primera y contestaba
         * UNABLE_TO_FREE_VM a la segunda — o sea que un programa que suelta
         * parte de su espacio se encontraba con que no puede, y seguia
         * creyendo que esa parte era suya.
         *
         * EL REDONDEO ES ASIMETRICO · la base BAJA a pagina y el tamaño SUBE.
         * Con `base+0x1001` y `size=0xfff` sale `base+0x1000` de `0x1000`, y
         * el oraculo lo comprueba leyendo los dos de vuelta (virtual.c:2236).
         *
         * Y SI NO ENTRA, NO SE TOCA NADA · el mismo `base+0x1001` con
         * `0xffff` sube a `0x10000`, se pasa de la reserva, y NT devuelve
         * UNABLE_TO_FREE_VM dejando los argumentos del llamador COMO
         * ESTABAN.  El oraculo lo comprueba (virtual.c:2227-2228): escribir
         * el rango redondeado sobre un fallo haria que el programa crea que
         * solto algo. */
        if (*size != 0) {
            uint64_t rb = down(*base, PG);
            uint64_t re = up(*base + *size, PG);
            int k = find_at(v, rb);
            if (k < 0) return DAVE_STATUS_MEMORY_NOT_ALLOCATED;
            uint64_t ab = v->r[k].alloc_base;
            /* El trozo tiene que caber en LA RESERVA, no en la region: una
             * reserva partida por un `NtProtectVirtualMemory` sigue siendo
             * una sola a efectos de liberar. */
            uint64_t aend = ab;
            for (int j = 0; j < v->n; ++j)
                if (v->r[j].alloc_base == ab) {
                    uint64_t e = v->r[j].base + v->r[j].size;
                    if (e > aend) aend = e;
                }
            if (rb < ab || re > aend) return DAVE_STATUS_UNABLE_TO_FREE_VM;

            /* El trozo tiene que estar ENTERO dentro de UNA reserva.  Un
             * rango que cruza dos alloc_base distintos —un placeholder
             * PARTIDO, que deja cada trozo con su propia base de asignacion—
             * no se libera a secas: UNABLE_TO_FREE_VM (virtual.c:552), y el
             * MEM_COALESCE_PLACEHOLDERS existe justo para ese caso. */
            for (uint64_t a = rb; a < re; ) {
                int j = find_at(v, a);
                if (j < 0) return DAVE_STATUS_UNABLE_TO_FREE_VM;
                if (v->r[j].alloc_base != ab) return DAVE_STATUS_UNABLE_TO_FREE_VM;
                a = v->r[j].base + v->r[j].size;
            }

            uint64_t freed = 0;
            for (uint64_t a = rb; a < re; ) {
                int j = find_at(v, a);
                if (j < 0) { a += PG; continue; }
                if (v->r[j].base < a) { j = split(v, j, a);
                                        if (j < 0) return DAVE_STATUS_INSUFFICIENT_RESOURCES; }
                uint64_t rend = v->r[j].base + v->r[j].size;
                if (rend > re) { if (split(v, j, re) < 0)
                                     return DAVE_STATUS_INSUFFICIENT_RESOURCES;
                                 rend = re; }
                freed += v->r[j].size;
                remove_at(v, j);
                a = rend;
            }
            *base = rb;
            *size = freed ? freed : (re - rb);
            coalesce(v);
            return DAVE_STATUS_SUCCESS;
        }

        /* Tamaño CERO · suelta la reserva DESDE la base hacia el final.  La
         * base tiene que ser la de una REGION, no un punto cualquiera de
         * adentro: virtual.c:2217 mide «adentro de una region» y exige
         * FREE_VM_NOT_AT_BASE, y :2275 mide «base de region» y exige SUCCESS
         * — soltando desde ahi hasta el final, sin llevarse por delante el
         * trozo que quedo ANTES (que pertenece a otra reserva re-hecha). */
        if (b != v->r[i].base && b != v->r[i].alloc_base)
            return DAVE_STATUS_FREE_VM_NOT_AT_BASE;

        uint64_t ab = v->r[i].alloc_base;
        uint64_t released = 0;
        for (int j = 0; j < v->n; ) {
            if (v->r[j].alloc_base == ab && v->r[j].base >= b) {
                released += v->r[j].size; remove_at(v, j);
            } else ++j;
        }
        *base = b;
        *size = released;
        return DAVE_STATUS_SUCCESS;
    }

    /* DECOMMIT · vuelve a MEM_RESERVE.  El espacio de direcciones NO se
     * libera: esa es toda la diferencia con RELEASE, y confundirlas hace que
     * una reserva grande desaparezca cuando el programa solo queria soltar el
     * respaldo de una parte. */
    uint64_t db = b;
    int zero = (*size == 0);
    uint64_t de = *size ? up(*base + *size, PG) : v->r[i].base + v->r[i].size;
    /* Descomprometer lo que NO esta comprometido no es un exito silencioso: el
     * oraculo exige FREE_VM_NOT_AT_BASE (virtual.c:248).  Devolver SUCCESS y
     * reescribir base/tamaño haria que el programa crea que solto un respaldo
     * que no tenia. */
    if (v->r[i].state != DAVE_MEM_COMMIT)
        return DAVE_STATUS_FREE_VM_NOT_AT_BASE;
    /* Un HUECO dentro del rango es UNABLE_TO_FREE_VM · no se puede soltar el
     * respaldo de lo que no esta (virtual.c:2256: el rango cruza un hueco que
     * dejo un MEM_RELEASE previo).  El primer trozo ya se comprobo arriba; esto
     * mira el resto. */
    for (uint64_t a = db; a < de; ) {
        int k = find_at(v, a);
        if (k < 0) return DAVE_STATUS_UNABLE_TO_FREE_VM;
        a = v->r[k].base + v->r[k].size;
    }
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
    /* Con tamaño CERO el tamaño se queda en cero: «hasta el final» no es un
     * numero, es la ausencia de uno, y devolver el trozo descomprometido haria
     * que el programa crea que pidio justo eso (virtual.c:256). */
    *size = zero ? 0 : de - db;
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
        q->write_watch = v->r[i].write_watch;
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

void dave_vm_counters(const dave_vm_t *v, uint64_t *virt, uint64_t *commit,
                      uint64_t *priv)
{
    uint64_t a = 0, b = 0, p = 0;
    if (v) for (int i = 0; i < v->n; ++i) {
        const dave_vm_region_t *r = &v->r[i];
        if (!r->size) continue;
        a += r->size;
        if (r->state & DAVE_MEM_COMMIT) {
            b += r->size;
            if (r->type & DAVE_MEM_PRIVATE) p += r->size;
        }
    }
    if (virt)   *virt   = a;
    if (commit) *commit = b;
    if (priv)   *priv   = p;
}
