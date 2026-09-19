/*
 * daVE · plan de mapeo · implementacion.
 *
 * Un barrido ordenado sobre las reclamaciones (cabeceras + secciones) que
 * produce una particion de [base, base+span) en corridas de paginas.
 *
 * Las secciones NO vienen ordenadas por RVA.  La especificacion dice que
 * tienen que estarlo, pero este cargador recibe archivos hostiles y "la
 * especificacion dice" no es una comprobacion: se ordena una copia de los
 * indices.  Barrer sin ordenar sobre una tabla desordenada produciria huecos y
 * solapamientos fantasma, y el invariante de cobertura fallaria por una razon
 * que no es la real.
 */
#include "map_plan.h"
#include <string.h>

#define PG DAVE_PAGE_SIZE

static uint64_t align_up_pg(uint64_t v) { return (v + PG - 1) & ~(PG - 1); }

const char *dave_map_strerror(int err)
{
    switch (err) {
    case DAVE_MAP_OK:              return "ok";
    case DAVE_MAP_E_BASE_ALIGN:    return "load_base no alineado a pagina";
    case DAVE_MAP_E_SUBPAGE_ALIGN: return "SectionAlignment menor que una pagina";
    case DAVE_MAP_E_SECTION_ALIGN: return "RVA de seccion no alineado a pagina";
    case DAVE_MAP_E_MIXED_PAGE:    return "una pagina reclamada con dos protecciones";
    case DAVE_MAP_E_RUNS:          return "no entran las corridas";
    case DAVE_MAP_E_SPAN:          return "SizeOfImage invalido o seccion fuera del span";
    case DAVE_MAP_E_ARG:           return "argumento invalido";
    default:                       return "error desconocido";
    }
}

struct claim {
    uint64_t    pg0, pg1;      /* en paginas, relativas a la imagen */
    uint64_t    vstart, vend;  /* en bytes · para contar solapamientos reales */
    uint64_t    img_off, copy_len;
    int         prot;
    int         section;
    const char *what;
};

static int emit(dave_map_plan_t *p, uint64_t pg0, uint64_t pg1, int prot,
                uint64_t img_off, uint64_t copy_len, const char *what, int sec)
{
    if (p->n_runs >= DAVE_MAP_MAX_RUNS) return DAVE_MAP_E_RUNS;

    /* Sin contenido, "donde empieza el contenido" no significa nada, y un
     * campo sin significado con un valor cualquiera se lee despues como si lo
     * tuviera.  Se fija al principio de la corrida: el invariante lo exige y
     * el mapeador copia cero bytes igual. */
    if (copy_len == 0) img_off = pg0 * PG;

    dave_map_run_t *r = &p->runs[p->n_runs++];
    r->vaddr    = p->base + pg0 * PG;
    r->n_pages  = pg1 - pg0;
    r->prot     = prot;
    r->img_off  = img_off;
    r->copy_len = copy_len;
    r->what     = what;
    r->section  = sec;

    if (prot & DAVE_PROT_EXEC) p->n_exec_pages += r->n_pages;
    if ((prot & DAVE_PROT_EXEC) && (prot & DAVE_PROT_WRITE)) p->n_wx++;

    /* Paginas sin un solo byte copiado · el mapeador puede saltearse la copia
     * entera y confiar en que el frame viene cerado.  Es un numero, ademas,
     * que describe la forma de la muestra: una imagen casi toda vacia con una
     * seccion minuscula de codigo es un unpacker. */
    uint64_t with_content = 0;
    if (copy_len > 0) {
        uint64_t f = img_off >> DAVE_PAGE_BITS;
        uint64_t l = (img_off + copy_len - 1) >> DAVE_PAGE_BITS;
        with_content = l - f + 1;
    }
    p->n_zero_pages += r->n_pages - with_content;
    return DAVE_MAP_OK;
}

/* Los derechos de las corridas ya emitidas que intersecan [pg0, pg1).
 * Devuelve 0 si alguna difiere de `prot`.
 *
 * Recorre TODAS las corridas y no solo la ultima.  Medido: con el orden
 * ascendente de arriba, las dos versiones son equivalentes —una reclamacion
 * solapada siempre interseca la ultima corrida, porque su pagina inicial es
 * >= la de la reclamacion anterior— y mutar esto a "mirar solo la ultima" no
 * tira ninguna comprobacion del test.
 *
 * Se deja el recorrido completo, anotado, porque su correccion NO depende de
 * que el orden siga estando: si alguien saca el sort, esta funcion sigue
 * detectando la pagina mixta y el fallo queda donde es. */
static int prot_agrees(const dave_map_plan_t *p, uint64_t pg0, uint64_t pg1,
                       int prot)
{
    for (int i = 0; i < p->n_runs; ++i) {
        uint64_t r0 = (p->runs[i].vaddr - p->base) >> DAVE_PAGE_BITS;
        uint64_t r1 = r0 + p->runs[i].n_pages;
        if (pg0 < r1 && r0 < pg1 && p->runs[i].prot != prot) return 0;
    }
    return 1;
}

int dave_map_plan(const dave_pe_image_t *img, uint64_t load_base,
                  dave_map_plan_t *out)
{
    if (!img || !out) return DAVE_MAP_E_ARG;
    memset(out, 0, sizeof(*out));

    if (load_base & (PG - 1)) return DAVE_MAP_E_BASE_ALIGN;
    if (img->size_of_image == 0) return DAVE_MAP_E_SPAN;
    if (img->section_align < PG) return DAVE_MAP_E_SUBPAGE_ALIGN;

    out->base = load_base;
    out->span = align_up_pg(img->size_of_image);
    const uint64_t total_pages = out->span >> DAVE_PAGE_BITS;

    struct claim cl[1 + DAVE_PE_MAX_SECTIONS];
    int nc = 0;

    if (img->size_of_headers > 0) {
        uint64_t n = img->size_of_headers;
        if (n > out->span) n = out->span;
        cl[nc].pg0 = 0;
        cl[nc].pg1 = align_up_pg(n) >> DAVE_PAGE_BITS;
        cl[nc].vstart = 0; cl[nc].vend = n;
        cl[nc].img_off = 0; cl[nc].copy_len = n;
        /* Las cabeceras se mapean SOLO DE LECTURA · es lo que hace NT y ademas
         * es lo correcto: el binario las lee (camina su propia tabla de
         * secciones), pero una imagen que puede reescribir sus cabeceras puede
         * mentirle al propio daVE sobre que es. */
        cl[nc].prot = DAVE_PROT_READ;
        cl[nc].what = "headers"; cl[nc].section = -1;
        nc++;
    }

    for (int i = 0; i < img->n_sections; ++i) {
        const dave_pe_section_t *s = &img->sections[i];
        uint32_t vsz = dave_pe_vsize(s);
        if (vsz == 0) continue;                 /* no reclama ninguna pagina */
        if (s->rva & (PG - 1)) return DAVE_MAP_E_SECTION_ALIGN;

        uint64_t vend = (uint64_t)s->rva + vsz;
        if (vend > out->span) return DAVE_MAP_E_SPAN;

        cl[nc].pg0 = (uint64_t)s->rva >> DAVE_PAGE_BITS;
        cl[nc].pg1 = align_up_pg(vend) >> DAVE_PAGE_BITS;
        cl[nc].vstart = s->rva; cl[nc].vend = vend;
        cl[nc].img_off = s->rva;
        cl[nc].copy_len = (s->raw_size < vsz) ? s->raw_size : vsz;
        cl[nc].prot = s->prot;
        cl[nc].what = s->name; cl[nc].section = i;
        nc++;
    }

    /* Orden por pagina inicial · insercion, estable, con nc <= 97. */
    for (int i = 1; i < nc; ++i) {
        struct claim k = cl[i];
        int j = i - 1;
        while (j >= 0 && cl[j].pg0 > k.pg0) { cl[j + 1] = cl[j]; --j; }
        cl[j + 1] = k;
    }

    /* Solapamientos REALES (de bytes, no de relleno de pagina).  Se cuentan y
     * no se rechazan: dos secciones que se pisan son un truco de packer, y la
     * imagen materializada ya resolvio el contenido por orden de seccion.  Lo
     * que importa es que el grafo lo VEA. */
    for (int i = 0; i < nc; ++i)
        for (int j = i + 1; j < nc; ++j)
            if (cl[i].vstart < cl[j].vend && cl[j].vstart < cl[i].vend)
                out->n_overlap++;

    uint64_t cur = 0;
    for (int i = 0; i < nc; ++i) {
        struct claim *c = &cl[i];

        if (c->pg0 < cur) {
            if (!prot_agrees(out, c->pg0, c->pg1, c->prot))
                return DAVE_MAP_E_MIXED_PAGE;
            if (c->pg1 <= cur) continue;        /* contenida · nada que emitir */
        } else if (c->pg0 > cur) {
            int e = emit(out, cur, c->pg0, DAVE_PROT_READ, 0, 0, "gap", -1);
            if (e != DAVE_MAP_OK) return e;
            out->n_gap_runs++;
            out->n_gap_pages += c->pg0 - cur;
            cur = c->pg0;
        }

        /* La parte NO cubierta todavia.  Si la reclamacion venia recortada, el
         * contenido tambien se recorta: copiar desde el principio pisaria las
         * paginas que ya son de otra corrida. */
        uint64_t from = (cur > c->pg0) ? cur : c->pg0;
        uint64_t lo   = from * PG;
        uint64_t hi   = c->pg1 * PG;
        uint64_t cs   = c->img_off;
        uint64_t ce   = c->img_off + c->copy_len;
        if (cs < lo) cs = lo;
        if (ce > hi) ce = hi;
        uint64_t clen = (ce > cs) ? ce - cs : 0;

        int e = emit(out, from, c->pg1, c->prot, cs, clen, c->what, c->section);
        if (e != DAVE_MAP_OK) return e;
        cur = c->pg1;
    }

    if (cur > total_pages) return DAVE_MAP_E_SPAN;
    if (cur < total_pages) {
        int e = emit(out, cur, total_pages, DAVE_PROT_READ, 0, 0, "gap", -1);
        if (e != DAVE_MAP_OK) return e;
        out->n_gap_runs++;
        out->n_gap_pages += total_pages - cur;
    }

    return DAVE_MAP_OK;
}

int dave_map_plan_check(const dave_map_plan_t *p)
{
    if (!p) return 0;
    if (p->base & (PG - 1)) return 0;
    if (p->span == 0 || (p->span & (PG - 1))) return 0;
    if (p->n_runs <= 0 || p->n_runs > DAVE_MAP_MAX_RUNS) return 0;

    uint64_t expect = p->base;
    for (int i = 0; i < p->n_runs; ++i) {
        const dave_map_run_t *r = &p->runs[i];
        if (r->n_pages == 0) return 0;           /* una corrida vacia no cubre */
        if (r->vaddr != expect) return 0;        /* hueco o desorden */
        uint64_t end = r->vaddr + r->n_pages * PG;
        if (end <= r->vaddr) return 0;           /* desbordamiento */
        /* El contenido de una corrida no puede salirse de ella: si se saliera,
         * el mapeador escribiria en la corrida siguiente con los derechos de
         * esta. */
        if (p->base + r->img_off < r->vaddr) return 0;
        if (p->base + r->img_off + r->copy_len > end) return 0;
        expect = end;
    }
    return expect == p->base + p->span;
}

int dave_map_plan_prot_at(const dave_map_plan_t *p, uint64_t vaddr)
{
    if (!p) return -1;
    for (int i = 0; i < p->n_runs; ++i) {
        const dave_map_run_t *r = &p->runs[i];
        if (vaddr >= r->vaddr && vaddr < r->vaddr + r->n_pages * PG)
            return r->prot;
    }
    return -1;
}
