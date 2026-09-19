/*
 * daVE · prueba de host del plan de mapeo.
 *
 * Lo que se ataca es una sola propiedad, porque todo lo demas depende de ella:
 * el plan tiene que ser una PARTICION de [base, base+span) — sin huecos y sin
 * cubrir dos veces la misma pagina.
 *
 * Un hueco es una pagina que NT tiene mapeada y daVE no, o sea una huella
 * (`VirtualQuery` devuelve MEM_FREE en medio de la imagen).  Una doble
 * cobertura es peor: la segunda corrida decide los derechos de la primera sin
 * que nadie lo vea, y el caso concreto es una seccion de datos que se come las
 * paginas de codigo.
 *
 * Los casos sinteticos construyen `dave_pe_image_t` DIRECTAMENTE en vez de
 * fabricar bytes de PE.  Es a proposito: el contrato de este modulo es sobre
 * la imagen ya analizada, y varias de las formas que hay que probar —secciones
 * desordenadas, alineacion sub-pagina— son justamente las que un parser
 * razonable podria rechazar antes.  El caso real (hello.exe) sí pasa por el
 * parser de verdad, y es el que ancla los numeros contra `objdump -h`.
 */
#include "../../../dave/vm/map_plan.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

static uint8_t *slurp(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    uint8_t *b = malloc((size_t)n);
    if (!b) { fclose(f); return NULL; }
    size_t rd = fread(b, 1, (size_t)n, f);
    fclose(f);
    if (rd != (size_t)n) { free(b); return NULL; }
    *out_len = rd;
    return b;
}

/* ── construccion directa de imagenes sinteticas ───────────────────────────*/

static void img_init(dave_pe_image_t *img, uint32_t size_of_image,
                     uint32_t size_of_headers)
{
    memset(img, 0, sizeof(*img));
    img->image_base    = 0x140000000ull;
    img->size_of_image = size_of_image;
    img->size_of_headers = size_of_headers;
    img->section_align = 0x1000;
    img->file_align    = 0x200;
    img->entry_rva     = 0x1000;
}

static void sec_add(dave_pe_image_t *img, const char *name, uint32_t rva,
                    uint32_t vsize, uint32_t raw_size, int prot)
{
    dave_pe_section_t *s = &img->sections[img->n_sections++];
    memset(s, 0, sizeof(*s));
    snprintf(s->name, sizeof(s->name), "%s", name);
    s->rva = rva; s->virtual_size = vsize;
    s->raw_size = raw_size; s->raw_off = raw_size ? 0x400 : 0;
    s->prot = prot;
}

static const dave_map_run_t *run_named(const dave_map_plan_t *p, const char *n)
{
    for (int i = 0; i < p->n_runs; ++i)
        if (strcmp(p->runs[i].what, n) == 0) return &p->runs[i];
    return NULL;
}

static uint64_t pages_total(const dave_map_plan_t *p)
{
    uint64_t t = 0;
    for (int i = 0; i < p->n_runs; ++i) t += p->runs[i].n_pages;
    return t;
}

#define RX (DAVE_PROT_READ | DAVE_PROT_EXEC)
#define RW (DAVE_PROT_READ | DAVE_PROT_WRITE)
#define RO (DAVE_PROT_READ)
#define RWX (DAVE_PROT_READ | DAVE_PROT_WRITE | DAVE_PROT_EXEC)

static dave_map_plan_t P;

int main(void)
{
    printf("dave_map_unit\n");

    /* ── 1 · el PE real ───────────────────────────────────────────────────*/
    grp("1 · hello.exe · el plan contra objdump -h, no contra si mismo");
    {
        size_t len = 0;
        uint8_t *b = slurp("src/test/sotOs-wine/hello.exe", &len);
        if (!b) { chk(0, "no se pudo abrir hello.exe"); }
        else {
            dave_pe_image_t img;
            int rc = dave_pe_parse(b, len, &img);
            chk(rc == DAVE_PE_OK, "parsea");
            if (rc == DAVE_PE_OK) {
                int e = dave_map_plan(&img, img.image_base, &P);
                chk(e == DAVE_MAP_OK, "planifica");
                chk(dave_map_plan_check(&P), "el plan es una particion exacta");
                chk(P.span == 0x6000, "span = SizeOfImage 0x6000");
                /* headers(0x400→1 pag) + 5 secciones contiguas de 1 pagina. */
                chk(P.n_runs == 6, "6 corridas · cabeceras + 5 secciones");
                chk(P.n_gap_runs == 0, "sin huecos · las secciones son contiguas");
                chk(pages_total(&P) == 6, "6 paginas en total");

                const dave_map_run_t *h = run_named(&P, "headers");
                chk(h && h->vaddr == img.image_base, "las cabeceras en RVA 0");
                chk(h && h->prot == RO, "cabeceras SOLO DE LECTURA");
                chk(h && h->copy_len == 0x400, "se copian SizeOfHeaders bytes");

                const dave_map_run_t *t = run_named(&P, ".text");
                chk(t && t->vaddr == img.image_base + 0x1000, ".text en RVA 0x1000");
                chk(t && t->prot == RX, ".text es R-X y NO escribible");
                /* objdump: VirtualSize 0x80, SizeOfRawData 0x200 (FileAlignment).
                 * Copiar 0x200 pisaria el principio de la pagina siguiente. */
                chk(t && t->copy_len == 0x80, "copia min(raw,virtual) = 0x80");

                const dave_map_run_t *i = run_named(&P, ".idata");
                chk(i && i->prot == RW, ".idata es escribible y no ejecutable");

                chk(dave_map_plan_prot_at(&P, img.image_base + img.entry_rva)
                        == RX, "el entry point cae en pagina ejecutable");
                chk(dave_map_plan_prot_at(&P, img.image_base + 0x6000) == -1,
                    "una direccion fuera de la imagen no tiene derechos");
                chk(P.n_exec_pages == 1, "una sola pagina ejecutable");
                chk(P.n_wx == 0, "ninguna corrida W y X a la vez");
                chk(P.n_overlap == 0, "ninguna seccion se solapa");
            }
            free(b);
        }
    }

    /* ── 2 · rebase ───────────────────────────────────────────────────────*/
    grp("2 · el plan se mueve entero con load_base");
    {
        size_t len = 0;
        uint8_t *b = slurp("src/test/sotOs-wine/hello.exe", &len);
        dave_pe_image_t img;
        if (b && dave_pe_parse(b, len, &img) == DAVE_PE_OK) {
            dave_map_plan_t q;
            uint64_t nb = 0x7FF000000000ull;
            chk(dave_map_plan(&img, nb, &q) == DAVE_MAP_OK, "planifica rebasado");
            chk(dave_map_plan_check(&q), "sigue siendo particion exacta");
            chk(q.runs[0].vaddr == nb, "arranca en la base nueva");
            chk(q.n_runs == P.n_runs, "misma forma · solo cambia la base");
            for (int i = 0; i < q.n_runs && i < P.n_runs; ++i)
                if (q.runs[i].img_off != P.runs[i].img_off) {
                    chk(0, "los desplazamientos en la imagen NO dependen de la base");
                    break;
                }
        } else chk(0, "no se pudo preparar el caso");
        free(b);
    }
    {
        dave_pe_image_t img; img_init(&img, 0x2000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        chk(dave_map_plan(&img, 0x140000800ull, &P) == DAVE_MAP_E_BASE_ALIGN,
            "una base sin alinear se rechaza y no se redondea en silencio");
    }

    /* ── 3 · huecos ───────────────────────────────────────────────────────*/
    grp("3 · UN HUECO ES UNA HUELLA · se rellena de lectura y se cuenta");
    {
        dave_pe_image_t img; img_init(&img, 0x6000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        /* 0x2000-0x3000 sin reclamar · un linker no lo emite, una muestra si */
        sec_add(&img, ".data", 0x3000, 0x100, 0x200, RW);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        chk(dave_map_plan_check(&P), "particion exacta A PESAR del hueco");
        chk(pages_total(&P) == 6, "cubre las 6 paginas de SizeOfImage");
        chk(P.n_gap_runs == 2, "dos huecos · el del medio y la cola");
        chk(P.n_gap_pages == 3, "una pagina en el medio, dos de cola");
        const dave_map_run_t *g = run_named(&P, "gap");
        chk(g && g->prot == RO, "un hueco es LEGIBLE");
        chk(g && !(g->prot & (DAVE_PROT_WRITE | DAVE_PROT_EXEC)),
            "y nunca escribible ni ejecutable · seria un agujero RWX regalado");
        chk(g && g->copy_len == 0, "un hueco no copia nada");
        chk(P.n_zero_pages == 3, "las tres paginas de hueco no llevan bytes");
    }

    /* ── 4 · secciones desordenadas ───────────────────────────────────────*/
    grp("4 · la tabla de secciones viene de un archivo hostil · puede venir al reves");
    {
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".data", 0x3000, 0x100, 0x200, RW);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".rdata", 0x2000, 0x100, 0x200, RO);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        chk(dave_map_plan_check(&P), "particion exacta con la tabla desordenada");
        chk(P.n_gap_runs == 0, "sin huecos fantasma · estaban todas contiguas");
        chk(dave_map_plan_prot_at(&P, img.image_base + 0x1000) == RX,
            ".text conserva sus derechos aunque llegara segunda");
        chk(dave_map_plan_prot_at(&P, img.image_base + 0x3000) == RW,
            ".data conserva los suyos");
    }

    /* ── 5 · lo que NO se inventa ─────────────────────────────────────────*/
    grp("5 · alineacion sub-pagina · se rechaza en vez de inventar semantica");
    {
        dave_pe_image_t img; img_init(&img, 0x2000, 0x200);
        img.section_align = 0x20;
        sec_add(&img, ".text", 0x200, 0x100, 0x100, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_E_SUBPAGE_ALIGN,
            "SectionAlignment < 4096 tiene su propio error");
    }
    {
        dave_pe_image_t img; img_init(&img, 0x3000, 0x400);
        sec_add(&img, ".text", 0x1800, 0x100, 0x200, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_E_SECTION_ALIGN,
            "un RVA de seccion sin alinear tambien");
    }

    /* ── 6 · dos protecciones en una pagina ───────────────────────────────*/
    grp("6 · una pagina con dos protecciones no se resuelve por union");
    {
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x2000, 0x200, RX);
        sec_add(&img, ".data", 0x2000, 0x100, 0x200, RW);  /* dentro de .text */
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_E_MIXED_PAGE,
            "se rechaza · la union seria RWX y la interseccion codigo ilegible");
    }
    {
        /* Mismo solape pero con los MISMOS derechos: eso si es representable. */
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x2000, 0x200, RX);
        sec_add(&img, ".more", 0x2000, 0x100, 0x200, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK,
            "con los mismos derechos el solape es representable");
        chk(dave_map_plan_check(&P), "y sigue siendo particion exacta");
        chk(P.n_overlap == 1, "pero el solape se CUENTA · es una señal");
    }
    {
        /* Solape PARCIAL · la segunda seccion empieza dentro de la primera y
         * termina despues.  Su contenido tiene que recortarse: sin recortar,
         * el mapeador escribiria los bytes de .more DENTRO de las paginas de
         * .text, o sea en una corrida que no es la suya. */
        dave_pe_image_t img; img_init(&img, 0x5000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x2000, 0x200, RX);
        sec_add(&img, ".more", 0x2000, 0x2000, 0x200, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        chk(dave_map_plan_check(&P), "particion exacta con solape parcial");
        const dave_map_run_t *m = run_named(&P, ".more");
        chk(m && m->vaddr == img.image_base + 0x3000,
            "la parte nueva de .more empieza donde termina .text");
        chk(m && m->img_off >= (uint64_t)(m->vaddr - img.image_base),
            "y su contenido NO empieza antes de su propia corrida");
        chk(m && m->copy_len == 0,
            "los bytes de .more caian en paginas de .text · no se copian aca");
    }

    /* ── 7 · W^X ─────────────────────────────────────────────────────────*/
    grp("7 · W y X a la vez se CUENTA, no se rechaza · daVE existe para detonar eso");
    {
        dave_pe_image_t img; img_init(&img, 0x3000, 0x400);
        sec_add(&img, "UPX0", 0x1000, 0x1000, 0x200, RWX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK,
            "una seccion RWX no bloquea la carga");
        chk(P.n_wx == 1, "queda contada");
        const dave_map_run_t *u = run_named(&P, "UPX0");
        chk(u && u->section == 0, "y la corrida dice CUAL seccion era");
        chk(P.n_exec_pages == 1, "sus paginas cuentan como ejecutables");
    }

    /* ── 8 · contenido ───────────────────────────────────────────────────*/
    grp("8 · cuanto se copia · min(raw,virtual) y la cola en cero");
    {
        dave_pe_image_t img; img_init(&img, 0x5000, 0x400);
        /* .bss · sin bytes en el archivo */
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".bss",  0x2000, 0x2000, 0, RW);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        chk(dave_map_plan_check(&P), "particion exacta");
        const dave_map_run_t *bss = run_named(&P, ".bss");
        chk(bss && bss->copy_len == 0, ".bss no copia un solo byte");
        chk(bss && bss->n_pages == 2, "pero ocupa sus dos paginas");
        chk(P.n_zero_pages == 3, "dos paginas de .bss mas la de cola");
        const dave_map_run_t *t = run_named(&P, ".text");
        chk(t && t->copy_len == 0x100, "raw 0x200 > virtual 0x100 · se copia 0x100");
        chk(t && t->img_off == 0x1000, "y se copia desde su propio RVA");
    }
    {
        /* VirtualSize 0 significa "usa SizeOfRawData", no "seccion vacia". */
        dave_pe_image_t img; img_init(&img, 0x3000, 0x400);
        sec_add(&img, ".text", 0x1000, 0, 0x200, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        const dave_map_run_t *t = run_named(&P, ".text");
        chk(t && t->n_pages == 1, "VirtualSize=0 NO deja la seccion sin paginas");
        chk(t && t->copy_len == 0x200, "y copia SizeOfRawData");
    }

    /* ── 9 · el span manda ───────────────────────────────────────────────*/
    grp("9 · nada se sale de SizeOfImage, y lo que sobra se rellena");
    {
        dave_pe_image_t img; img_init(&img, 0x2000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x4000, 0x200, RX);  /* se pasa */
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_E_SPAN,
            "una seccion fuera del span se rechaza");
    }
    {
        dave_pe_image_t img; img_init(&img, 0x8000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        chk(dave_map_plan_check(&P), "particion exacta");
        chk(P.runs[P.n_runs - 1].vaddr + P.runs[P.n_runs - 1].n_pages * 0x1000
                == img.image_base + 0x8000, "la ultima corrida llega al final");
    }
    {
        /* SizeOfImage no multiplo de pagina · se redondea HACIA ARRIBA.
         * Hacia abajo dejaria la cola de la ultima seccion sin mapear. */
        dave_pe_image_t img; img_init(&img, 0x2800, 0x400);
        sec_add(&img, ".text", 0x1000, 0x1700, 0x200, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        chk(P.span == 0x3000, "span redondeado hacia arriba");
        chk(dave_map_plan_check(&P), "particion exacta sobre el span redondeado");
    }

    /* ── 10 · el invariante tiene dientes ────────────────────────────────*/
    grp("10 · dave_map_plan_check rechaza planes rotos a mano");
    {
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".data", 0x2000, 0x100, 0x200, RW);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK, "planifica");
        chk(dave_map_plan_check(&P), "el plan bueno pasa");

        dave_map_plan_t q;
        q = P; q.runs[1].vaddr += 0x1000;
        chk(!dave_map_plan_check(&q), "detecta un HUECO");
        q = P; q.runs[0].n_pages += 1;
        chk(!dave_map_plan_check(&q), "detecta COBERTURA DOBLE");
        q = P; q.runs[1].n_pages = 0;
        chk(!dave_map_plan_check(&q), "detecta una corrida vacia");
        q = P; q.n_runs -= 1;
        chk(!dave_map_plan_check(&q), "detecta que no se llega al final");
        q = P; q.runs[1].copy_len += 0x1000;
        chk(!dave_map_plan_check(&q),
            "detecta contenido que se sale de su corrida");
        q = P; q.runs[1].img_off -= 0x1000;
        chk(!dave_map_plan_check(&q),
            "detecta contenido que empieza antes de su corrida");
    }

    /* ── 11 · sin secciones ──────────────────────────────────────────────*/
    grp("11 · casos degenerados · el plan sigue siendo una particion");
    {
        dave_pe_image_t img; img_init(&img, 0x2000, 0x400);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK,
            "una imagen sin secciones planifica");
        chk(dave_map_plan_check(&P), "y cubre el span entero");
        chk(P.n_gap_pages == 1, "una pagina de cabeceras y una de hueco");
    }
    {
        dave_pe_image_t img; img_init(&img, 0x2000, 0);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK,
            "SizeOfHeaders=0 planifica");
        chk(dave_map_plan_check(&P), "y la pagina 0 queda cubierta igual");
        chk(dave_map_plan_prot_at(&P, img.image_base) == RO,
            "la pagina 0 sin cabeceras es un hueco legible, no un agujero");
    }
    {
        dave_pe_image_t img; img_init(&img, 0, 0x400);
        chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_E_SPAN,
            "SizeOfImage 0 se rechaza");
    }

    printf("dave_map_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
