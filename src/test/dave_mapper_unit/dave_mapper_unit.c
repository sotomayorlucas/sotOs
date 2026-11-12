/*
 * daVE · prueba de host del aplicador del plan de mapeo.
 *
 * Los dos defectos reales de lucAs en este mismo terreno no fueron de
 * aritmetica:
 *
 *   · mapear todo con sot_AllRights en el cargador · el binario arrancaba
 *     igual, y por eso nadie lo noto durante meses: NO HABIA DEP;
 *   · liberar y despues reservar un rango ya reservado · perdio 15 casos del
 *     oraculo, con el idiom correcto ya escrito en otro handler.
 *
 * Los dos son de SECUENCIA y de DERECHOS, y los dos se prueban contra un
 * backend falso que registra lo que le pidieron.  Eso es lo que este test
 * hace: no comprueba que sotKernel funcione, comprueba que daVE le pida lo
 * correcto y en el orden correcto.
 */
#include "../../../dave/vm/mapper.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

/* ── backend falso · registra la secuencia ────────────────────────────────*/
#define MAXOPS 256
typedef struct { int kind; uint64_t a, b; int prot; } op_t;   /* 0 map 1 copy 2 unmap */
static op_t ops[MAXOPS];
static int  n_ops;
static int  fail_map_at = -1, fail_copy_at = -1;
static int  n_map_calls, n_copy_calls;
/* Espejo del vspace · para comprobar QUE bytes llegaron a cada direccion. */
#define VBASE 0x140000000ull
#define VSIZE 0x8000u
static uint8_t vmem[VSIZE];
static uint8_t vmapped[VSIZE / 4096];
static int     vprot[VSIZE / 4096];

static int be_map(void *u, uint64_t v, uint64_t n, int prot)
{
    (void)u;
    if (n_ops < MAXOPS) ops[n_ops++] = (op_t){ 0, v, n, prot };
    if (n_map_calls++ == fail_map_at) return -1;
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t pg = (v + i * 4096 - VBASE) / 4096;
        if (pg < VSIZE / 4096) { vmapped[pg] = 1; vprot[pg] = prot; }
    }
    return 0;
}
static int be_copy(void *u, uint64_t v, const void *src, uint64_t n)
{
    (void)u;
    if (n_ops < MAXOPS) ops[n_ops++] = (op_t){ 1, v, n, 0 };
    if (n_copy_calls++ == fail_copy_at) return -1;
    if (v >= VBASE && v + n <= VBASE + VSIZE) memcpy(vmem + (v - VBASE), src, n);
    return 0;
}
static void be_unmap(void *u, uint64_t v, uint64_t n)
{
    (void)u;
    if (n_ops < MAXOPS) ops[n_ops++] = (op_t){ 2, v, n, 0 };
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t pg = (v + i * 4096 - VBASE) / 4096;
        if (pg < VSIZE / 4096) { vmapped[pg] = 0; vprot[pg] = 0; }
    }
}
static dave_map_backend_t BE = { NULL, be_map, be_copy, be_unmap };

static void be_reset(void)
{
    n_ops = 0; fail_map_at = -1; fail_copy_at = -1;
    n_map_calls = 0; n_copy_calls = 0;
    memset(vmem, 0, sizeof(vmem));
    memset(vmapped, 0, sizeof(vmapped));
    memset(vprot, 0, sizeof(vprot));
}

/* ── imagenes sinteticas ──────────────────────────────────────────────────*/
static void img_init(dave_pe_image_t *img, uint32_t soi, uint32_t soh)
{
    memset(img, 0, sizeof(*img));
    img->image_base = VBASE;
    img->size_of_image = soi; img->size_of_headers = soh;
    img->section_align = 0x1000; img->file_align = 0x200;
    img->entry_rva = 0x1000;
}
static void sec_add(dave_pe_image_t *img, const char *nm, uint32_t rva,
                    uint32_t vsz, uint32_t raw, int prot)
{
    dave_pe_section_t *s = &img->sections[img->n_sections++];
    memset(s, 0, sizeof(*s));
    snprintf(s->name, sizeof(s->name), "%s", nm);
    s->rva = rva; s->virtual_size = vsz; s->raw_size = raw;
    s->raw_off = raw ? 0x400 : 0; s->prot = prot;
}

#define RX (DAVE_PROT_READ | DAVE_PROT_EXEC)
#define RW (DAVE_PROT_READ | DAVE_PROT_WRITE)
#define RO (DAVE_PROT_READ)

static dave_map_plan_t P;
static uint8_t IMG[VSIZE];

int main(void)
{
    printf("dave_mapper_unit\n");

    grp("1 · LOS DERECHOS SON LOS DEL PLAN · ni uno de mas");
    {
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".data", 0x2000, 0x100, 0x200, RW);
        sec_add(&img, ".rdata", 0x3000, 0x100, 0x200, RO);
        chk(dave_map_plan(&img, VBASE, &P) == DAVE_MAP_OK, "planifica");
        be_reset();
        memset(IMG, 0xCC, sizeof(IMG));
        chk(dave_map_apply(&P, IMG, sizeof(IMG), &BE, NULL) == DAVE_MAPPER_OK,
            "aplica");
        chk(vprot[0] == RO,  "la pagina de cabeceras es solo lectura");
        chk(vprot[1] == RX,  ".text es R-X · NO escribible");
        chk(vprot[2] == RW,  ".data es RW- · NO ejecutable");
        chk(vprot[3] == RO,  ".rdata es R--");
        int any_all = 0;
        for (int i = 0; i < 4; ++i)
            if (vprot[i] == (DAVE_PROT_READ|DAVE_PROT_WRITE|DAVE_PROT_EXEC))
                any_all = 1;
        chk(!any_all,
            "ninguna pagina quedo con todos los derechos · asi se quedo lucAs "
            "sin DEP en todo el puerto y el binario arrancaba igual");
    }

    grp("2 · se mapea el span ENTERO · sin agujeros");
    {
        dave_pe_image_t img; img_init(&img, 0x6000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".data", 0x4000, 0x100, 0x200, RW);   /* deja un hueco */
        chk(dave_map_plan(&img, VBASE, &P) == DAVE_MAP_OK, "planifica");
        be_reset();
        chk(dave_map_apply(&P, IMG, sizeof(IMG), &BE, NULL) == DAVE_MAPPER_OK,
            "aplica");
        int all = 1;
        for (int i = 0; i < 6; ++i) if (!vmapped[i]) all = 0;
        chk(all, "las seis paginas de SizeOfImage quedaron mapeadas");
        chk(vprot[2] == RO && vprot[3] == RO,
            "las del hueco son legibles y NADA mas · un hueco RWX seria un "
            "regalo para un packer");
        chk(!vmapped[6], "y no se mapeo nada mas alla del span");
    }

    grp("3 · el contenido llega donde dice el plan");
    {
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".bss",  0x2000, 0x1000, 0, RW);
        chk(dave_map_plan(&img, VBASE, &P) == DAVE_MAP_OK, "planifica");
        be_reset();
        /* El buffer se ENVENENA fuera de las zonas con contenido.  Con ceros,
         * copiar de mas es invisible —se copian ceros sobre ceros— y la
         * mutacion "copiar la corrida entera en vez de copy_len" no la atrapa
         * ninguna comprobacion.  Es el mismo agujero que el relleno a cero de
         * FileAlignment abrio en la prueba del parser. */
        memset(IMG, 0xEE, sizeof(IMG));
        memset(IMG, 0x4D, 0x400);            /* cabeceras */
        memset(IMG + 0x1000, 0x90, 0x100);   /* .text */
        chk(dave_map_apply(&P, IMG, sizeof(IMG), &BE, NULL) == DAVE_MAPPER_OK,
            "aplica");
        chk(vmem[0] == 0x4D && vmem[0x3FF] == 0x4D, "las cabeceras llegaron");
        chk(vmem[0x400] == 0,
            "y NO el resto de su pagina · se copia SizeOfHeaders, no la corrida");
        chk(vmem[0x1000] == 0x90 && vmem[0x10FF] == 0x90, ".text llego");
        chk(vmem[0x1100] == 0,
            "y NO se copio mas alla de min(raw,virtual) · copiar raw entero "
            "pisaria el principio de la seccion siguiente");
        chk(vmem[0x2000] == 0 && vmem[0x2FFF] == 0,
            ".bss queda en cero aunque el buffer tenga basura ahi");
        int copies_for_bss = 0;
        for (int i = 0; i < n_ops; ++i)
            if (ops[i].kind == 1 && ops[i].a == VBASE + 0x2000) copies_for_bss++;
        chk(copies_for_bss == 0,
            ".bss no genera ni una copia · el frame ya viene cerado del kernel");
    }

    grp("4 · TODO O NADA · si una corrida falla, se deshace lo anterior");
    {
        dave_pe_image_t img; img_init(&img, 0x5000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".data", 0x2000, 0x100, 0x200, RW);
        sec_add(&img, ".more", 0x3000, 0x100, 0x200, RO);
        chk(dave_map_plan(&img, VBASE, &P) == DAVE_MAP_OK, "planifica");

        be_reset();
        fail_map_at = 2;             /* falla al mapear la tercera corrida */
        int un = 0;
        chk(dave_map_apply(&P, IMG, sizeof(IMG), &BE, &un) == DAVE_MAPPER_E_MAP,
            "devuelve E_MAP");
        chk(un == 2, "se deshicieron las dos anteriores");
        int any = 0;
        for (unsigned i = 0; i < VSIZE / 4096; ++i) if (vmapped[i]) any = 1;
        chk(!any,
            "y no queda NI UNA pagina mapeada · un vspace a medio construir es "
            "peor que ninguno: la caja arranca con agujeros donde habia imagen");
        /* El desenrollado va en orden inverso al de construccion. */
        int last_unmap = -1, inverse = 1;
        uint64_t prev = ~0ull;
        for (int i = 0; i < n_ops; ++i)
            if (ops[i].kind == 2) {
                if (prev != ~0ull && ops[i].a >= prev) inverse = 0;
                prev = ops[i].a; last_unmap = i;
            }
        chk(inverse, "en orden inverso al de construccion");
        chk(last_unmap == n_ops - 1, "y lo ultimo que se hace es deshacer");
    }
    {
        /* Si falla la COPIA, la corrida recien mapeada tambien se deshace ·
         * si no, quedaria una pagina mapeada con contenido a medias. */
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        sec_add(&img, ".data", 0x2000, 0x100, 0x200, RW);
        chk(dave_map_plan(&img, VBASE, &P) == DAVE_MAP_OK, "planifica");
        be_reset();
        fail_copy_at = 1;            /* falla la segunda copia */
        int un = 0;
        chk(dave_map_apply(&P, IMG, sizeof(IMG), &BE, &un) == DAVE_MAPPER_E_COPY,
            "devuelve E_COPY");
        chk(un == 2, "se deshace tambien la corrida que se acababa de mapear");
        int any = 0;
        for (unsigned i = 0; i < VSIZE / 4096; ++i) if (vmapped[i]) any = 1;
        chk(!any, "no queda nada mapeado");
    }

    grp("5 · no se empieza si el plan o la imagen no dan");
    {
        dave_pe_image_t img; img_init(&img, 0x4000, 0x400);
        sec_add(&img, ".text", 0x1000, 0x100, 0x200, RX);
        chk(dave_map_plan(&img, VBASE, &P) == DAVE_MAP_OK, "planifica");

        dave_map_plan_t q = P;
        q.runs[1].vaddr += 0x1000;   /* un hueco · ya no es particion */
        be_reset();
        chk(dave_map_apply(&q, IMG, sizeof(IMG), &BE, NULL) == DAVE_MAPPER_E_PLAN,
            "un plan que no es particion se rechaza");
        chk(n_ops == 0,
            "y NO se toco el vspace · detectarlo a media imagen deja la caja "
            "a medio montar");

        be_reset();
        chk(dave_map_apply(&P, IMG, (size_t)P.span - 1, &BE, NULL)
                == DAVE_MAPPER_E_IMAGE,
            "una imagen mas corta que el span se rechaza");
        chk(n_ops == 0,
            "tampoco se toca · copiar desde fuera del buffer es leer la "
            "memoria de la muestra ANTERIOR");
        chk(dave_map_apply(&P, NULL, 0, &BE, NULL) == DAVE_MAPPER_E_IMAGE,
            "sin imagen tampoco");
        chk(dave_map_apply(&P, IMG, sizeof(IMG), NULL, NULL) == DAVE_MAPPER_E_ARG,
            "sin backend tampoco");
    }

    grp("6 · el PE real · hello.exe entero, con sus derechos");
    {
        FILE *f = fopen("src/test/sotOs-wine/hello.exe", "rb");
        if (!f) { chk(0, "no se pudo abrir hello.exe"); }
        else {
            static uint8_t fb[65536];
            size_t n = fread(fb, 1, sizeof(fb), f); fclose(f);
            dave_pe_image_t img;
            chk(dave_pe_parse(fb, n, &img) == DAVE_PE_OK, "parsea");
            memset(IMG, 0, sizeof(IMG));
            chk(dave_pe_layout(fb, n, &img, IMG, sizeof(IMG),
                               img.image_base, NULL, NULL) == DAVE_PE_OK,
                "materializa");
            chk(dave_map_plan(&img, img.image_base, &P) == DAVE_MAP_OK,
                "planifica");
            be_reset();
            chk(dave_map_apply(&P, IMG, sizeof(IMG), &BE, NULL) == DAVE_MAPPER_OK,
                "y se mapea entero");
            chk(vprot[1] == RX, ".text quedo R-X");
            chk(vprot[5] == RW, ".idata quedo RW-");
            /* La firma MZ tiene que estar en la base · es lo primero que
             * cualquier binario de Windows lee de si mismo. */
            chk(vmem[0] == 'M' && vmem[1] == 'Z', "la firma MZ esta en la base");
            int mapped = 0;
            for (unsigned i = 0; i < VSIZE / 4096; ++i) if (vmapped[i]) mapped++;
            chk(mapped == 6, "seis paginas · exactamente SizeOfImage");
        }
    }

    printf("dave_mapper_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
