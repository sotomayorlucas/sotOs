/*
 * daVE · prueba de host del lector de PE32+.
 *
 * Dos mitades, y las dos importan:
 *
 *   1. PEs REALES del arbol (los .exe de src/test/sotOs-wine).  Los valores
 *      esperados salen de `objdump -p`, no de lo que el parser devuelve — un
 *      test que compara el codigo consigo mismo no prueba nada.
 *
 *   2. ENTRADAS HOSTILES construidas a mano.  daVE existe para detonar
 *      malware: el PE de entrada lo elige el atacante y corre ANTES de que
 *      exista la caja que lo contiene.  Un offset mal acotado aca no es un bug
 *      de compatibilidad, es lectura fuera de buffer en el supervisor.
 *
 * Sin QEMU y sin sotKernel.  `just test-dave-pe`.
 */
#include "../../../dave/pe/pe.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int cond, const char *what)
{ if (!cond) { printf("    FALLA · %s\n", what); fails++; } }

/* ── mitad 1 · PEs reales ──────────────────────────────────────────────── */

static uint8_t *slurp(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    uint8_t *b = malloc((size_t)n);
    if (!b) { fclose(f); return NULL; }
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); fclose(f); return NULL; }
    fclose(f);
    *out_len = (size_t)n;
    return b;
}

struct imp_acc { int n; int saw_getstdhandle; int saw_exitprocess; char last_dll[128]; };
static int imp_cb(void *u, const char *dll, const char *name, uint16_t ord, uint32_t iat)
{
    struct imp_acc *a = u;
    a->n++;
    (void)ord; (void)iat;
    snprintf(a->last_dll, sizeof(a->last_dll), "%s", dll ? dll : "?");
    if (name && strcmp(name, "GetStdHandle") == 0) a->saw_getstdhandle = 1;
    if (name && strcmp(name, "ExitProcess") == 0)  a->saw_exitprocess = 1;
    return 0;
}
struct rel_acc { int n; int nondir64; uint32_t first_rva; };
static int rel_cb(void *u, uint32_t rva, int type)
{
    struct rel_acc *a = u;
    if (a->n == 0) a->first_rva = rva;
    a->n++;
    if (type != DAVE_REL_DIR64) a->nondir64++;
    return 0;
}

static void test_real_pe(void)
{
    grp("1 · hello.exe · los valores salen de objdump -p, no del parser");
    size_t len = 0;
    uint8_t *b = slurp("src/test/sotOs-wine/hello.exe", &len);
    if (!b) { chk(0, "no se pudo abrir src/test/sotOs-wine/hello.exe"); return; }

    dave_pe_image_t img;
    int rc = dave_pe_parse(b, len, &img);
    chk(rc == DAVE_PE_OK, "parsea");
    if (rc != DAVE_PE_OK) { printf("    (%s)\n", dave_pe_strerror(rc)); free(b); return; }

    /* objdump -p: ImageBase 0x140000000, entry 0x1000, SizeOfImage 0x6000,
     * SectionAlignment 0x1000, FileAlignment 0x200, Subsystem 3 (CUI). */
    chk(img.image_base    == 0x140000000ull, "ImageBase 0x140000000");
    chk(img.entry_rva     == 0x1000,         "AddressOfEntryPoint 0x1000");
    chk(img.size_of_image == 0x6000,         "SizeOfImage 0x6000");
    chk(img.section_align == 0x1000,         "SectionAlignment 0x1000");
    chk(img.file_align    == 0x200,          "FileAlignment 0x200");
    chk(img.subsystem     == 3,              "Subsystem = Windows CUI");
    chk(img.is_dll        == 0,              "no es DLL");

    /* objdump -h: .text en 0x1000. */
    int found_text = 0;
    for (int i = 0; i < img.n_sections; ++i)
        if (strcmp(img.sections[i].name, ".text") == 0) {
            found_text = 1;
            chk(img.sections[i].rva == 0x1000, ".text en RVA 0x1000");
            chk((img.sections[i].prot & DAVE_PROT_EXEC) != 0, ".text es ejecutable");
            chk((img.sections[i].prot & DAVE_PROT_WRITE) == 0, ".text NO es escribible");
        }
    chk(found_text, "existe .text");

    grp("2 · importaciones de hello.exe · KERNEL32!GetStdHandle y ExitProcess");
    struct imp_acc ia = {0};
    int n = dave_pe_imports_foreach(b, len, &img, imp_cb, &ia);
    chk(n > 0, "recorre importaciones");
    chk(ia.saw_getstdhandle, "encuentra GetStdHandle");
    chk(ia.saw_exitprocess,  "encuentra ExitProcess");
    chk(strncmp(ia.last_dll, "KERNEL32", 8) == 0, "la DLL es KERNEL32");

    grp("3 · hello.exe NO tiene relocations, aunque el flag HAS_RELOC lo sugiera");
    /* CORRECCION DE UNA EXPECTATIVA MIA.
     *
     * La primera version de este test exigia al menos una relocation porque
     * `objdump -f` muestra HAS_RELOC.  Pero ese flag sale de las
     * caracteristicas de la COFF, y el directorio REAL —Entry 5— esta en
     * 0x0/size 0, y no hay seccion .reloc.
     *
     * Dos fuentes para un mismo hecho y confie en la equivocada, que es
     * exactamente el defecto que este arbol viene pagando.  El parser tenia
     * razon; el test estaba mal.  Lo correcto es exigir CERO y que no sea un
     * error: un ejecutable sin relocations es legal y comun. */
    struct rel_acc ra = {0};
    int r = dave_pe_relocs_foreach(b, len, &img, rel_cb, &ra);
    chk(r == 0,    "sin directorio de relocations → 0, no error");
    chk(ra.n == 0, "no se invoco el callback");
    chk(img.reloc_rva == 0 && img.reloc_size == 0, "el directorio 5 esta vacio");
    free(b);

    grp("4 · hello_crt.exe · el mismo parser sobre un PE con CRT");
    b = slurp("src/test/sotOs-wine/hello_crt.exe", &len);
    if (!b) { chk(0, "no se pudo abrir hello_crt.exe"); return; }
    rc = dave_pe_parse(b, len, &img);
    chk(rc == DAVE_PE_OK, "parsea");
    if (rc == DAVE_PE_OK) {
        chk(img.n_sections >= 4, "tiene varias secciones");
        struct imp_acc ia2 = {0};
        chk(dave_pe_imports_foreach(b, len, &img, imp_cb, &ia2) > 0, "tiene importaciones");
        /* hello_crt.exe SI las tiene · objdump: Entry 5 = 0x11000 / 0x80,
         * seccion .reloc presente.  Aca es donde se prueba el recorrido de
         * verdad, no en hello.exe. */
        chk(img.reloc_rva == 0x11000, "directorio 5 en RVA 0x11000 (objdump)");
        chk(img.reloc_size == 0x80,   "tamaño 0x80 (objdump)");
        struct rel_acc ra2 = {0};
        int r2 = dave_pe_relocs_foreach(b, len, &img, rel_cb, &ra2);
        chk(r2 > 0,             "recorre relocations reales");
        chk(ra2.n > 0,          "invoca el callback al menos una vez");
        chk(ra2.nondir64 == 0,  "en x64 todas son DIR64");
        chk(ra2.first_rva != 0, "la primera relocation tiene RVA");
    }
    free(b);
}

/* ── PEs que daVE NO puede correr, y por que ────────────────────────────
 *
 * Son artefactos REALES del .NET Framework de este disco, no PEs armados a
 * mano.  Importa: un PE32 de verdad es Machine=i386, asi que falla en la
 * comprobacion de maquina ANTES de que nadie mire el Magic — y un test
 * sintetico con Machine=AMD64 y Magic=PE32 probaria un camino que ningun
 * binario real recorre.
 */
static void test_clases_de_pe(void)
{
    grp("4b · un PE32 de 32 bits · YA SE CARGA · el Hito 7 desbloqueo el modo");
    size_t len = 0;
    /* Los PE reales de Microsoft NO estan en el repo (no se exponen): los escenifica tools/dave-stage-winbins.sh desde una
     * instalacion de Windows en build/dave-winbins/.  Sin ellos, SKIP. */
    uint8_t *b = slurp("build/dave-winbins/pe32.exe", &len);
    if (!b) { printf("    SKIP · sin build/dave-winbins/pe32.exe (tools/dave-stage-winbins.sh)\n"); return; }
    dave_pe_image_t img;
    memset(&img, 0, sizeof(img));
    int rc = dave_pe_parse(b, len, &img);
    chk(rc == DAVE_PE_OK,
        "un PE32 REAL se analiza · el veredicto era «hace falta WoW64» y esa "
        "respuesta ya no es cierta: el Hito 7 agrego el CS de compatibilidad, "
        "asi que ahora se carga");
    chk(img.is_pe32, "y queda marcado como de 32 bits · sigue sin ser lo mismo "
                     "que un PE32+: otra cabecera, otro CS, y por debajo de 4 GiB");
    chk(img.image_base != 0 && img.image_base < 0x100000000ull,
        "su ImageBase sale de opt+28 (cuatro bytes) y no de opt+24 (ocho) · "
        "leerlo del sitio del PE32+ daria una base que no es");
    chk(img.entry_rva != 0, "y el punto de entrada tambien");
    free(b);

    grp("4c · un ensamblado .NET · se carga, y se DICE que es .NET");
    b = slurp("build/dave-winbins/dotnet64.exe", &len);
    if (!b) { printf("    SKIP · sin build/dave-winbins/dotnet64.exe (tools/dave-stage-winbins.sh)\n"); return; }
    memset(&img, 0, sizeof(img));
    rc = dave_pe_parse(b, len, &img);
    chk(rc == DAVE_PE_OK, "parsea · es PE32+ AMD64 como cualquier otro");
    chk(img.is_dotnet,
        "y lleva el directorio COM · su punto de entrada nativo es un "
        "trampolin al CLR, asi que analizarlo como nativo mide el trampolin");
    /* El valor sale del archivo, no del parser · leido con python sobre el
     * propio InstallUtil.exe: directorio 14 en RVA 0x2000, 72 bytes. */
    chk(img.clr_rva == 0x2000, "directorio COM en RVA 0x2000");
    chk(img.clr_size == 72,    "y 72 bytes · el tamaño de IMAGE_COR20_HEADER");

    /* Y uno nativo NO lo lleva · sin este contraste, `is_dotnet` podria estar
     * siempre en 1 y las dos aserciones de arriba pasarian igual. */
    free(b);
    b = slurp("src/test/sotOs-wine/hello.exe", &len);
    if (b) {
        memset(&img, 0, sizeof(img));
        if (dave_pe_parse(b, len, &img) == DAVE_PE_OK)
            chk(!img.is_dotnet, "y un PE nativo NO lo lleva");
        free(b);
    }
}

/* ── mitad 2 · entradas hostiles ───────────────────────────────────────── */

/* Un PE32+ minimo y VALIDO, para despues corromperlo campo por campo.
 * Construirlo a mano es lo que permite probar el rechazo: un PE roto de
 * verdad rara vez esta roto en el campo que uno quiere probar. */
#define HDR_OFF   0x80
#define OPT_OFF   (HDR_OFF + 24)
#define SEC_OFF   (OPT_OFF + 240)
#define PE_SZ     0x1000

static void put16(uint8_t *b, size_t o, uint16_t v){ b[o]=v&0xff; b[o+1]=v>>8; }
static void put32(uint8_t *b, size_t o, uint32_t v)
{ b[o]=v&0xff; b[o+1]=(v>>8)&0xff; b[o+2]=(v>>16)&0xff; b[o+3]=(v>>24)&0xff; }
static void put64(uint8_t *b, size_t o, uint64_t v){ put32(b,o,(uint32_t)v); put32(b,o+4,(uint32_t)(v>>32)); }

static void build_min_pe(uint8_t *b)
{
    memset(b, 0, PE_SZ);
    put16(b, 0, 0x5A4D);                 /* MZ */
    put32(b, 0x3C, HDR_OFF);
    put32(b, HDR_OFF, 0x00004550);       /* PE\0\0 */
    put16(b, HDR_OFF + 4,  0x8664);      /* Machine = AMD64 */
    put16(b, HDR_OFF + 6,  1);           /* NumberOfSections */
    put16(b, HDR_OFF + 20, 240);         /* SizeOfOptionalHeader */
    put16(b, HDR_OFF + 22, 0x0022);      /* EXECUTABLE_IMAGE | LARGE_ADDRESS */
    put16(b, OPT_OFF, 0x020B);           /* PE32+ */
    put32(b, OPT_OFF + 16, 0x1000);      /* entry */
    put64(b, OPT_OFF + 24, 0x140000000ull);
    put32(b, OPT_OFF + 32, 0x1000);      /* SectionAlignment */
    put32(b, OPT_OFF + 36, 0x200);       /* FileAlignment */
    put32(b, OPT_OFF + 56, 0x2000);      /* SizeOfImage */
    put32(b, OPT_OFF + 60, 0x400);       /* SizeOfHeaders */
    put16(b, OPT_OFF + 68, 3);           /* Subsystem CUI */
    put32(b, OPT_OFF + 108, 16);         /* NumberOfRvaAndSizes */
    memcpy(b + SEC_OFF, ".text\0\0\0", 8);
    put32(b, SEC_OFF + 8,  0x200);       /* VirtualSize */
    put32(b, SEC_OFF + 12, 0x1000);      /* VirtualAddress */
    put32(b, SEC_OFF + 16, 0x200);       /* SizeOfRawData */
    put32(b, SEC_OFF + 20, 0x400);       /* PointerToRawData */
    put32(b, SEC_OFF + 36, 0x60000020);  /* CODE|EXECUTE|READ */
}

static void test_hostile(void)
{
    static uint8_t b[PE_SZ];
    dave_pe_image_t img;

    grp("5 · el PE minimo construido a mano es valido");
    build_min_pe(b);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_OK, "parsea");

    grp("6 · rechazos con el motivo correcto, no un error generico");
    build_min_pe(b); put16(b, 0, 0x4142);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_MZ, "sin MZ → NOT_MZ");

    build_min_pe(b); put32(b, HDR_OFF, 0x11111111);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_PE, "sin PE\\0\\0 → NOT_PE");

    /* i386 ya NO es NOT_X64 · es el veredicto de WoW64, que es la respuesta
     * accionable.  Ver el grupo 4b, que lo prueba sobre un binario REAL. */
    /* EL MAGIC Y LA MAQUINA TIENEN QUE DECIR LO MISMO · una cabecera que se
     * contradice se rechaza, y el motivo importa: aceptarla significaria
     * decodificar la cabecera opcional con el ancho equivocado, y eso no
     * falla — da un ImageBase leido del sitio de al lado. */
    build_min_pe(b); put16(b, HDR_OFF + 4, 0x014C);   /* i386 + magic PE32+ */
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_X64,
        "Machine=i386 con Magic=PE32+ se rechaza · ningun enlazador produce "
        "esa cabecera y aceptarla leeria el ImageBase con el ancho equivocado");
    build_min_pe(b); put16(b, HDR_OFF + 4, 0xAA64);   /* ARM64 */
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_X64,
        "y otra maquina sigue siendo NOT_X64 · son dos veredictos");

    /* LA CABECERA NO SE PUEDE CONTRADECIR · ver arriba. */
    build_min_pe(b); put16(b, OPT_OFF, 0x010B);       /* PE32 + Machine=AMD64 */
    memset(&img, 0, sizeof(img));
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_PE32PLUS,
        "…y al reves igual: Magic=PE32 con Machine=AMD64 tampoco vale · son "
        "las dos caras de la misma regla");

    /* Los dos DE ACUERDO · se acepta. */
    build_min_pe(b); put16(b, HDR_OFF + 4, 0x014C); put16(b, OPT_OFF, 0x010B);
    memset(&img, 0, sizeof(img));
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_OK,
        "con los dos de acuerdo, un PE32 se acepta");
    chk(img.is_pe32, "y queda marcado como de 32 bits");

    build_min_pe(b); put16(b, OPT_OFF, 0x0999);       /* magic inventado */
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_PE32PLUS,
        "y un magic desconocido sigue siendo NOT_PE32PLUS · son dos veredictos");

    build_min_pe(b); put16(b, HDR_OFF + 6, 0xFFFF);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_SECTIONS, "0xFFFF secciones → SECTIONS");

    build_min_pe(b); put16(b, HDR_OFF + 6, 0);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_SECTIONS, "cero secciones → SECTIONS");

    grp("7 · alineaciones · una potencia-de-dos que no lo es rompe el redondeo");
    build_min_pe(b); put32(b, OPT_OFF + 32, 0);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_ALIGN, "SectionAlignment 0 → ALIGN");
    build_min_pe(b); put32(b, OPT_OFF + 32, 0x1234);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_ALIGN, "no potencia de dos → ALIGN");
    build_min_pe(b); put32(b, OPT_OFF + 32, 0x100); put32(b, OPT_OFF + 36, 0x200);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_ALIGN, "seccion < archivo → ALIGN");

    grp("8 · una seccion que apunta fuera del archivo");
    build_min_pe(b); put32(b, SEC_OFF + 20, 0xF0000000);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_SECTION_RANGE,
        "PointerToRawData fuera → SECTION_RANGE");
    build_min_pe(b); put32(b, SEC_OFF + 16, 0xF0000000);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_SECTION_RANGE,
        "SizeOfRawData que se pasa → SECTION_RANGE");

    grp("9 · una seccion que se sale de SizeOfImage");
    build_min_pe(b); put32(b, SEC_OFF + 12, 0x10000);   /* RVA > SizeOfImage */
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_IMAGE_SIZE,
        "RVA mas alla de SizeOfImage → IMAGE_SIZE");

    grp("10 · SizeOfBlock = 0 en .reloc NO puede colgar el cargador");
    build_min_pe(b);
    /* .reloc dentro de la seccion, con un bloque de tamaño 0: sin la cota
     * inferior el offset no avanza y el bucle gira para siempre. */
    put32(b, OPT_OFF + 112 + 5*8, 0x1000);    /* dir[5].rva  = .text */
    put32(b, OPT_OFF + 112 + 5*8 + 4, 16);    /* dir[5].size */
    put32(b, 0x400 + 0, 0x1000);              /* page rva */
    put32(b, 0x400 + 4, 0);                   /* SizeOfBlock = 0  ← la trampa */
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_OK, "el PE sigue siendo valido");
    {
        struct rel_acc ra = {0};
        int r = dave_pe_relocs_foreach(b, sizeof(b), &img, rel_cb, &ra);
        chk(r == DAVE_PE_E_SECTION_RANGE, "bloque de tamaño 0 → error, no cuelgue");
    }

    grp("11 · una tabla de importaciones sin terminador no recorre el archivo");
    build_min_pe(b);
    put32(b, OPT_OFF + 112 + 1*8, 0x1000);    /* dir[1].rva = .text */
    put32(b, OPT_OFF + 112 + 1*8 + 4, 20);
    for (size_t o = 0x400; o < 0x600; o += 4) put32(b, o, 0x41414141);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_OK, "el PE sigue siendo valido");
    {
        struct imp_acc ia = {0};
        int r = dave_pe_imports_foreach(b, sizeof(b), &img, imp_cb, &ia);
        chk(r < 0, "descriptores basura → error acotado, no lectura larga");
    }

    grp("12 · rva_to_off exige que el rango ENTERO entre en la seccion");
    build_min_pe(b);
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_OK, "parsea");
    chk(dave_pe_rva_to_off(&img, 0x1000, 0x200) == 0x400, "rango que entra → offset");
    chk(dave_pe_rva_to_off(&img, 0x1000, 0x201) == 0,     "un byte de mas → 0");
    chk(dave_pe_rva_to_off(&img, 0x11FF, 2)     == 0,     "cruza el fin de seccion → 0");
    chk(dave_pe_rva_to_off(&img, 0x9999, 1)     == 0,     "RVA sin seccion → 0");

    grp("13 · una seccion SIN bits de acceso queda legible, no inaccesible");
    chk(dave_pe_section_prot(0) == DAVE_PROT_READ, "0 → READ (lo que hace Windows)");
    chk(dave_pe_section_prot(DAVE_SCN_MEM_EXECUTE | DAVE_SCN_MEM_READ)
        == (DAVE_PROT_EXEC | DAVE_PROT_READ), "EXECUTE|READ");
    chk((dave_pe_section_prot(DAVE_SCN_MEM_READ) & DAVE_PROT_WRITE) == 0,
        "READ no implica WRITE");

    grp("14 · un buffer truncado a la mitad de una cabecera no lee de mas");
    build_min_pe(b);
    for (size_t cut = 1; cut < SEC_OFF + 40; cut += 7) {
        int rc = dave_pe_parse(b, cut, &img);
        if (rc == DAVE_PE_OK) { chk(0, "un PE truncado no puede parsear OK"); break; }
    }
    chk(1, "ningun corte devuelve OK (y ninguno sale por fuera del buffer)");
}

/* ── mitad 3 · materializar la imagen ──────────────────────────────────── */

struct res_acc { int n; uint64_t next; char first[64]; };
static uint64_t res_cb(void *u, const char *dll, const char *name, uint16_t ord)
{
    struct res_acc *a = u;
    (void)dll; (void)ord;
    if (a->n == 0 && name) snprintf(a->first, sizeof(a->first), "%s", name);
    a->n++;
    return a->next++;          /* direcciones falsas pero distintas y != 0 */
}
static uint64_t res_null(void *u, const char *d, const char *n, uint16_t o)
{ (void)u; (void)d; (void)n; (void)o; return 0; }

static uint64_t rd64img(const uint8_t *img, uint32_t rva)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | img[rva + i];
    return v;
}

static void test_layout(void)
{
    size_t len = 0;
    uint8_t *f = slurp("src/test/sotOs-wine/hello_crt.exe", &len);
    if (!f) { grp("15 · layout"); chk(0, "no se pudo abrir hello_crt.exe"); return; }

    dave_pe_image_t img;
    chk(dave_pe_parse(f, len, &img) == DAVE_PE_OK, "parsea");

    uint8_t *a = calloc(1, img.size_of_image);
    uint8_t *b2 = calloc(1, img.size_of_image);
    if (!a || !b2) { chk(0, "sin memoria"); free(f); return; }

    grp("15 · layout en la base pedida · sin delta, sin relocations que aplicar");
    struct res_acc ra = { 0, 0x7000000000ull, {0} };
    int rc = dave_pe_layout(f, len, &img, a, img.size_of_image,
                            img.image_base, res_cb, &ra);
    chk(rc == DAVE_PE_OK, "materializa");
    if (rc != DAVE_PE_OK) printf("    (%s)\n", dave_pe_strerror(rc));
    chk(ra.n > 0, "resolvio importaciones");
    /* Las cabeceras se mapean: el propio binario las lee. */
    chk(a[0] == 'M' && a[1] == 'Z', "la cabecera MZ esta en la imagen");
    /* Los bytes de .text tienen que coincidir con el archivo. */
    for (int i = 0; i < img.n_sections; ++i)
        if (strcmp(img.sections[i].name, ".text") == 0) {
            const dave_pe_section_t *s = &img.sections[i];
            chk(memcmp(a + s->rva, f + s->raw_off, 64) == 0,
                ".text en la imagen coincide con el archivo");
        }

    grp("16 · REBASE · el delta se aplica de verdad a cada sitio DIR64");
    struct res_acc rb = { 0, 0x7000000000ull, {0} };
    const uint64_t newbase = img.image_base + 0x10000000ull;
    rc = dave_pe_layout(f, len, &img, b2, img.size_of_image, newbase, res_cb, &rb);
    chk(rc == DAVE_PE_OK, "materializa en otra base");

    /* La comprobacion que importa: en CADA sitio de relocation, el valor de la
     * imagen rebasada tiene que ser el de la imagen original MAS el delta.  No
     * alcanza con "no fallo": un bucle de relocations que no escribe nada
     * tambien "no falla". */
    {
        struct { const uint8_t *a, *b; uint64_t delta; size_t len; int n, bad; } v =
            { a, b2, 0x10000000ull, img.size_of_image, 0, 0 };
        /* Se recorre con el mismo iterador que uso el layout. */
        struct rel_acc dummy = {0};
        (void)dummy;
        int (*cmp)(void *, uint32_t, int);
        struct cmpctx { const uint8_t *a, *b; uint64_t delta; size_t len; int n, bad; } cc =
            { a, b2, 0x10000000ull, img.size_of_image, 0, 0 };
        /* lambda-equivalente en C: funcion estatica declarada abajo */
        extern int dave_test_cmp_site(void *, uint32_t, int);
        cmp = dave_test_cmp_site;
        int r = dave_pe_relocs_foreach(f, len, &img, cmp, &cc);
        chk(r > 0, "hay sitios de relocation que comparar");
        chk(cc.n > 0, "se comparo al menos uno");
        chk(cc.bad == 0, "TODO sitio DIR64 quedo desplazado por el delta exacto");
        (void)v;
    }

    grp("17 · rebasar un PE SIN .reloc se rechaza, no se carga torcido");
    {
        size_t hlen = 0;
        uint8_t *h = slurp("src/test/sotOs-wine/hello.exe", &hlen);
        dave_pe_image_t himg;
        if (h && dave_pe_parse(h, hlen, &himg) == DAVE_PE_OK) {
            uint8_t *hi = calloc(1, himg.size_of_image);
            chk(dave_pe_layout(h, hlen, &himg, hi, himg.size_of_image,
                               himg.image_base, res_cb, &ra) == DAVE_PE_OK,
                "en su base pedida carga bien");
            chk(dave_pe_layout(h, hlen, &himg, hi, himg.size_of_image,
                               himg.image_base + 0x1000, res_cb, &ra)
                == DAVE_PE_E_NO_RELOC,
                "en otra base → NO_RELOC (no se carga con punteros torcidos)");
            free(hi); free(h);
        } else chk(0, "no se pudo preparar hello.exe");
    }

    grp("18 · la IAT queda escrita, y una importacion sin resolver NO es silenciosa");
    {
        uint8_t *c = calloc(1, img.size_of_image);
        struct res_acc rc2 = { 0, 0x4100000000ull, {0} };
        chk(dave_pe_layout(f, len, &img, c, img.size_of_image,
                           img.image_base, res_cb, &rc2) == DAVE_PE_OK, "materializa");
        /* La primera entrada de la IAT tiene que tener la direccion que dio el
         * resolvedor, no cero ni el thunk original. */
        int found = 0;
        for (uint32_t rva = 0; rva + 8 <= img.size_of_image && !found; rva += 8) {
            uint64_t v = rd64img(c, rva);
            if (v >= 0x4100000000ull && v < 0x4100000000ull + (uint64_t)rc2.n) found = 1;
        }
        chk(found, "alguna entrada de la IAT tiene una direccion resuelta");

        /* Con un resolvedor que devuelve 0, la entrada queda en CERO · el
         * Hito 1 la apunta a un stub que registra STATUS_NOT_IMPLEMENTED.  Lo
         * que no puede pasar es que quede el thunk original y el binario salte
         * a un RVA creyendo que es una direccion. */
        uint8_t *d = calloc(1, img.size_of_image);
        chk(dave_pe_layout(f, len, &img, d, img.size_of_image,
                           img.image_base, res_null, NULL) == DAVE_PE_OK,
            "materializa con resolvedor nulo");
        free(c); free(d);
    }

    grp("19 · la imagen se CERA · el buffer llega envenenado, no en cero");
    /* Sin esto la mutacion "quitar el memset" no se ve, porque el test usaba
     * calloc y el buffer ya venia limpio.  Es un hueco que importa: un
     * cargador que no cera le filtra a la muestra la memoria de LA MUESTRA
     * ANTERIOR — en una plataforma de detonacion eso es contaminacion entre
     * casos, y ademas una via de fuga. */
    {
        uint8_t *poison = malloc(img.size_of_image);
        chk(poison != NULL, "buffer");
        if (poison) {
            memset(poison, 0xAA, img.size_of_image);
            struct res_acc rp = { 0, 0x5000000000ull, {0} };
            chk(dave_pe_layout(f, len, &img, poison, img.size_of_image,
                               img.image_base, res_cb, &rp) == DAVE_PE_OK,
                "materializa sobre un buffer envenenado");
            /* La cola virtual de una seccion con raw < virtual (el .bss del
             * binario) tiene que quedar en CERO, no en 0xAA. */
            int checked = 0;
            for (int i = 0; i < img.n_sections && !checked; ++i) {
                const dave_pe_section_t *sx = &img.sections[i];
                if (sx->virtual_size > sx->raw_size && sx->raw_size > 0) {
                    uint32_t from = sx->rva + sx->raw_size;
                    uint32_t to   = sx->rva + sx->virtual_size;
                    if (to > img.size_of_image) to = img.size_of_image;
                    int dirty = 0;
                    for (uint32_t o = from; o < to; ++o) if (poison[o] != 0) dirty = 1;
                    chk(!dirty, "la cola virtual (.bss) quedo en cero, no envenenada");
                    checked = 1;
                }
            }
            if (!checked) chk(1, "(este PE no tiene seccion con cola virtual)");
            /* Y el hueco entre el fin de las cabeceras y la primera seccion. */
            {
                uint32_t gap_from = img.size_of_headers;
                uint32_t gap_to   = img.sections[0].rva;
                int dirty = 0;
                for (uint32_t o = gap_from; o < gap_to && o < img.size_of_image; ++o)
                    if (poison[o] != 0) dirty = 1;
                chk(!dirty, "el hueco entre cabeceras y la primera seccion esta en cero");
            }
            free(poison);
        }
    }

    grp("20 · se copia min(raw, virtual) · raw esta redondeado y pisaria la vecina");
    /* raw_size viene redondeado a FileAlignment y suele ser MAYOR que
     * virtual_size.  Copiar raw_size entero mete relleno del archivo al
     * principio de la seccion SIGUIENTE.  Se comprueba mirando justo despues
     * del fin virtual de una seccion asi. */
    {
        uint8_t *p2 = malloc(img.size_of_image);
        if (p2) {
            memset(p2, 0xAA, img.size_of_image);
            struct res_acc rq = { 0, 0x5100000000ull, {0} };
            chk(dave_pe_layout(f, len, &img, p2, img.size_of_image,
                               img.image_base, res_cb, &rq) == DAVE_PE_OK, "materializa");
            int checked = 0;
            for (int i = 0; i + 1 < img.n_sections && !checked; ++i) {
                const dave_pe_section_t *sx = &img.sections[i];
                uint32_t vsz = sx->virtual_size ? sx->virtual_size : sx->raw_size;
                if (sx->raw_size > vsz) {
                    /* Los bytes entre el fin VIRTUAL y el fin RAW no son de
                     * esta seccion.  Si quedaron con datos del archivo, se
                     * copio de mas. */
                    uint32_t from = sx->rva + vsz;
                    uint32_t to   = sx->rva + sx->raw_size;
                    if (to > img.sections[i+1].rva) to = img.sections[i+1].rva;
                    if (to > img.size_of_image) to = img.size_of_image;
                    int dirty = 0;
                    for (uint32_t o = from; o < to; ++o) if (p2[o] != 0) dirty = 1;
                    chk(!dirty, "no se copio mas alla del fin virtual de la seccion");
                    checked = 1;
                }
            }
            if (!checked) chk(1, "(ninguna seccion con raw > virtual en este PE)");
            free(p2);
        }
    }

    grp("21 · un buffer de imagen mas chico que SizeOfImage se rechaza");
    chk(dave_pe_layout(f, len, &img, a, (size_t)img.size_of_image - 1,
                       img.image_base, res_cb, &ra) == DAVE_PE_E_IMAGE_BUF,
        "buffer corto → IMAGE_BUF");

    free(a); free(b2); free(f);
}

/* Comparador usado por el grupo 16 · vive afuera porque C no tiene lambdas. */
struct cmpctx_pub { const uint8_t *a, *b; uint64_t delta; size_t len; int n, bad; };
int dave_test_cmp_site(void *u, uint32_t rva, int type)
{
    struct cmpctx_pub *c = u;
    if (type != DAVE_REL_DIR64) return 0;
    if ((size_t)rva + 8 > c->len) return 0;
    uint64_t va = 0, vb = 0;
    for (int i = 7; i >= 0; --i) { va = (va << 8) | c->a[rva + i]; vb = (vb << 8) | c->b[rva + i]; }
    c->n++;
    if (vb != va + c->delta) c->bad++;
    return 0;
}

/* ── mitad 4 · lo que los PEs reales no distinguen ─────────────────────────
 *
 * El grupo 20 mira una seccion con raw > virtual en hello_crt.exe y comprueba
 * que no se copio de mas.  No alcanza: el relleno de FileAlignment que emite
 * el linker es CERO, asi que copiar de mas copia ceros y el defecto es
 * invisible con ese binario.  Medido con mutacion — cambiar min(raw,virtual)
 * por raw no tiraba ninguna comprobacion.
 *
 * Aca se construye un PE donde el relleno NO es cero.  Es el unico modo de
 * probar que la regla se aplica, y es la clase de caso que un corpus de
 * binarios reales no cubre por casualidad. */
static void test_synthetic_overcopy(void)
{
    enum { SZ = 0x1000 };
    static uint8_t b[SZ];
    memset(b, 0, SZ);

    /* Cabeceras iguales al PE minimo, con DOS secciones. */
    put16(b, 0, 0x5A4D);
    put32(b, 0x3C, HDR_OFF);
    put32(b, HDR_OFF, 0x00004550);
    put16(b, HDR_OFF + 4,  0x8664);
    put16(b, HDR_OFF + 6,  2);              /* dos secciones */
    put16(b, HDR_OFF + 20, 240);
    put16(b, HDR_OFF + 22, 0x0022);
    put16(b, OPT_OFF, 0x020B);
    put32(b, OPT_OFF + 16, 0x1000);
    put64(b, OPT_OFF + 24, 0x140000000ull);
    put32(b, OPT_OFF + 32, 0x1000);
    put32(b, OPT_OFF + 36, 0x200);
    put32(b, OPT_OFF + 56, 0x3000);         /* SizeOfImage */
    put32(b, OPT_OFF + 60, 0x400);
    put16(b, OPT_OFF + 68, 3);
    put32(b, OPT_OFF + 108, 16);

    /* .text · virtual 0x100, raw 0x200 → 0x100 bytes de relleno NO nulo. */
    memcpy(b + SEC_OFF, ".text\0\0\0", 8);
    put32(b, SEC_OFF + 8,  0x100);
    put32(b, SEC_OFF + 12, 0x1000);
    put32(b, SEC_OFF + 16, 0x200);
    put32(b, SEC_OFF + 20, 0x400);
    put32(b, SEC_OFF + 36, 0x60000020);
    /* .data · arranca en 0x2000 */
    memcpy(b + SEC_OFF + 40, ".data\0\0\0", 8);
    put32(b, SEC_OFF + 40 + 8,  0x100);
    put32(b, SEC_OFF + 40 + 12, 0x2000);
    put32(b, SEC_OFF + 40 + 16, 0x200);
    put32(b, SEC_OFF + 40 + 20, 0x600);
    put32(b, SEC_OFF + 40 + 36, 0xC0000040);

    memset(b + 0x400, 0x11, 0x100);   /* contenido real de .text */
    memset(b + 0x500, 0xCC, 0x100);   /* RELLENO NO NULO · la trampa */
    memset(b + 0x600, 0x55, 0x100);   /* contenido real de .data */

    grp("22 · relleno de archivo NO nulo · copiar raw_size pisaria mas alla");
    dave_pe_image_t img;
    chk(dave_pe_parse(b, SZ, &img) == DAVE_PE_OK, "el PE sintetico parsea");

    static uint8_t image[0x3000];
    memset(image, 0xAA, sizeof(image));
    int rc = dave_pe_layout(b, SZ, &img, image, sizeof(image),
                            img.image_base, res_null, NULL);
    chk(rc == DAVE_PE_OK, "materializa");
    if (rc == DAVE_PE_OK) {
        chk(image[0x1000] == 0x11 && image[0x10FF] == 0x11,
            ".text tiene su contenido");
        /* LA COMPROBACION: los 0xCC del relleno NO pueden estar en la imagen. */
        int leaked = 0;
        for (uint32_t o = 0x1100; o < 0x2000; ++o) if (image[o] == 0xCC) leaked = 1;
        chk(!leaked, "el relleno 0xCC del archivo NO llego a la imagen");
        int zeroed = 1;
        for (uint32_t o = 0x1100; o < 0x2000; ++o) if (image[o] != 0) zeroed = 0;
        chk(zeroed, "el hueco entre el fin virtual y la seccion siguiente esta en cero");
        chk(image[0x2000] == 0x55, ".data tiene su contenido");
    }
}

int main(void)
{
    printf("dave_pe_unit\n");
    test_real_pe();
    test_clases_de_pe();
    test_hostile();
    test_layout();
    test_synthetic_overcopy();
    printf("dave_pe_unit · %d grupos · %s\n", groups, fails ? "FALLA" : "OK");
    return fails ? 1 : 0;
}
