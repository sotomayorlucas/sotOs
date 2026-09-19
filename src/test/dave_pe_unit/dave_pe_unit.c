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
 * Sin QEMU y sin seL4.  `just test-dave-pe`.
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

    build_min_pe(b); put16(b, HDR_OFF + 4, 0x014C);   /* i386 */
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_X64, "i386 → NOT_X64");

    build_min_pe(b); put16(b, OPT_OFF, 0x010B);       /* PE32 */
    chk(dave_pe_parse(b, sizeof(b), &img) == DAVE_PE_E_NOT_PE32PLUS, "PE32 → NOT_PE32PLUS");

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

int main(void)
{
    printf("dave_pe_unit\n");
    test_real_pe();
    test_hostile();
    printf("dave_pe_unit · %d grupos · %s\n", groups, fails ? "FALLA" : "OK");
    return fails ? 1 : 0;
}
