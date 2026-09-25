/*
 * maCH · HITO 9 · prueba de host del reconocedor de Mach-O.
 *
 * QUE SE ATACA
 *
 * Un reconocedor tiene un modo de fallo propio y silencioso: decir que SI con
 * demasiada facilidad.  Cuatro bytes de magic los tiene cualquier archivo por
 * casualidad, y un recorrido de comandos de carga sin defensas se va del
 * buffer en la primera cabecera fabricada.
 *
 *   · el ORDEN DE BYTES · 0xFEEDFACF y 0xCFFAEDFE son el mismo magic al
 *     derecho y al reves, y leer el segundo como el primero hace que el
 *     numero de comandos salga invertido: 14 se vuelve 234881024;
 *   · un `cmdsize` de CERO es un bucle infinito, y uno que se pasa del
 *     archivo es una lectura fuera de rango · la misma defensa, dos formas;
 *   · el encabezado FAT va en big-endian SIEMPRE · es el unico campo del
 *     formato con orden fijo;
 *   · y el VEREDICTO tiene que ordenarse por lo que le sirve a quien lee: que
 *     el binario es de otra arquitectura importa ANTES que que le falte dyld,
 *     porque lo primero no se arregla escribiendo codigo.
 *
 * LOS ARTEFACTOS SON REALES · dos dylibs de verdad (x86_64 y arm64) sacados
 * del runtime de macOS que Visual Studio trae en este disco, recortados a su
 * cabecera y sus comandos de carga porque es lo unico que el reconocedor lee.
 * Una cabecera fabricada a mano probaria el parser contra mi propia idea del
 * formato, que es justo lo que un oraculo evita.
 */
#include "../../../dave/mach/macho.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

static uint8_t *slurp(const char *p, size_t *n)
{
    FILE *f = fopen(p, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long l = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc((size_t)l);
    if (b && fread(b, 1, (size_t)l, f) != (size_t)l) { free(b); b = NULL; }
    fclose(f);
    if (b) *n = (size_t)l;
    return b;
}

static void put32(uint8_t *b, size_t at, uint32_t v)
{ b[at]=(uint8_t)v; b[at+1]=(uint8_t)(v>>8); b[at+2]=(uint8_t)(v>>16); b[at+3]=(uint8_t)(v>>24); }
static void put32be(uint8_t *b, size_t at, uint32_t v)
{ b[at]=(uint8_t)(v>>24); b[at+1]=(uint8_t)(v>>16); b[at+2]=(uint8_t)(v>>8); b[at+3]=(uint8_t)v; }

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("dave_macho_unit\n");

    grp("1 · ARTEFACTOS REALES · dos dylibs de macOS de este disco");
    {
        size_t n = 0;
        uint8_t *b = slurp("src/test/dave-mach/osx-x64.macho", &n);
        chk(b != NULL, "el recorte del dylib x86_64 esta");
        if (b) {
            dave_macho_t m;
            chk(dave_macho_sniff(b, n) == DAVE_MACHO_64, "se reconoce como Mach-O de 64");
            chk(dave_macho_parse(b, n, &m) == 0, "y la cabecera es coherente");
            chk(!m.swapped, "en el orden nativo · el magic es 0xFEEDFACF leido al derecho");
            chk(strcmp(dave_macho_cpu_name(m.cputype, m.cpusubtype), "x86_64") == 0,
                "la CPU es x86_64 · decir «Mach-O» a secas pierde la unica "
                "parte que decide si esta maquina podria correrlo");
            chk(m.filetype == 6, "y es una BIBLIOTECA, no un ejecutable");
            chk(m.n_segments >= 3, "trae sus segmentos");
            chk(m.n_dylibs >= 1, "y depende de otros dylibs");
            chk(strstr(dave_macho_verdict(&m), "no es un ejecutable") != NULL,
                "el veredicto lo dice: un dylib lo carga dyld dentro de un "
                "proceso que ya existe");
            free(b);
        }

        b = slurp("src/test/dave-mach/osx-arm64.macho", &n);
        chk(b != NULL, "y el de arm64 tambien");
        if (b) {
            dave_macho_t m;
            chk(dave_macho_parse(b, n, &m) == 0, "se analiza");
            chk(strcmp(dave_macho_cpu_name(m.cputype, m.cpusubtype), "arm64") == 0,
                "y ESTE es arm64 · el mismo formato, la otra respuesta");
            chk(strstr(dave_macho_verdict(&m), "otra arquitectura") != NULL,
                "y el veredicto lo pone PRIMERO · que sea de otra "
                "arquitectura no se arregla escribiendo un cargador");
            free(b);
        }
    }

    grp("2 · EL ORDEN DE BYTES · el mismo magic al derecho y al reves");
    {
        size_t n = 0;
        uint8_t *b = slurp("src/test/dave-mach/osx-x64.macho", &n);
        if (!b) { chk(0, "falta el artefacto"); return fails ? 1 : 0; }
        dave_macho_t ok;
        dave_macho_parse(b, n, &ok);

        /* El MISMO archivo con el magic invertido · el parser tiene que
         * leerlo todo al reves, no tomar 14 comandos por 234881024. */
        uint8_t *sw = malloc(n);
        memcpy(sw, b, n);
        put32(sw, 0, DAVE_MH_CIGAM_64);
        dave_macho_t m;
        chk(dave_macho_sniff(sw, n) == DAVE_MACHO_64, "sigue siendo Mach-O de 64");
        int rc = dave_macho_parse(sw, n, &m);
        chk(m.swapped, "y se marca como invertido");
        /* Con el orden invertido, los campos de un archivo little-endian
         * salen dados vuelta · lo que se comprueba es que el parser NO los
         * tome por buenos: un ncmds de 234 millones tiene que rebotar. */
        chk(rc != 0 || m.ncmds < 4096,
            "y un ncmds leido al reves se RECHAZA · sin el tope, el recorrido "
            "de comandos se va del buffer en la primera vuelta");
        free(sw); free(b);
    }

    grp("3 · cabeceras FABRICADAS · un magic no es un archivo");
    {
        uint8_t b[256];
        dave_macho_t m;

        memset(b, 0, sizeof(b));
        chk(dave_macho_sniff(b, sizeof(b)) == DAVE_MACHO_NONE, "ceros → no es Mach-O");
        chk(dave_macho_sniff("MZ\x90\x00", 4) == DAVE_MACHO_NONE, "un PE tampoco");
        chk(dave_macho_sniff("\x7f" "ELF", 4) == DAVE_MACHO_NONE, "un ELF tampoco");
        chk(dave_macho_sniff(b, 3) == DAVE_MACHO_NONE,
            "y con menos de cuatro bytes NO se adivina");

        /* ncmds absurdo. */
        memset(b, 0, sizeof(b));
        put32(b, 0, DAVE_MH_MAGIC_64); put32(b, 4, 0x01000007);
        put32(b, 12, 2); put32(b, 16, 100000); put32(b, 20, 16);
        chk(dave_macho_parse(b, sizeof(b), &m) != 0,
            "cien mil comandos de carga se rechazan · ninguna imagen real los "
            "tiene y recorrerlos leeria memoria de al lado");

        /* sizeofcmds mas grande que el archivo. */
        memset(b, 0, sizeof(b));
        put32(b, 0, DAVE_MH_MAGIC_64); put32(b, 4, 0x01000007);
        put32(b, 12, 2); put32(b, 16, 1); put32(b, 20, 0xFFFF);
        chk(dave_macho_parse(b, sizeof(b), &m) != 0,
            "un sizeofcmds que se pasa del archivo tambien");

        /* cmdsize CERO · el bucle infinito. */
        memset(b, 0, sizeof(b));
        put32(b, 0, DAVE_MH_MAGIC_64); put32(b, 4, 0x01000007);
        put32(b, 12, 2); put32(b, 16, 4); put32(b, 20, 64);
        put32(b, 32, 0x19); put32(b, 36, 0);      /* LC_SEGMENT_64, cmdsize 0 */
        chk(dave_macho_parse(b, sizeof(b), &m) != 0,
            "un cmdsize de CERO se rechaza · sin esto el recorrido no avanza "
            "y la prueba no termina nunca, que es un fallo que no se ve: se "
            "ve como un test que 'tarda'");

        /* cmdsize que se pasa. */
        memset(b, 0, sizeof(b));
        put32(b, 0, DAVE_MH_MAGIC_64); put32(b, 4, 0x01000007);
        put32(b, 12, 2); put32(b, 16, 1); put32(b, 20, 32);
        put32(b, 32, 0x19); put32(b, 36, 0x7FFFFFFF);
        chk(dave_macho_parse(b, sizeof(b), &m) != 0, "y uno que se pasa, tambien");
    }

    grp("4 · un EJECUTABLE estatico de x86_64 · el veredicto mas util");
    {
        /* No hay uno en este disco, asi que se arma: es el unico caso donde
         * fabricar la cabecera esta justificado — lo que se prueba es el
         * ORDEN del veredicto, no la lectura del formato (que los dos
         * artefactos reales de arriba ya prueban). */
        uint8_t b[128];
        dave_macho_t m;
        memset(b, 0, sizeof(b));
        put32(b, 0,  DAVE_MH_MAGIC_64);
        put32(b, 4,  0x01000007);        /* x86_64    */
        put32(b, 12, 2);                 /* MH_EXECUTE */
        put32(b, 16, 1); put32(b, 20, 24);
        put32(b, 32, 0x80000028u);       /* LC_MAIN   */
        put32(b, 36, 24);
        put32(b, 40, 0x4000);            /* entryoff  */
        chk(dave_macho_parse(b, sizeof(b), &m) == 0, "se analiza");
        chk(m.has_main && m.entry_off == 0x4000,
            "LC_MAIN trae un OFFSET DESDE EL ARCHIVO, no una direccion "
            "virtual · confundirlos da un punto de entrada en otro segmento");
        chk(!m.has_dyld && m.n_dylibs == 0, "y es estatico");
        chk(strstr(dave_macho_verdict(&m), "TRAMPAS DE MACH") != NULL,
            "el veredicto nombra lo que falta: las trampas de Mach, que NO "
            "son syscalls de BSD y viajan por otro camino");
    }

    grp("5 · SEGMENT NAMES · que se mapea donde");
    {
        size_t n = 0;
        uint8_t *b = slurp("src/test/dave-mach/osx-x64.macho", &n);
        chk(b != NULL, "el dylib x86_64 esta");
        if (b) {
            dave_macho_t m;
            chk(dave_macho_parse(b, n, &m) == 0, "se analiza");
            chk(m.n_segs_parsed > 0, "hay segmentos con nombre");
            int has_text = 0, has_data = 0;
            for (uint32_t i = 0; i < m.n_segs_parsed; ++i) {
                if (strcmp(m.segs[i].name, "__TEXT") == 0) has_text = 1;
                if (strcmp(m.segs[i].name, "__DATA") == 0) has_data = 1;
            }
            chk(has_text, "hay un segmento __TEXT (el codigo)");
            chk(has_data, "hay un segmento __DATA (los datos)");
            free(b);
        }
    }

    grp("6 · DYLIB NAMES · de que depende el binario");
    {
        size_t n = 0;
        uint8_t *b = slurp("src/test/dave-mach/osx-x64.macho", &n);
        chk(b != NULL, "el dylib x86_64 esta");
        if (b) {
            dave_macho_t m;
            chk(dave_macho_parse(b, n, &m) == 0, "se analiza");
            chk(m.n_dylibs_parsed > 0, "hay dylibs con nombre");
            int has_libsystem = 0;
            for (uint32_t i = 0; i < m.n_dylibs_parsed; ++i) {
                if (strstr(m.dylibs[i].name, "libSystem") != NULL)
                    has_libsystem = 1;
            }
            chk(has_libsystem,
                "depende de libSystem · es la dependencia base de todo "
                "binario de Darwin, y su ausencia dice que el binario no es "
                "de verdad");
            free(b);
        }
    }

    grp("7 · FAT BINARIOS · el sobre con varias arquitecturas");
    {
        /* Se arma un FAT minimo: magic + narch + una entrada fat_arch.
         * El encabezado FAT va SIEMPRE en big-endian. */
        uint8_t b[256];
        memset(b, 0, sizeof(b));
        put32be(b, 0, 0xCAFEBABE);       /* FAT_MAGIC */
        put32be(b, 4, 1);                /* narch = 1 */
        put32be(b, 8, 0x00000007);       /* cputype = i386 */
        put32be(b, 12, 0x00000003);      /* cpusubtype */
        put32be(b, 16, 0x00001000);      /* offset = 0x1000 */
        put32be(b, 20, 0x00002000);      /* size = 0x2000 */
        put32be(b, 24, 0x0000000C);      /* align = 12 */
        dave_macho_t m;
        chk(dave_macho_parse(b, sizeof(b), &m) == 0, "se analiza");
        chk(m.kind == DAVE_MACHO_FAT, "es un FAT");
        chk(m.n_arch == 1, "trae una arquitectura");
        chk(m.fat_cputype == 0x00000007,
            "la primera entrada es i386 · el encabezado FAT va en "
            "big-endian SIEMPRE, y leerlo al derecho daria un numero "
            "de arquitecturas absurdo");
        chk(m.fat_offset == 0x1000 && m.fat_size == 0x2000,
            "con su offset y tamano · quien elige la arquitectura es dyld");
        chk(strstr(dave_macho_verdict(&m), "sobre") != NULL,
            "el veredicto dice que es un sobre, no un ejecutable");
    }

    grp("8 · SEGMENT MAPPING · copiar los segmentos a la imagen");
    {
        /* Se arma un Mach-O mínimo con un segmento __TEXT que tiene datos.
         * El archivo necesita ser lo bastante grande para que fileoff+filesize
         * quepa dentro. */
        uint8_t file[512];
        memset(file, 0, sizeof(file));
        /* Mach-O 64 header */
        put32(file, 0,  DAVE_MH_MAGIC_64);
        put32(file, 4,  0x01000007);       /* x86_64 */
        put32(file, 12, 2);                 /* MH_EXECUTE */
        put32(file, 16, 1);                 /* ncmds = 1 */
        put32(file, 20, 72);                /* sizeofcmds = 72 */
        /* LC_SEGMENT_64 en offset 32 */
        put32(file, 32, 0x19);              /* LC_SEGMENT_64 */
        put32(file, 36, 72);                /* cmdsize = 72 */
        /* segname "__TEXT" (16 bytes) en offset 40 */
        { const char *sn = "__TEXT";
          for (int k = 0; sn[k]; ++k) file[40+k] = (uint8_t)sn[k]; }
        /* vmaddr=0x1000, vmsize=0x40, fileoff=0x100, filesize=0x40 */
        put32(file, 56, 0x1000); put32(file, 60, 0);   /* vmaddr (lo,hi) */
        put32(file, 64, 0x40);   put32(file, 68, 0);   /* vmsize (lo,hi) */
        put32(file, 72, 0x100);  put32(file, 76, 0);   /* fileoff (lo,hi) */
        put32(file, 80, 0x40);   put32(file, 84, 0);   /* filesize (lo,hi) */
        put32(file, 88, 0x5);                        /* maxprot = r-x */
        put32(file, 92, 0x5);                        /* initprot = r-x */
        /* Poner datos conocidos en fileoff=0x100 */
        for (int k = 0; k < 0x40; ++k) file[0x100 + k] = (uint8_t)(k + 1);

        dave_macho_t m;
        chk(dave_macho_parse(file, sizeof(file), &m) == 0, "se analiza");
        chk(m.n_segs_parsed == 1, "hay un segmento parseado");
        chk(strcmp(m.segs[0].name, "__TEXT") == 0, "llamado __TEXT");
        chk(m.segs[0].vmaddr == 0x1000 && m.segs[0].filesize == 0x40,
            "con vmaddr=0x1000 y filesize=0x40");

        /* Mapear en una imagen de 0x2000 bytes con load_base=0x1000 */
        uint8_t image[0x2000];
        chk(dave_macho_layout(file, sizeof(file), &m, image,
                              sizeof(image), 0x1000) == 0,
            "el layout se calcula");
        /* El segmento va a offset 0 en la imagen (vmaddr - load_base) */
        chk(image[0] == 1 && image[0x3F] == 0x40,
            "los datos del archivo estan en la imagen");
        chk(image[0x40] == 0,
            "y fuera del segmento queda en cero · las secciones BSS");

        /* load_base incorrecto → error */
        chk(dave_macho_layout(file, sizeof(file), &m, image,
                              sizeof(image), 0x2000) != 0,
            "un load_base que desborda la imagen se rechaza");
    }

    printf("dave_macho_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
