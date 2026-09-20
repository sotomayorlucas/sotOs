/*
 * daVE · HITO 8 · prueba de host del lector .NET.
 *
 * LOS ARTEFACTOS SON REALES · las DOS copias de `InstallUtil.exe` del .NET
 * Framework de este disco, enteras: la de `Framework64` (PE32+) y la de
 * `Framework` (PE32).  Una cabecera fabricada probaria el parser contra mi
 * propia idea del formato, que es lo que un oraculo existe para no hacer.
 *
 * Y son DOS a proposito: el directorio COM vive en un desplazamiento distinto
 * en cada ancho de cabecera opcional (96 en PE32, 112 en PE32+).  Si `pe.c` se
 * equivocara de ancho, el lector de CLR no fallaria — leeria OTRA cosa y la
 * informaria con toda confianza.  Un solo artefacto de 64 bits no ve eso.
 *
 * QUE SE ATACA
 *
 *   · la VERSION del runtime NO esta en el COR20 · los campos
 *     `runtime_major/minor` dicen la del FORMATO (2.5 desde .NET 2.0) y la
 *     del runtime es una cadena dentro del encabezado de metadatos.
 *     Confundirlas hace que TODO .NET moderno se reporte como «v2.5», que es
 *     un dato plausible y falso;
 *   · el `cb` tiene que ser 72 · es el unico campo que puede decir «esto no
 *     es un COR20» antes de creerle al resto;
 *   · las cadenas del encabezado de metadatos van ALINEADAS A CUATRO · saltar
 *     `strlen` en vez del largo declarado deja el puntero a mitad de camino y
 *     los flujos salen corridos;
 *   · y el veredicto se ordena por lo que le sirve a quien lee, igual que en
 *     maCH: que el ensamblado sea MIXTO importa antes que nada, porque
 *     analizarlo como «solo IL» mide la mitad.
 */
#include "../../../dave/pe/clr.h"
#include "../../../dave/pe/pe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

static uint8_t *slurp(const char *p, size_t *n)
{
    FILE *f = fopen(p, "rb"); if (!f) return NULL;
    fseek(f, 0, SEEK_END); long l = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc((size_t)l);
    if (b && fread(b, 1, (size_t)l, f) != (size_t)l) { free(b); b = NULL; }
    fclose(f); if (b) *n = (size_t)l; return b;
}

static size_t r2o(void *u, uint32_t rva, uint32_t need)
{ return dave_pe_rva_to_off((const dave_pe_image_t *)u, rva, need); }

static void put32(uint8_t *b, size_t at, uint32_t v)
{ b[at]=(uint8_t)v; b[at+1]=(uint8_t)(v>>8); b[at+2]=(uint8_t)(v>>16); b[at+3]=(uint8_t)(v>>24); }

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("dave_clr_unit\n");

    size_t n = 0;
    uint8_t *b = slurp("src/test/dave-clr/dotnet64.exe", &n);
    if (!b) { printf("    FALLA · falta el artefacto real\n"); return 1; }
    dave_pe_image_t img;
    memset(&img, 0, sizeof(img));

    grp("1 · UN ENSAMBLADO REAL · InstallUtil.exe del .NET Framework");
    {
        chk(dave_pe_parse(b, n, &img) == DAVE_PE_OK, "el PE se analiza");
        chk(img.is_dotnet, "y daVE ya sabia que era .NET · el directorio COM");
        chk(img.clr_rva != 0 && img.clr_size == 72,
            "con su directorio de 72 bytes, que es el tamaño de IMAGE_COR20_HEADER");

        dave_clr_t c;
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "y AHORA ademas se lee");
        chk(c.cb == 72, "el `cb` coincide con el directorio");

        /* LA VERSION · el punto del grupo. */
        chk(c.meta_ok, "el encabezado de metadatos (BSJB) esta");
        chk(strcmp(c.version, "v4.0.30319") == 0,
            "la version del RUNTIME es v4.0.30319 · sale de una cadena dentro "
            "de los metadatos, NO de runtime_major/minor, que dicen la del "
            "FORMATO y valen 2.5 en todo .NET desde 2005");
        chk(c.runtime_major == 2 && c.runtime_minor == 5,
            "…y esos campos SI valen 2.5 · reportarlos como la version del "
            "runtime haria que todo .NET moderno se vea como de 2005");

        /* LAS BANDERAS. */
        chk(c.flags & DAVE_COMIMAGE_ILONLY, "es de IL puro");
        chk(c.flags & DAVE_COMIMAGE_STRONGNAMESIGNED,
            "y esta FIRMADO · en un ensamblado la firma no es un adorno: dice "
            "de quien es");
        chk(!(c.flags & DAVE_COMIMAGE_NATIVE_ENTRYPOINT),
            "su punto de entrada es IL, no nativo");

        /* EL TOKEN. */
        chk((c.entry_token >> 24) == 0x06,
            "el token del punto de entrada es de la tabla MethodDef");
        chk(strcmp(dave_clr_token_table(c.entry_token), "MethodDef") == 0,
            "y el lector lo nombra · un token de `File` significaria que el "
            "entry point esta en OTRO modulo, y eso cambia donde hay que mirar");

        /* LOS FLUJOS. */
        chk(c.n_streams == 5, "cinco flujos de metadatos");
        int has_tilde = 0, has_us = 0;
        for (uint32_t i = 0; i < c.n_streams; ++i) {
            if (!strcmp(c.stream[i].name, "#~"))  has_tilde = 1;
            if (!strcmp(c.stream[i].name, "#US")) has_us = 1;
        }
        chk(has_tilde, "las TABLAS (#~) estan · sin ellas no hay ensamblado");
        chk(has_us,
            "y las cadenas de usuario (#US) tambien · ahi vive medio IOC de "
            "una muestra .NET, que es la razon por la que interesa nombrarlas");

        chk(strstr(dave_clr_verdict(&c), "CoreCLR") != NULL,
            "y el veredicto dice que falta CoreCLR entero, no «no soportado»");
    }

    grp("2 · EL MISMO ENSAMBLADO EN PE32 · el directorio COM se mueve");
    {
        size_t n32 = 0;
        uint8_t *b32 = slurp("src/test/dave-clr/dotnet32.exe", &n32);
        chk(b32 != NULL, "falta el artefacto de 32 bits");
        if (b32) {
            dave_pe_image_t i32;
            memset(&i32, 0, sizeof(i32));
            chk(dave_pe_parse(b32, n32, &i32) == DAVE_PE_OK,
                "el PE32 se analiza");
            chk(i32.is_pe32, "y es de 32 bits · misma herramienta, otro ancho");
            chk(i32.is_dotnet && i32.clr_size == 72,
                "su directorio COM tambien mide 72 · en PE32 esta 16 bytes mas "
                "arriba que en PE32+, que es donde se rompe quien tiene un "
                "solo desplazamiento");

            dave_clr_t c32;
            chk(dave_clr_parse(b32, n32, i32.clr_rva, r2o, &i32, &c32) == 0,
                "y el MISMO lector de CLR lo lee, sin saber de anchos");
            chk(strcmp(c32.version, "v4.0.30319") == 0,
                "con la misma version de runtime · es literalmente el mismo "
                "programa compilado para el otro ancho");
            chk((c32.flags & DAVE_COMIMAGE_32BITREQUIRED) != 0,
                "pero ESTE declara 32BITREQUIRED · la bandera que decide si "
                "Windows lo corre bajo WoW64 o nativo, y que en el de 64 no "
                "esta");

            /* EL TRAMPOLIN NATIVO · lo encontro una corrida, no la lectura
             * de la especificacion.  Ver el comentario de `dave_box_load`. */
            chk(img.entry_rva == 0,
                "el ensamblado de 64 bits NO tiene punto de entrada nativo · "
                "`AddressOfEntryPoint` vale CERO, y RVA 0 es la cabecera MZ: "
                "un cargador que no mira este campo salta ahi y falla con un "
                "`ifetch` sobre los bytes 4d 5a, que no se parece a su causa");
            chk(i32.entry_rva != 0,
                "…pero el de 32 SI lo tiene · es el mismo programa compilado "
                "para el otro ancho, y el cargador de x64 entrega al CLR por "
                "el directorio COM sin pasar por codigo nativo, asi que el "
                "`jmp [mscoree!_CorExeMain]` sobra y el enlazador no lo emite");
            free(b32);
        }
    }

    grp("3 · CABECERAS FABRICADAS · un directorio COM no es un ensamblado");
    {
        dave_clr_t c;
        /* `cb` distinto de 72 · el unico campo que puede decir que no. */
        size_t o = dave_pe_rva_to_off(&img, img.clr_rva, 72);
        uint8_t save[72];
        memcpy(save, b + o, 72);

        put32(b, o, 64);
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) != 0,
            "un `cb` de 64 se rechaza · sin esta comprobacion, un directorio "
            "que apunta a basura produce una version y un token perfectamente "
            "plausibles, y eso no falla: da un informe equivocado");
        memcpy(b + o, save, 72);

        /* Metadatos rotos · el COR20 sigue valiendo. */
        put32(b, o + 8, 0x7FFFFFFF);          /* meta_rva fuera de rango */
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "unos metadatos ilegibles NO invalidan el COR20 · un ensamblado "
            "truncado sigue siendo un ensamblado");
        chk(!c.meta_ok, "pero se DICE que no se pudieron leer");
        chk(c.version[0] == 0, "y no se inventa una version");
        memcpy(b + o, save, 72);

        /* Sin firma BSJB. */
        size_t mo = dave_pe_rva_to_off(&img, c.meta_rva ? c.meta_rva : 1, 4);
        (void)mo;
        chk(dave_clr_parse(b, n, 0, r2o, &img, &c) != 0,
            "y sin directorio COM no hay nada que leer");
    }

    free(b);
    printf("dave_clr_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
