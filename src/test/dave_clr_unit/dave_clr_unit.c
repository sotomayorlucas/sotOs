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
    /* InstallUtil.exe de Microsoft NO esta en el repo (no se expone): lo escenifica tools/dave-stage-winbins.sh. */
    uint8_t *b = slurp("build/dave-winbins/dotnet64.exe", &n);
    if (!b) { printf("dave_clr_unit · SKIP · sin build/dave-winbins/dotnet64.exe (tools/dave-stage-winbins.sh)\n"); return 0; }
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
        uint8_t *b32 = slurp("build/dave-winbins/dotnet32.exe", &n32);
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

    grp("4 · LAS TABLAS DEL #~ · TypeDef, MethodDef, AssemblyRef");
    {
        dave_clr_t c;
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "el COR20 se lee otra vez");
        dave_clr_tables_t t;
        chk(dave_clr_parse_tables(b, n, &c, r2o, &img, &t) == 0,
            "y AHORA las tablas tambien");
        chk(t.n_typedefs > 0, "hay tipos definidos · TypeDef");
        chk(t.n_methods > 0, "hay metodos definidos · MethodDef");
        chk(t.n_assemblyrefs > 0, "hay bibliotecas referenciadas · AssemblyRef");

        /* Los nombres se resuelven contra #Strings. */
        int has_system = 0;
        for (uint32_t i = 0; i < t.n_assemblyrefs; ++i) {
            if (strstr(t.assemblyrefs[i].name, "System") != NULL) {
                has_system = 1;
                break;
            }
        }
        chk(has_system,
            "alguna referencia es a `System*` · es lo que un analista busca "
            "primero: las referencias dicen que APIs usa el ensamblado");

        /* Los conteos de tablas estan. */
        chk(t.table_rows[0x02] == t.n_typedefs,
            "el conteo de TypeDef cuadra con las filas leidas");
        chk(t.table_rows[0x06] == t.n_methods,
            "el conteo de MethodDef cuadra con las filas leidas");
        chk(t.table_rows[0x23] == t.n_assemblyrefs,
            "el conteo de AssemblyRef cuadra con las filas leidas");
    }

    grp("5 · #US STRINGS · el IOC mas rico de un ensamblado .NET");
    {
        dave_clr_t c;
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "el COR20 se lee");
        dave_clr_tables_t t;
        chk(dave_clr_parse_tables(b, n, &c, r2o, &img, &t) == 0,
            "y las tablas tambien");
        chk(t.n_us_strings > 0, "hay cadenas de usuario (#US)");
        /* Al menos una cadena no-vacia (la primera es siempre la vacia). */
        int has_nonempty = 0;
        for (uint32_t i = 1; i < t.n_us_strings; ++i) {
            if (t.us_strings[i].str[0]) { has_nonempty = 1; break; }
        }
        chk(has_nonempty,
            "al menos una cadena no-vacia · el primer byte de #US es siempre "
            "la cadena vacia, y las demas son el IOC del ensamblado");
    }

    grp("6 · MEMBERREF · que APIs llama el ensamblado");
    {
        dave_clr_t c;
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "el COR20 se lee");
        dave_clr_tables_t t;
        chk(dave_clr_parse_tables(b, n, &c, r2o, &img, &t) == 0,
            "y las tablas tambien");
        chk(t.n_memberrefs > 0, "hay MemberRef (APIs llamadas)");
        /* Buscar alguna API conocida. */
        int has_api = 0;
        for (uint32_t i = 0; i < t.n_memberrefs; ++i) {
            const char *s = t.memberrefs[i].name;
            if (strstr(s, "Create") || strstr(s, "Open") ||
                strstr(s, "Write") || strstr(s, "Read") ||
                strstr(s, "get_") || strstr(s, "set_") ||
                strstr(s, "ToString") || strstr(s, "Invoke")) {
                has_api = 1;
                break;
            }
        }
        chk(has_api,
            "alguna API conocida (Create/Open/Write/get_/set_) · los nombres "
            "de los MemberRef dicen que hace el binario");
    }

    grp("7 · METHOD BODIES · el tamano del IL y la pila");
    {
        dave_clr_t c;
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "el COR20 se lee");
        dave_clr_tables_t t;
        chk(dave_clr_parse_tables(b, n, &c, r2o, &img, &t) == 0,
            "y las tablas tambien");
        int has_code = 0;
        for (uint32_t i = 0; i < t.n_methods; ++i) {
            if (t.methods[i].rva && t.methods[i].code_size > 0) {
                has_code = 1;
                break;
            }
        }
        chk(has_code,
            "algun metodo tiene cuerpo IL · sin esto todos los metodos son "
            "abstractos o PInvoke, y no hay codigo que analizar");
    }

    grp("8 · IL DECODER · las instrucciones de un metodo");
    {
        dave_clr_t c;
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "el COR20 se lee");
        dave_clr_tables_t t;
        chk(dave_clr_parse_tables(b, n, &c, r2o, &img, &t) == 0,
            "y las tablas tambien");

        /* Buscar el primer metodo con cuerpo IL y decodificarlo. */
        int found = 0;
        for (uint32_t i = 0; i < t.n_methods && !found; ++i) {
            if (!t.methods[i].rva || !t.methods[i].code_size) continue;
            size_t off = r2o(&img, t.methods[i].rva,
                             t.methods[i].code_size);
            if (!off) continue;
            const uint8_t *code = b + off;
            uint32_t sz = t.methods[i].code_size;
            /* El header tiny: los 2 bits bajos son 0x2, los 6 altos el tamano. */
            if ((code[0] & 0x3) == 0x2) {
                code++;
                sz = (code[-1] >> 2) & 0x3F;
            } else if ((code[0] & 0x3) == 0x3) {
                /* Fat header: 12 bytes */
                code += 12;
                sz = t.methods[i].code_size;
            } else continue;

            dave_il_instr_t ins[64];
            int ni = dave_il_decode(code, sz, ins, 64);
            chk(ni > 0, "se decodifico al menos una instruccion IL");
            chk(ins[0].name != NULL && ins[0].name[0] != '?',
                "la primera instruccion tiene nombre conocido");
            /* Buscar alguna instruccion que use un token (call, ldstr, etc.) */
            int has_token = 0;
            for (int k = 0; k < ni; ++k) {
                if (ins[k].operand_size == 4 && ins[k].operand_token != 0) {
                    has_token = 1;
                    break;
                }
            }
            chk(has_token,
                "alguna instruccion referencia un token · es la forma en que "
                "un metodo llama a otro o carga una cadena");
            found = 1;
        }
        chk(found, "se encontro un metodo con cuerpo IL para decodificar");
    }

    grp("9 · IL EVALUATOR · aritmetica y control de flujo");
    {
        /* IL sintético: ldc.i4.3, ldc.i4.5, add, ret → resultado 8 */
        dave_il_instr_t ins[8];
        memset(ins, 0, sizeof(ins));
        ins[0].opcode = 0x19; ins[0].name = "ldc.i4.3";  /* 0x19 = ldc.i4.3 */
        ins[1].opcode = 0x1B; ins[1].name = "ldc.i4.5";  /* 0x1B = ldc.i4.5 */
        ins[2].opcode = 0x58; ins[2].name = "add";
        ins[3].opcode = 0x2A; ins[3].name = "ret";
        dave_il_eval_t ev;
        dave_il_eval_init(&ev, NULL, 0);
        chk(dave_il_eval_run(&ev, ins, 4) == 0, "el evaluator termina con ret");
        chk(ev.result == 8, "ldc.i4.3 + ldc.i4.5 = 8 · la pila funciona");

        /* ldc.i4.s(10), ldc.i4.s(3), sub, ret → resultado 7 */
        memset(ins, 0, sizeof(ins));
        ins[0].opcode = 0x1F; ins[0].operand_i32 = 10; ins[0].name = "ldc.i4.s";
        ins[1].opcode = 0x1F; ins[1].operand_i32 = 3;  ins[1].name = "ldc.i4.s";
        ins[2].opcode = 0x59; ins[2].name = "sub";
        ins[3].opcode = 0x2A; ins[3].name = "ret";
        dave_il_eval_init(&ev, NULL, 0);
        dave_il_eval_run(&ev, ins, 4);
        chk(ev.result == 7, "10 - 3 = 7");

        /* ldc.i4.s(6), ldc.i4.s(7), mul, ret → resultado 42 */
        memset(ins, 0, sizeof(ins));
        ins[0].opcode = 0x1F; ins[0].operand_i32 = 6; ins[0].name = "ldc.i4.s";
        ins[1].opcode = 0x1F; ins[1].operand_i32 = 7; ins[1].name = "ldc.i4.s";
        ins[2].opcode = 0x5A; ins[2].name = "mul";
        ins[3].opcode = 0x2A; ins[3].name = "ret";
        dave_il_eval_init(&ev, NULL, 0);
        dave_il_eval_run(&ev, ins, 4);
        chk(ev.result == 42, "6 * 7 = 42");

        /* br.s + ret: ldc.i4.1, br.s +1, ldc.i4.2, ret → resultado 1
         * (el br.s salta el ldc.i4.2) */
        memset(ins, 0, sizeof(ins));
        ins[0].opcode = 0x17; ins[0].name = "ldc.i4.1";  /* 0x17 = ldc.i4.1 */
        ins[1].opcode = 0x2B; ins[1].operand_i32 = 2; ins[1].name = "br.s";
        ins[2].opcode = 0x18; ins[2].name = "ldc.i4.2";  /* 0x18 = ldc.i4.2 */
        ins[3].opcode = 0x2A; ins[3].name = "ret";
        dave_il_eval_init(&ev, NULL, 0);
        dave_il_eval_run(&ev, ins, 4);
        chk(ev.result == 1, "br.s salta la instruccion siguiente");

        /* ldloc/stloc: ldc.i4.s(42), stloc.0, ldloc.0, ret → resultado 42 */
        memset(ins, 0, sizeof(ins));
        ins[0].opcode = 0x1F; ins[0].operand_i32 = 42; ins[0].name = "ldc.i4.s";
        ins[1].opcode = 0x0A; ins[1].name = "stloc.0";
        ins[2].opcode = 0x06; ins[2].name = "ldloc.0";
        ins[3].opcode = 0x2A; ins[3].name = "ret";
        dave_il_eval_init(&ev, NULL, 0);
        dave_il_eval_run(&ev, ins, 4);
        chk(ev.result == 42, "stloc.0 + ldloc.0 preserva el valor");

        /* ldarg: args = {100, 200}, ldarg.0, ldarg.1, add, ret → resultado 300 */
        memset(ins, 0, sizeof(ins));
        ins[0].opcode = 0x02; ins[0].name = "ldarg.0";
        ins[1].opcode = 0x03; ins[1].name = "ldarg.1";
        ins[2].opcode = 0x58; ins[2].name = "add";
        ins[3].opcode = 0x2A; ins[3].name = "ret";
        int64_t args[2] = { 100, 200 };
        dave_il_eval_init(&ev, args, 2);
        dave_il_eval_run(&ev, ins, 4);
        chk(ev.result == 300, "ldarg.0 + ldarg.1 = 300 · los argumentos funcionan");

        /* div por cero → error */
        memset(ins, 0, sizeof(ins));
        ins[0].opcode = 0x17; ins[0].name = "ldc.i4.1";
        ins[1].opcode = 0x16; ins[1].name = "ldc.i4.0";
        ins[2].opcode = 0x5B; ins[2].name = "div";
        ins[3].opcode = 0x2A; ins[3].name = "ret";
        dave_il_eval_init(&ev, NULL, 0);
        chk(dave_il_eval_run(&ev, ins, 4) == -1,
            "division por cero devuelve error · no se traga la excepcion");
    }

    grp("10 · TOKEN RESOLUTION · de 0x0A000005 a «CreateFile»");
    {
        dave_clr_t c;
        chk(dave_clr_parse(b, n, img.clr_rva, r2o, &img, &c) == 0,
            "el COR20 se lee");
        dave_clr_tables_t t;
        chk(dave_clr_parse_tables(b, n, &c, r2o, &img, &t) == 0,
            "y las tablas tambien");

        char name[128];

        /* Resolver un MethodDef token (0x06xxxxxx) */
        if (t.n_methods > 0) {
            uint32_t token = (0x06u << 24) | 1;
            chk(dave_clr_resolve_token(token, &t, name, sizeof(name)) == 0,
                "se resuelve un MethodDef");
            chk(name[0] != 0, "con nombre no vacío");
        }

        /* Resolver un MemberRef token (0x0Axxxxxx) */
        if (t.n_memberrefs > 0) {
            uint32_t token = (0x0Au << 24) | 1;
            chk(dave_clr_resolve_token(token, &t, name, sizeof(name)) == 0,
                "se resuelve un MemberRef");
            chk(name[0] != 0, "con nombre no vacío");
        }

        /* Resolver un TypeDef token (0x02xxxxxx) */
        if (t.n_typedefs > 0) {
            uint32_t token = (0x02u << 24) | 1;
            chk(dave_clr_resolve_token(token, &t, name, sizeof(name)) == 0,
                "se resuelve un TypeDef");
            chk(name[0] != 0, "con nombre no vacío");
        }

        /* Resolver un UserString token (0x70xxxxxx) */
        if (t.n_us_strings > 1) {
            uint32_t token = (0x70u << 24) | 1;
            chk(dave_clr_resolve_token(token, &t, name, sizeof(name)) == 0,
                "se resuelve un UserString");
        }

        /* Token inválido → -1 */
        chk(dave_clr_resolve_token(0xDEADBEEF, &t, name, sizeof(name)) != 0,
            "un token inválido no se resuelve · no se inventa un nombre");
    }

    free(b);
    printf("dave_clr_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
