/*
 * daVE · el PEB, el TEB y la LISTA DE MODULOS
 *
 * POR QUE ESTA SUITE EXISTE, Y POR QUE TARDO
 *
 * El escritor del PEB no tenia NI UNA prueba.  Y es la estructura que una
 * muestra lee mas: `PEB->BeingDebugged` es el anti-depurador mas comun que
 * hay, y recorrer `PEB->Ldr` es como un binario encuentra `ntdll` sin importar
 * nada.
 *
 * Sin pruebas, `FullDllName` estuvo OCHO BYTES antes de donde va durante toda
 * la vida del modulo.  Lo que caia ahi era `SizeOfImage`: el largo del nombre
 * se escribia encima del tamaño de la imagen, y el puntero al texto donde
 * viven los dos USHORT del `UNICODE_STRING`.
 *
 * Y no lo cazo nadie porque el ARNES copiaba el mismo error: leia el largo en
 * 0x40 y el buffer en 0x48.  Los dos se entendian perfectamente entre ellos, y
 * los dos estaban mal.  Un oraculo que comparta la equivocacion del sistema
 * que mide no mide nada — por eso esta suite compara contra la CUENTA de la
 * cabecera y no contra el codigo que ya estaba.
 *
 * LA CUENTA · `_LDR_DATA_TABLE_ENTRY` de
 * `external/wine-tests/include/winternl.h:3853`:
 *
 *   InLoadOrderLinks           0x00   (16)
 *   InMemoryOrderLinks         0x10   (16)
 *   InInitializationOrderLinks 0x20   (16)
 *   DllBase                    0x30   (8)
 *   EntryPoint                 0x38   (8)
 *   SizeOfImage                0x40   (4 + 4 de relleno)
 *   FullDllName                0x48   (UNICODE_STRING, 16)
 *   BaseDllName                0x58   (UNICODE_STRING, 16)
 */
#include "../../../dave/nt/peb.h"
#include "../../../dave/nt/io.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

#define GBASE 0x100000u
#define GSIZE 0x20000u
static uint8_t gm[GSIZE];
static int g_ok(uint64_t a, size_t n){ return a >= GBASE && a + n <= GBASE + GSIZE; }
static int g_read(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(d, gm + (a-GBASE), n); return 0; }
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(gm + (a-GBASE), s, n); return 0; }

static dave_io_ctx_t C;
static uint16_t g16(uint64_t at){ uint16_t v; memcpy(&v, gm + (at-GBASE), 2); return v; }
static uint32_t g32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }
static uint64_t g64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }

#define PEBB  ((uint64_t)GBASE + 0x1000)
#define TEBB  ((uint64_t)GBASE + 0x3000)
#define LDRB  ((uint64_t)GBASE + 0x6000)

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("dave_peb_unit\n");
    memset(gm, 0xEE, sizeof(gm));
    memset(&C, 0, sizeof(C));
    C.mem.read = g_read; C.mem.write = g_write;
    C.image_name = "muestra.exe";
    C.n_processors = 8;   /* lo que la politica le pasa a la caja (dave_box.c) · sin esto el PEB escribe 1 */

    dave_peb_t P;
    memset(&P, 0, sizeof(P));
    P.peb_base = PEBB; P.teb_base = TEBB; P.ldr_base = LDRB;
    P.image_base = 0x140000000ull; P.ntdll_base = 0x180000000ull;
    P.image_size = 0x9000; P.ntdll_size = 0x2A000;
    P.pid = 0x40; P.tid = 0x44;
    P.stack_base = 0x200000; P.stack_limit = 0x1F0000;
    P.being_debugged = 0;

    grp("1 · se escribe · y el PEB apunta a su LDR");
    {
        chk(dave_peb_write(&C, &P) == DAVE_STATUS_SUCCESS, "el PEB se escribe");
        chk(g64(PEBB + DAVE_PEB_LDR_OFF) == LDRB,
            "`PEB->Ldr` apunta al PEB_LDR_DATA");
        chk(gm[PEBB + DAVE_PEB_BEING_DEBUGGED_OFF - GBASE] == 0,
            "`BeingDebugged` es la VERDAD · daVE no es un depurador de NT, y "
            "la mentira la pone la politica");
        chk(g64(TEBB + DAVE_TEB_PEB_OFF) == PEBB,
            "y `TEB->ProcessEnvironmentBlock` lleva al PEB · `gs:[0x60]`");
    }

    grp("2 · LA LISTA DE MODULOS · dos entradas, y una circular");
    {
        uint64_t head = LDRB + DAVE_LDR_MODULE_LIST_OFF;
        uint64_t l0 = g64(head), l1 = g64(head + 8);
        chk(l0 != 0 && l1 != 0 && l0 != l1, "la lista tiene dos entradas");
        /* CIRCULAR · quien la recorre para cuando vuelve a la cabeza.  Con un
         * NULL al final, un recorrido escrito como el de Windows no para: lee
         * la direccion cero. */
        chk(g64(l0) == l1, "la primera apunta a la segunda");
        chk(g64(l1) == head, "y la segunda CIERRA en la cabeza");

        uint64_t e0 = l0 - DAVE_LDRE_LINKS_OFF;
        uint64_t e1 = l1 - DAVE_LDRE_LINKS_OFF;
        chk(g64(e0 + DAVE_LDRE_DLLBASE_OFF) == P.image_base,
            "la primera es la IMAGEN");
        chk(g64(e1 + DAVE_LDRE_DLLBASE_OFF) == P.ntdll_base,
            "y la segunda es ntdll");

        /* ── LOS OFFSETS · la cuenta esta en la cabecera de este archivo ──*/
        chk(DAVE_LDRE_FULLNAME_OFF == 0x48,
            "`FullDllName` esta en 0x48 · estuvo en 0x40 toda la vida del "
            "modulo, o sea OCHO BYTES antes, encima de `SizeOfImage`");
        chk(DAVE_LDRE_BASENAME_OFF == 0x58, "`BaseDllName` en 0x58");
        chk(DAVE_LDRE_SIZEOFIMAGE_OFF == 0x40, "`SizeOfImage` en 0x40");

        chk(g32(e0 + DAVE_LDRE_SIZEOFIMAGE_OFF) == P.image_size,
            "`SizeOfImage` de la imagen sale · un cero ahi hace que quien "
            "recorra la lista crea que el modulo mide nada");
        chk(g32(e1 + DAVE_LDRE_SIZEOFIMAGE_OFF) == P.ntdll_size,
            "y el de ntdll tambien");
    }

    grp("3 · `BaseDllName` · EL CAMPO CON EL QUE UNA MUESTRA COMPARA");
    {
        uint64_t e1 = g64(LDRB + DAVE_LDR_MODULE_LIST_OFF + 8) - DAVE_LDRE_LINKS_OFF;

        uint16_t flen = g16(e1 + DAVE_LDRE_FULLNAME_OFF);
        uint64_t fbuf = g64(e1 + DAVE_LDRE_FULLNAME_OFF + 8);
        uint16_t blen = g16(e1 + DAVE_LDRE_BASENAME_OFF);
        uint64_t bbuf = g64(e1 + DAVE_LDRE_BASENAME_OFF + 8);

        chk(fbuf != 0 && flen > 0, "`FullDllName` tiene texto");
        chk(bbuf != 0 && blen > 0,
            "y `BaseDllName` TAMBIEN · quedaba en cero, asi que ninguna "
            "muestra real encontraba un modulo: se compara contra el corto");

        /* El de ntdll · ruta completa y nombre corto. */
        char full[128], base[128];
        unsigned i = 0;
        for (; i < flen / 2 && i < 127; ++i) full[i] = (char)g16(fbuf + i * 2);
        full[i] = 0;
        for (i = 0; i < blen / 2 && i < 127; ++i) base[i] = (char)g16(bbuf + i * 2);
        base[i] = 0;
        chk(strstr(full, "\\") != NULL && strstr(full, "ntdll.dll") != NULL,
            "`FullDllName` es una RUTA · no el nombre a secas");
        chk(strcmp(base, "ntdll.dll") == 0,
            "y `BaseDllName` es solo el nombre");

        /* Y SU BUFFER APUNTA DENTRO DEL OTRO · es lo que hace Windows, y lo
         * que evita tener el nombre guardado dos veces.  Con dos copias,
         * renombrar una dejaria la otra y el modulo se llamaria distinto
         * segun por donde se mire. */
        chk(bbuf > fbuf && bbuf < fbuf + flen,
            "`BaseDllName.Buffer` apunta DENTRO de `FullDllName.Buffer` · "
            "no es una segunda copia");
        chk(bbuf + blen == fbuf + flen,
            "…y al ULTIMO componente · los dos terminan en el mismo sitio");

        /* Y el largo va en BYTES, no en caracteres · el mismo error que ya se
         * pago en los objetos con nombre. */
        chk(blen == (uint16_t)(strlen(base) * 2),
            "`Length` en BYTES, no en caracteres");
    }

    grp("4 · LA IMAGEN SE LLAMA IGUAL QUE EN LAS Nt*");
    {
        uint64_t e0 = g64(LDRB + DAVE_LDR_MODULE_LIST_OFF) - DAVE_LDRE_LINKS_OFF;
        uint16_t flen = g16(e0 + DAVE_LDRE_FULLNAME_OFF);
        uint64_t fbuf = g64(e0 + DAVE_LDRE_FULLNAME_OFF + 8);
        char full[128]; unsigned i = 0;
        for (; i < flen / 2 && i < 127; ++i) full[i] = (char)g16(fbuf + i * 2);
        full[i] = 0;
        /* Decia `C:\daVE\image.exe` · una TERCERA forma de escribir la ruta
         * de la propia imagen, distinta de las que contestan
         * `ProcessImageFileName` y `ProcessImageFileNameWin32`.  Un analista
         * que cruce el PEB con `QueryFullProcessImageName` veria DOS
         * programas. */
        chk(strstr(full, "muestra.exe") != NULL,
            "la imagen lleva SU nombre, el que dice el contexto");
        chk(strstr(full, DAVE_NT_WIN32_PREFIX) == full,
            "y el MISMO prefijo que `ProcessImageFileNameWin32` · tres formas "
            "de escribir la ruta de la propia imagen son tres programas para "
            "quien las cruce");
    }

    grp("5 · `ProcessParameters` · ESTABA EN CERO, Y ES POR DONDE ARRANCA UNA CRT");
    {
        #define PARB ((uint64_t)GBASE + 0x8000)
        P.params_base = PARB;
        chk(dave_peb_write(&C, &P) == DAVE_STATUS_SUCCESS, "se reescribe");
        chk(g64(PEBB + DAVE_PEB_PROCESS_PARAMS_OFF) == PARB,
            "`PEB->ProcessParameters` ya no es un nulo");
        chk((g32(PARB + DAVE_RUPP_FLAGS_OFF) & DAVE_RUPP_FLAG_NORMALIZED) != 0,
            "y dice NORMALIZED · sin eso, los punteros se leen como "
            "desplazamientos y quien los siga se va a cualquier lado");

        /* El camino de la imagen · el mismo que informan las Nt*. */
        uint64_t ip = g64(PARB + DAVE_RUPP_IMAGEPATH_OFF + 8);
        uint16_t il = g16(PARB + DAVE_RUPP_IMAGEPATH_OFF);
        char tmp[128]; size_t n = il / 2;
        if (n > sizeof(tmp) - 1) n = sizeof(tmp) - 1;
        for (size_t i = 0; i < n; ++i) tmp[i] = (char)g16(ip + i * 2);
        tmp[n] = 0;
        chk(strcmp(tmp, DAVE_NT_WIN32_PREFIX "muestra.exe") == 0,
            "`ImagePathName` es la MISMA ruta que da `NtQueryInformationProcess`");

        /* `Length` NO cuenta el terminador · y el terminador ESTA. */
        chk(g16(ip + il) == 0, "la cadena esta terminada en cero");
        chk(g16(PARB + DAVE_RUPP_IMAGEPATH_OFF + 2) == il + 2,
            "`MaximumLength` = `Length` + el cero");

        /* La linea de comandos lleva el camino ENTRECOMILLADO. */
        uint64_t cp = g64(PARB + DAVE_RUPP_CMDLINE_OFF + 8);
        chk(g16(cp) == (uint16_t)'"',
            "`CommandLine` arranca con comillas · un argv[0] sin ellas se "
            "parte en el primer espacio del camino");

        /* EL ENTORNO · la ristra y su cero de mas. */
        uint64_t env = g64(PARB + DAVE_RUPP_ENVIRONMENT_OFF);
        chk(env > PARB && env < PARB + 0x2000, "hay bloque de entorno");
        uint64_t esz = g64(PARB + DAVE_RUPP_ENVSIZE_OFF);
        chk(esz > 0, "y su tamanio esta informado");
        chk(g16(env + esz - 2) == 0 && g16(env + esz - 4) == 0,
            "termina en DOS ceros · sin el de mas, quien lo recorra sigue "
            "leyendo lo que haya detras y lo toma por otra variable");

        /* Y las variables que una muestra mira para decidir si huir. */
        int vio_sysroot = 0, vio_cpus = 0;
        for (uint64_t a = env; a < env + esz; ) {
            char v[160]; size_t k = 0;
            while (k < sizeof(v) - 1) {
                uint16_t w = g16(a + k * 2);
                if (!w) break;
                v[k++] = (char)w;
            }
            v[k] = 0;
            if (!k) break;
            if (strcmp(v, "SystemRoot=C:\\windows") == 0) vio_sysroot = 1;
            if (strcmp(v, "NUMBER_OF_PROCESSORS=8") == 0) vio_cpus = 1;
            a += (k + 1) * 2;
        }
        chk(vio_sysroot,
            "`SystemRoot` dice lo MISMO que `GetSystemDirectoryW` del arnes · "
            "el volumen escrito en dos sitios es como empiezan a discrepar");
        chk(vio_cpus,
            "y `NUMBER_OF_PROCESSORS` no es 1 · un uno ahi es la huella que "
            "hace que una muestra se vaya sin ejecutar nada");
    }

    printf("dave_peb_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
