/*
 * daVE · el ntdll sintetizado, leido POR EL PROPIO LECTOR DE daVE.
 *
 * La propiedad central de este test es que el modulo NO se comprueba con una
 * copia de la aritmetica que lo construyo: se comprueba PARSEANDOLO con
 * `dave_pe_parse` + `dave_pe_exports_foreach`, que es el mismo camino que van
 * a recorrer `GetProcAddress` y una muestra que camina la tabla a mano.
 *
 * Si el constructor y el lector se equivocaran igual, el test pasaria — pero
 * el lector ya esta probado aparte contra PEs REALES (hello.exe, y los 18
 * binarios de la suite de Wine), asi que no es una comprobacion circular: es
 * el constructor medido contra un lector con su propia evidencia.
 *
 * Y el numero de syscall de cada stub se compara contra la tabla extraida del
 * ntdll REAL.  Eso ata tres cosas que cada una tenia escrita por su lado: la
 * tabla Nt* de daVE, los numeros del build, y el codigo que se le presenta a
 * la caja.
 */
#include "../../../dave/nt/module.h"
#include "oracle_resolved.h"
#include "../../../dave/nt/native/ntdll_native_blob.h"
#include "../../../dave/pe/pe.h"
#include "../../../dave/nt_table.h"
#include "../../../dave/nt_syscalls.h"
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

#define BUILD 26100
#define BASE  0x7FFE10000000ull

static uint8_t MOD[DAVE_MODULE_MIN_SIZE];
static dave_module_info_t INFO;

/* Lo que ve el lector · un espejo de la tabla de exportaciones. */
#define MAXE 2048  /* ntdll exporta ~790 (K1: un stub por cada syscall del build + lo que piden las DLL) · el tope estaba en 256, despues 512, y
                     * el recorrido se cortaba EN SILENCIO: el grupo contaba 101
                     * nativas donde hay 130, y la asercion culpaba al
                     * constructor. */
static struct { char name[64]; uint16_t ord; uint32_t rva; } E[MAXE];
static int EN;
static int g_espejo_lleno;   /* si se llena, el grupo FALLA en voz alta en vez de cortar en silencio */
static int prev_cmp_ok = 1;
static char prev_name[64];

static int visit(void *u, const char *name, uint16_t ord, uint32_t rva)
{
    (void)u;
    if (EN >= MAXE) { static int dicho; if (!dicho++) printf("  FALLA · el espejo de exportaciones se lleno (MAXE=%d) · subirlo\n", MAXE); g_espejo_lleno = 1; return 0; }
    snprintf(E[EN].name, sizeof(E[EN].name), "%s", name);
    E[EN].ord = ord; E[EN].rva = rva;
    if (EN && strcmp(prev_name, name) >= 0) prev_cmp_ok = 0;
    snprintf(prev_name, sizeof(prev_name), "%s", name);
    EN++;
    return 0;
}

/* GetProcAddress, tal como lo hace Windows: busqueda por nombre sobre
 * AddressOfNames, y el indice se usa contra AddressOfNameOrdinals. */
static uint32_t getproc(const char *want)
{
    for (int i = 0; i < EN; ++i)
        if (strcmp(E[i].name, want) == 0) return E[i].rva;
    return 0;
}

int main(void)
{
    printf("dave_module_unit\n");

    grp("1 · se sintetiza, y el LECTOR DE daVE lo parsea");
    {
        int rc = dave_module_build_ntdll(MOD, sizeof(MOD), BASE, BUILD, &INFO);
        chk(rc == 0, "construye");
        printf("      ntdll sintetizado · %u exportaciones (%u stubs + %u nativas) · "
               "%u sin syscall · %u bytes\n",
               INFO.n_exported, INFO.n_stubs, INFO.n_native,
               INFO.n_no_syscall, INFO.size);

        dave_pe_image_t img;
        int pr = dave_pe_parse(MOD, sizeof(MOD), &img);
        chk(pr == DAVE_PE_OK, "y el parser de daVE lo acepta");
        if (pr != DAVE_PE_OK) { printf("      (%s)\n", dave_pe_strerror(pr)); return 1; }
        chk(img.is_dll, "es una DLL");
        chk(img.image_base == BASE, "con la ImageBase pedida");
        chk(img.export_rva != 0 && img.export_size != 0,
            "y con directorio de exportaciones");
        chk(img.entry_rva == 0,
            "sin entry point · un ntdll sintetico no tiene DllMain, y una "
            "direccion falsa seria invitar al cargador a saltar a ella");

        EN = 0; prev_cmp_ok = 1;
        int n = dave_pe_exports_foreach(MOD, sizeof(MOD), &img, visit, NULL);
        chk(!g_espejo_lleno, "el espejo vio TODAS las exportaciones (no se corto en silencio)");
        chk(n > 0, "las exportaciones se recorren");
        chk((uint32_t)n == INFO.n_exported,
            "y son EXACTAMENTE las que el constructor dijo haber puesto");
    }

    grp("2 · CADA stub lleva el numero del ntdll REAL");
    {
        int bad = 0, stubs = 0, native = 0, alias = 0;
        /* El RVA del stub de «no implementada» · se busca por su nombre, que
         * es el unico que ningun ntdll real exporta. */
        uint32_t nirva = 0;
        for (int i = 0; i < EN; ++i)
            if (!strcmp(E[i].name, "DaveNotImplemented")) { nirva = E[i].rva; break; }
        for (int i = 0; i < EN; ++i) {
            long s = dave_module_stub_sysno(MOD, sizeof(MOD), E[i].rva);
            /* Un ALIAS cae en el RVA de un stub, asi que PARSEA como stub —
             * pero no es uno mas: es el mismo.  Contarlo aparte, y contra la
             * lista que lleva module.c y no una copia de aqui. */
            const char *of = dave_module_alias_of(E[i].name);
            if (of) {
                if (s < 0) bad++;                      /* apunta a codigo que no es el stub */
                else {
                    const char *real = dave_nt_raw_syscall_name(BUILD, (uint32_t)s);
                    if (!real || strcmp(real, of) != 0) bad++;   /* apunta a OTRA syscall */
                }
                alias++; native++;
                continue;
            }
            if (s < 0) {
                /* No es un stub · tiene que ser una de las nativas, y NO una
                 * Nt* que se quedo sin numero por el camino. */
                /* Las nativas son las que NO son syscalls: las Rtl* y el stub
                 * de «no implementada», que es la unica exportacion que no
                 * corresponde a ninguna funcion de Windows — y lleva un nombre
                 * que ningun ntdll real exporta, justo para que se note. */
                /* Las nativas son las que NO son syscalls: las Rtl*, las
                 * Ldr*, las DbgUi*, y el stub de «no implementada» — que es la
                 * unica exportacion sin contraparte en Windows, con un nombre
                 * que ningun ntdll real usa justo para que se note. */
                /* `Ki*` son las entradas por las que el NUCLEO llama al
                 * proceso —KiUserExceptionDispatcher es la de las
                 * excepciones— y no funciones que el programa invoque.  El
                 * clasificador no las conocia y las conto como «Nt* que se
                 * quedo sin numero», que es un fallo bien puesto sobre una
                 * premisa incompleta. */
                /* Y UNA `Nt*` PUEDE NO SER UNA SYSCALL · `NtQuerySystemTime`
                 * lo es en la tabla de daVE y NO en Windows: ahi es un `jmp` a
                 * codigo de usuario que lee KUSER_SHARED_DATA, asi que no
                 * tiene numero en el build 26100.  ntdll la exporta igual, y
                 * el oraculo la resuelve por nombre.
                 *
                 * La regla no se escribe como «menos esta»: se comprueba que
                 * resuelva AL MISMO RVA que `DaveNotImplemented`.  Eso es lo
                 * que de verdad se exige —una `Nt*` sin syscall tiene que caer
                 * en el stub que dice que no— y se mantiene sola cuando se
                 * agregue la siguiente. */
                int es_notimpl = (nirva != 0 && E[i].rva == nirva);
                /* …O ESTAR IMPLEMENTADA EN USUARIO.
                 *
                 * `NtQuerySystemTime` y `NtGetTickCount` no caen en el stub:
                 * son CODIGO que lee `KUSER_SHARED_DATA`, igual que en
                 * Windows.  La regla de arriba («sin syscall → al stub») valia
                 * mientras la pagina no existia; ahora hay una tercera
                 * respuesta legitima, y se nombra en vez de ensancharse a
                 * «cualquier cosa vale».
                 *
                 * Lo que se sigue exigiendo es que NO tengan numero de
                 * syscall: eso es lo que moveria el gancho de TIEMPO al
                 * nucleo, por un camino que Windows resuelve en usuario. */
                int es_usermode = (strcmp(E[i].name, "NtQuerySystemTime") == 0 ||
                                   strcmp(E[i].name, "NtGetTickCount") == 0);
                /* Y ntdll EXPORTA UN RUNTIME DE C · `atoi`, `qsort`,
                 * `sscanf`, `_snprintf`, los `is*`…  No empiezan por ningun
                 * prefijo de NT porque no son de NT: son CRT, y el nucleo en
                 * modo usuario las necesita antes de que ninguna otra DLL
                 * este cargada.
                 *
                 * La regla se escribe al REVES de como estaba, y asi dice lo
                 * que de verdad se exige: lo que se llama `Nt*` o `Zw*` TIENE
                 * que ser una syscall con su numero, y todo lo demas es
                 * codigo.  La lista de prefijos permitidos crecia una entrada
                 * por familia nueva; esta no crece. */
                int parece_syscall = (strncmp(E[i].name, "Nt", 2) == 0 ||
                                      strncmp(E[i].name, "Zw", 2) == 0);
                if (parece_syscall && !es_notimpl && !es_usermode) bad++;
                native++;
                continue;
            }
            const char *real = dave_nt_raw_syscall_name(BUILD, (uint32_t)s);
            if (!real || strcmp(real, E[i].name) != 0) bad++;
            stubs++;
        }
        chk(bad == 0, "ningun stub tiene un numero que no le corresponde");
        chk((uint32_t)stubs == INFO.n_stubs, "los stubs son los que el constructor dijo");
        chk((uint32_t)native == INFO.n_native, "y las nativas tambien");
        chk(alias >= 1, "y hay al menos un alias · si la lista se vaciara sin "
            "querer, este grupo pasaria igual y nadie se enteraria");
        printf("      %d stubs verificados contra la tabla del build %d · %d nativas "
               "(%d de ellas alias)\n", stubs, BUILD, native, alias);
    }

    grp("3 · GetProcAddress encuentra lo que tiene que encontrar");
    {
        uint32_t r = getproc("NtWriteFile");
        chk(r != 0, "NtWriteFile se resuelve");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD), r) == 8,
            "y su stub lleva el 8 · el numero de NtWriteFile en el build 26100");
        r = getproc("NtTerminateProcess");
        chk(r != 0 && dave_module_stub_sysno(MOD, sizeof(MOD), r) == 44,
            "NtTerminateProcess lleva el 44");
        chk(getproc("NtNoExisteEstaFuncion") == 0,
            "y una funcion inventada NO se resuelve");
    }

    grp("4 · los nombres van ORDENADOS · hay quien hace busqueda binaria");
    {
        chk(prev_cmp_ok,
            "AddressOfNames sale en orden alfabetico estricto · sin ordenar "
            "funciona con quien recorre linealmente y falla con quien no, "
            "que es la peor clase de fallo");
    }

    grp("4b · los ORDINALES empiezan en 1, como en todo ntdll real");
    {
        /* GetProcAddress tambien se llama POR ORDINAL (MAKEINTRESOURCE).  Si
         * `Base` no es 1, cada busqueda por ordinal devuelve la funcion de al
         * lado · no falla: ejecuta otra cosa. */
        chk(EN > 0 && E[0].ord == 1, "el primer nombre tiene el ordinal 1");
        int consec = 1;
        for (int i = 1; i < EN; ++i) if (E[i].ord != E[i-1].ord + 1) consec = 0;
        chk(consec, "y van consecutivos");
    }

    grp("5 · lo que NO se exporta, y por que · el hallazgo F1");
    {
        /* ESTE GRUPO AFIRMABA LO CONTRARIO, Y ERA UN ERROR.
         *
         * Decia que `NtGetTickCount` y `NtQuerySystemTime` NO se exportan.  La
         * premisa era correcta —en x64 no son syscalls, son `jmp` a codigo de
         * usuario que lee KUSER_SHARED_DATA— pero la conclusion no: ntdll las
         * exporta IGUAL, y lo que no tienen es numero de syscall.
         *
         * Lo encontro el oraculo de la peor manera: `GetProcAddress` devolvia
         * NULL y la llamada saltaba a la direccion 0.  Y no exportarlas es
         * ademas un TELL — cualquier packer resuelve `NtGetTickCount` y en
         * Windows le sale un puntero.
         *
         * Lo que SI hay que exigir es que no sean stubs de syscall: caen en el
         * stub de «no implementada», igual que cualquier otra que daVE
         * declara y no modela. */
        uint32_t ni = getproc("DaveNotImplemented");
        chk(ni != 0, "el stub de «no implementada» se exporta");
        /* YA NO CAEN EN EL STUB · se implementaron de verdad, leyendo
         * `KUSER_SHARED_DATA` como hace ntdll en x64.  La asercion decia «cae
         * en el stub» y era correcta mientras la pagina no existia; ahora
         * existe, y exigirlo seria pedir que la funcion siga sin hacer nada.
         *
         * Lo que se sigue exigiendo es lo de siempre: que NO sean stubs de
         * SYSCALL.  Contestar por el nucleo un camino que Windows resuelve en
         * usuario mueve el gancho de TIEMPO de sitio, y esa diferencia se ve
         * restando `NtQuerySystemTime` de la pagina. */
        chk(getproc("NtGetTickCount") != 0 && getproc("NtGetTickCount") != ni,
            "NtGetTickCount se exporta Y esta implementada · no exportarla "
            "seria un tell, y darle un numero de syscall seria contestar por "
            "un camino que Windows no usa");
        chk(getproc("NtQuerySystemTime") != 0 &&
            getproc("NtQuerySystemTime") != ni, "NtQuerySystemTime igual");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD), ni) < 0,
            "y ese stub NO es un stub de syscall · si lo fuera, un hook de "
            "TIMING se aplicaria aqui y no en la pagina, que es donde Windows "
            "lo tiene y donde una muestra lo va a mirar");
        chk(INFO.n_win32k >= 8,
            "las de WIN32K no estan en este modulo · viven en win32u.dll, y "
            "que falten aqui es correcto, no un hueco");
        chk(INFO.n_no_syscall == 2,
            "y las dos quedan CONTADAS · en x64 no son syscalls, son `jmp` a "
            "codigo de usuario que lee KUSER_SHARED_DATA (docs/dave-findings.md F1)");
        {
            size_t cov[4];
            dave_nt_coverage(cov);
            size_t ntab = cov[0] + cov[1] + cov[2] + cov[3];
            { const dave_syscall_build_t *bb = dave_syscalls_for_build(BUILD);
              chk(bb && INFO.n_stubs == bb->n, "K1 · un stub por CADA syscall del build · kernelbase las importa por nombre"); }
            chk(INFO.n_stubs - INFO.n_unmodeled + INFO.n_no_syscall + INFO.n_win32k == ntab,
                "stubs + excluidas + win32k = la tabla Nt* entera · ninguna "
                "se pierde "
                "por el camino sin que nadie lo sepa");
        }
    }

    grp("5b · las que NO son syscalls se exportan como CODIGO");
    {
        uint32_t r = getproc("RtlInitUnicodeString");
        chk(r != 0, "RtlInitUnicodeString se exporta");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD), r) < 0,
            "y NO es un stub de syscall · exportarla como tal inventaria una "
            "diferencia que un binario puede medir comparando el codigo");
        /* Esta asercion comparaba el PRIMER BYTE con `xor eax,eax`, porque
         * yo habia escrito esa funcion a mano.  Ahora se COMPILA, y el byte
         * cambio — como tenia que cambiar.
         *
         * Comprobar bytes concretos de codigo generado es justo el defecto
         * que este archivo se cansa de señalar en otros sitios: mide el
         * volcado y no el comportamiento, y se rompe cuando algo mejora.  Lo
         * que si se puede afirmar sin atarse a la forma es DONDE vive: dentro
         * del blob compilado, no en el area de stubs.  Y ejecutarla es el
         * grupo 5b2. */
        chk(r >= DAVE_MODULE_NATIVE_RVA,
            "y vive en el blob COMPILADO, no entre los stubs");
        chk(INFO.n_native >= 2, "hay nativas · RtlInitUnicodeString y el stub");
        chk(INFO.n_stubs + INFO.n_native == INFO.n_exported,
            "stubs + nativas = todas · ninguna exportacion sin clasificar");
        /* Las que existen en Windows pero daVE no implementa comparten el
         * MISMO stub · exportarlas es mas fiel que devolver NULL, porque en
         * Windows GetProcAddress las encuentra. */
        /* RtlNtStatusToDosError ESTABA aqui y se GRADUO: ahora se compila.
           Que esta asercion se rompiera al graduarla es lo correcto — mide
           quien esta en la lista, no un nombre cualquiera. */
        /* LdrProcessRelocationBlock tambien se graduo (rtl.c la mide), y DbgUiGet/SetThreadDebugObject (lote 11): el ejemplo es
           otra de la lista. */
        uint32_t a = getproc("RtlInitializeResource");
        uint32_t bq = getproc("RtlDeleteResource");
        chk(a != 0 && bq != 0, "las no-implementadas se exportan igual");
        chk(a == bq && a == dave_module_notimpl_rva(),
            "y todas apuntan al mismo stub · comparten respuesta");
        uint32_t ni = getproc("DaveNotImplemented");
        chk(ni != 0 && ni == dave_module_notimpl_rva(),
            "el stub de «no implementada» se exporta y el cargador lo encuentra");
        chk(ni != 0 && MOD[ni] == 0xB8 && MOD[ni + 4] == 0xC0 && MOD[ni + 5] == 0xC3,
            "y devuelve STATUS_NOT_IMPLEMENTED · `mov eax,0xC0000002 · ret`");
    }

    grp("5b2 · RtlImageNtHeader · y se EJECUTA, no se mira");
    {
        uint32_t r = getproc("RtlImageNtHeader");
        if (!r) { chk(0, "RtlImageNtHeader no aparece · no se ejecuta nada (saltar a MOD+0 es saltar a la cabecera MZ)"); goto sin_ejecutar; }
        chk(r != 0, "se exporta");
        chk(r != dave_module_notimpl_rva(),
            "y NO es el stub de «no implementada» · ahi devolvia 0xC0000002, "
            "el test lo tomaba por un puntero y leia en 0xC000004A");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD), r) < 0,
            "no es un stub de syscall · se ejecuta en usuario");

        /* MIRAR LOS BYTES NO ALCANZA.  Un test que compara el volcado con la
         * constante de al lado pasa con el mismo error en los dos sitios.
         * Asi que se EJECUTA: el codigo es posicion-independiente, usa la ABI
         * de Windows solo en rcx —que en SysV es el primer argumento entero
         * tambien contando desde rdi… no: rcx es el CUARTO— asi que se llama
         * con un trampolin de tres bytes que mueve rdi a rcx.
         *
         * El detalle importa: este codigo es ms_abi y el test es SysV.  Sin
         * el trampolin leeria el argumento del registro equivocado y el test
         * mediria otra cosa. */
        static uint8_t tramp[16];
        memcpy(tramp, "\x48\x89\xF9", 3);              /* mov rcx,rdi */
        tramp[3] = 0xE9;                                 /* jmp rel32   */

        long pg = sysconf(_SC_PAGESIZE);
        uintptr_t a0 = (uintptr_t)MOD & ~(uintptr_t)(pg - 1);
        uintptr_t a1 = ((uintptr_t)MOD + sizeof(MOD) + pg - 1) & ~(uintptr_t)(pg - 1);
        uintptr_t t0 = (uintptr_t)tramp & ~(uintptr_t)(pg - 1);
        int okx = mprotect((void *)a0, a1 - a0, PROT_READ | PROT_WRITE | PROT_EXEC) == 0
               && mprotect((void *)t0, pg, PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
        chk(okx, "el buffer se pudo hacer ejecutable para la prueba");
        { int32_t rel = (int32_t)((intptr_t)(MOD + r) - (intptr_t)(tramp + 8));
          memcpy(tramp + 4, &rel, 4); }

        typedef void *(*rtl_inh_t)(void *);
        rtl_inh_t f = (rtl_inh_t)(void *)tramp;

        chk(f(0) == 0, "NULL devuelve NULL");

        /* Un modulo de mentira, armado aqui: «MZ», e_lfanew, «PE\0\0». */
        static uint8_t fake[256];
        memset(fake, 0, sizeof(fake));
        fake[0] = 'M'; fake[1] = 'Z';
        { uint32_t lf = 0x80; memcpy(fake + 0x3C, &lf, 4); }
        memcpy(fake + 0x80, "PE\0\0", 4);
        chk(f(fake) == fake + 0x80, "devuelve base + e_lfanew");

        fake[1] = 'X';
        chk(f(fake) == 0, "sin la firma MZ, NULL");
        fake[1] = 'Z';
        fake[0x80] = 'Q';
        chk(f(fake) == 0, "sin la firma PE, NULL · comprobar solo MZ dejaria "
            "pasar cualquier cosa con dos bytes al principio");
        fake[0x80] = 'P';

        /* Y LA COMPILADA TAMBIEN SE EJECUTA · es la misma prueba, sobre el
         * codigo que ya no escribo yo.  Que venga de un compilador no la hace
         * correcta: la ABI tiene que ser ms_abi (el argumento en rcx/rdx) y
         * `Length` tiene que ir en BYTES. */
        {
            uint32_t ru = getproc("RtlInitUnicodeString");
            chk(ru >= DAVE_MODULE_NATIVE_RVA, "RtlInitUnicodeString compilada");
            /* Trampolin de dos argumentos · rdi→rcx, rsi→rdx. */
            static uint8_t tr2[24];
            memcpy(tr2, "\x48\x89\xF9\x48\x89\xF2", 6);   /* mov rcx,rdi · mov rdx,rsi */
            tr2[6] = 0xE9;
            uintptr_t t2 = (uintptr_t)tr2 & ~(uintptr_t)(pg - 1);
            mprotect((void *)t2, pg, PROT_READ | PROT_WRITE | PROT_EXEC);
            { int32_t rl = (int32_t)((intptr_t)(MOD + ru) - (intptr_t)(tr2 + 11));
              memcpy(tr2 + 7, &rl, 4); }

            struct { uint16_t len, max; uint16_t *buf; } us;
            static uint16_t w[] = { 'd','a','V','E',0 };
            typedef void (*init_t)(void *, const uint16_t *);
            ((init_t)(void *)tr2)(&us, w);
            chk(us.len == 8,
                "Length en BYTES y sin el NUL · 4 caracteres son 8, y "
                "confundirlo da un nombre que «casi» coincide");
            chk(us.max == 10, "MaximumLength incluye el NUL");
            chk(us.buf == w, "y Buffer APUNTA, no copia · esa es la "
                "diferencia con RtlCreateUnicodeString");
        }

        /* e_lfanew NEGATIVO · es un LONG con signo, y ampliarlo a cero
         * funciona para todo PE sensato.  Deja de funcionar exactamente en la
         * muestra que uno queria analizar. */
        { int32_t lf = -0x40; memcpy(fake + 0x3C, &lf, 4); }
        chk(f(fake) == 0 || f(fake) == fake - 0x40,
            "con e_lfanew negativo se aplica el SIGNO · una ampliacion a cero "
            "daria base+0xFFFFFFC0, que son 4 GiB mas arriba");
    }

    sin_ejecutar:;
    grp("5c · ALIAS · dos nombres, UNA direccion");
    {
        /* En el ntdll real de este disco (10.0.26100) las dos exportaciones
         * comparten RVA 0x161470.  No es un detalle interno: un binario que
         * compare los dos GetProcAddress ve el mismo puntero, y el oraculo lo
         * comprueba — info.c recorre las 256 clases llamando a las dos y
         * exigiendo la MISMA respuesta. */
        uint32_t q = getproc("NtQuerySystemInformation");
        uint32_t g = getproc("RtlGetNativeSystemInformation");
        chk(q != 0 && g != 0, "las dos se exportan");
        chk(q == g, "y son LA MISMA direccion · como en Windows");
        /* Con teeth: que coincidan no basta si coinciden en el stub de «no
         * implementada».  Tiene que ser el syscall de verdad. */
        chk(g != dave_module_notimpl_rva(),
            "y NO es el stub de «no implementada» · coincidir ahi seria "
            "coincidir en no contestar");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD), g) ==
            dave_module_stub_sysno(MOD, sizeof(MOD), q),
            "mismo numero de syscall · es el mismo codigo, no una copia");
    }

    grp("5d · el blob COMPILADO esta donde el enlazador lo puso");
    {
        /* DOS SITIOS SABEN ESTA DIRECCION: dave/nt/module.h la declara y
         * tools/dave-build-native.sh ENLAZA ahi.  Es el defecto que este
         * arbol persigue —dos registros del mismo hecho— y aqui no se puede
         * evitar, porque uno es C y el otro un script.  Lo unico que impide
         * que se separen es esta asercion: si el script cambia la direccion y
         * module.h no, el codigo compilado llamaria a sus propias funciones a
         * traves de punteros que apuntan al vacio. */
        chk(DAVE_NATIVE_BLOB_RVA == (uint32_t)DAVE_MODULE_NATIVE_RVA,
            "la RVA del blob coincide con la que module.h declara");

        /* Y LA IMAGEN TIENE QUE CUBRIRLO.  Decia medir 20 KiB con el blob en
         * 0x20000: la caja mapeaba 20 KiB y el blob quedaba afuera, y el
         * primer binario que pidiera una cadena saltaba a memoria sin mapear.
         * Ninguna asercion de las de construir lo habria dicho. */
        chk(INFO.size >= DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_BLOB_VSIZE,
            "SizeOfImage cubre el blob · si no, la caja no lo mapea");

        /* Y TIENE QUE ESTAR EN UNA SECCION.  SizeOfImage no alcanza: el plan
         * de mapeo va por SECCIONES, asi que el blob puede estar dentro de la
         * imagen y fuera de todo lo que se mapea.  Paso: la caja mapeaba
         * .text y .edata, y el primer binario que llamo a
         * RtlInitUnicodeString salto a una pagina sin mapear.  El fault decia
         * la direccion de la funcion y ni una palabra sobre secciones. */
        {
            dave_pe_image_t bi;
            chk(dave_pe_parse(MOD, sizeof(MOD), &bi) == DAVE_PE_OK, "parsea");
            int cubierto = 0;
            for (int i = 0; i < bi.n_sections; ++i) {
                uint32_t sv = bi.sections[i].rva, ss = bi.sections[i].virtual_size;
                if (DAVE_NATIVE_BLOB_RVA >= sv &&
                    DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_BLOB_VSIZE <= sv + ss)
                { cubierto = 1;
                  chk((bi.sections[i].prot & DAVE_PROT_EXEC) != 0,
                      "y su seccion es EJECUTABLE · es codigo"); }
            }
            chk(cubierto, "el blob cae DENTRO de una seccion · si no, no se mapea");
        }

        /* La IAT hecha a mano quedo RELLENA · en cero, la primera cadena que
         * alguien pida salta a la direccion 0. */
        uint64_t imp0 = 0;
        memcpy(&imp0, MOD + DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_IMP_OFF, 8);
        chk(imp0 != 0, "la importacion 0 esta resuelta");
        chk(imp0 >= BASE && imp0 < BASE + INFO.size,
            "y apunta DENTRO de la imagen");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD),
                                   (uint32_t)(imp0 - BASE)) ==
            dave_module_stub_sysno(MOD, sizeof(MOD),
                                   getproc("NtAllocateVirtualMemory")),
            "y es NtAllocateVirtualMemory · el orden del enum de "
            "ntdll_native.c es el contrato");
    }

    grp("5d · el blob COMPILADO esta donde el enlazador lo puso");
    {
        /* DOS SITIOS SABEN ESTA DIRECCION: dave/nt/module.h la declara y
         * tools/dave-build-native.sh ENLAZA ahi.  Es el defecto que este
         * arbol persigue —dos registros del mismo hecho— y aqui no se puede
         * evitar, porque uno es C y el otro un script.  Lo unico que impide
         * que se separen es esta asercion. */
        chk(DAVE_NATIVE_BLOB_RVA == (uint32_t)DAVE_MODULE_NATIVE_RVA,
            "la RVA del blob coincide con la que module.h declara");

        /* Y LA IMAGEN TIENE QUE CUBRIRLO.  Decia medir 20 KiB con el blob en
         * 0x20000: la caja mapeaba 20 KiB y el blob quedaba afuera, y el
         * primer binario que pidiera una cadena saltaba a memoria sin mapear.
         * Ninguna asercion de las de construir lo habria dicho. */
        chk(INFO.size >= DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_BLOB_SIZE,
            "SizeOfImage cubre el blob · si no, la caja no lo mapea");

        /* La IAT hecha a mano quedo RELLENA · en cero, la primera cadena que
         * alguien pida salta a la direccion 0. */
        uint64_t imp0 = 0;
        memcpy(&imp0, MOD + DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_IMP_OFF, 8);
        chk(imp0 != 0, "la importacion 0 esta resuelta");
        chk(imp0 >= BASE && imp0 < BASE + INFO.size,
            "y apunta DENTRO de la imagen");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD), (uint32_t)(imp0 - BASE)) ==
            dave_module_stub_sysno(MOD, sizeof(MOD),
                                   getproc("NtAllocateVirtualMemory")),
            "y es NtAllocateVirtualMemory · el orden del enum de "
            "ntdll_native.c es el contrato");
    }

    grp("5d · el blob COMPILADO esta donde el enlazador lo puso");
    {
        /* DOS SITIOS SABEN ESTA DIRECCION: dave/nt/module.h la declara y
         * tools/dave-build-native.sh ENLAZA ahi.  Es el defecto que este
         * arbol persigue —dos registros del mismo hecho— y aqui no se puede
         * evitar, porque uno es C y el otro un script.  Lo unico que impide
         * que se separen es esta asercion. */
        chk(DAVE_NATIVE_BLOB_RVA == (uint32_t)DAVE_MODULE_NATIVE_RVA,
            "la RVA del blob coincide con la que module.h declara");

        /* Y LA IMAGEN TIENE QUE CUBRIRLO.  Decia medir 20 KiB con el blob en
         * 0x20000: la caja mapeaba 20 KiB y el blob quedaba afuera, y el
         * primer binario que pidiera una cadena saltaba a memoria sin mapear.
         * Ninguna asercion de las de construir lo habria dicho. */
        chk(INFO.size >= DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_BLOB_SIZE,
            "SizeOfImage cubre el blob · si no, la caja no lo mapea");

        /* La IAT hecha a mano quedo RELLENA · en cero, la primera cadena que
         * alguien pida salta a la direccion 0. */
        uint64_t imp0 = 0;
        memcpy(&imp0, MOD + DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_IMP_OFF, 8);
        chk(imp0 != 0, "la importacion 0 esta resuelta");
        chk(imp0 >= BASE && imp0 < BASE + INFO.size,
            "y apunta DENTRO de la imagen");
        chk(dave_module_stub_sysno(MOD, sizeof(MOD), (uint32_t)(imp0 - BASE)) ==
            dave_module_stub_sysno(MOD, sizeof(MOD),
                                   getproc("NtAllocateVirtualMemory")),
            "y es NtAllocateVirtualMemory · el orden del enum de "
            "ntdll_native.c es el contrato");
    }

    grp("6 · el relleno de los stubs PARA la ejecucion");
    {
        uint32_t r = getproc("NtClose");
        chk(r != 0, "NtClose esta");
        chk(MOD[r + 11] == 0xCC && MOD[r + 15] == 0xCC,
            "el relleno es int3 y no cero · caer ahi por un salto mal "
            "calculado tiene que PARAR, no ejecutar `add [rax],al` y seguir");
    }

    grp("7 · lo que se rechaza");
    {
        dave_module_info_t q;
        static uint8_t small[0x2000];
        chk(dave_module_build_ntdll(small, sizeof(small), BASE, BUILD, &q) != 0,
            "un buffer que no da se rechaza · truncar la imagen dejaria una "
            "tabla de exportaciones apuntando fuera de ella");
        chk(dave_module_build_ntdll(MOD, sizeof(MOD), BASE, 22621, &q) != 0,
            "un build sin tabla de numeros tambien · no se inventan");
        chk(dave_module_build_ntdll(NULL, 0, BASE, BUILD, &q) != 0, "ni sin buffer");
    }

    grp("8 · EL LECTOR CONTRA UN DIRECTORIO HOSTIL");
    {
        /* Un ntdll sintetizado por daVE es confiable; el PE de una muestra NO.
         * Se corrompe el directorio a mano para comprobar que el lector se
         * planta en vez de recorrer memoria ajena creyendo que son nombres. */
        static uint8_t bad[DAVE_MODULE_MIN_SIZE];
        dave_pe_image_t img;
        dave_module_info_t q;

        memcpy(bad, MOD, sizeof(bad));
        chk(dave_pe_parse(bad, sizeof(bad), &img) == DAVE_PE_OK, "parsea la copia");
        uint32_t ed = img.export_rva;

        /* NumberOfNames absurdo · el caso clasico. */
        bad[ed + 24] = 0xFF; bad[ed + 25] = 0xFF; bad[ed + 26] = 0xFF; bad[ed + 27] = 0xFF;
        EN = 0;
        int r = dave_pe_exports_foreach(bad, sizeof(bad), &img, visit, NULL);
        chk(r < 0, "un NumberOfNames absurdo se RECHAZA");
        chk(EN == 0, "y no se visito ni una exportacion antes de darse cuenta");

        /* El valor que DESBORDA la multiplicacion · 0x40000000 * 4 da
         * exactamente 0 en 32 bits, asi que la comprobacion de rango de
         * `dave_pe_rva_to_off` recibe un `need` de cero y pasa.  Es el caso
         * que la cota superior de NumberOfNames existe para atrapar, y el
         * unico donde se nota que no es redundante. */
        memcpy(bad, MOD, sizeof(bad));
        bad[ed + 24] = 0x00; bad[ed + 25] = 0x00; bad[ed + 26] = 0x00; bad[ed + 27] = 0x40;
        EN = 0;
        r = dave_pe_exports_foreach(bad, sizeof(bad), &img, visit, NULL);
        chk(r < 0, "un NumberOfNames que desborda la multiplicacion se rechaza");
        chk(EN == 0, "y tampoco visita nada");

        /* Un indice de ordinal mas alla de NumberOfFunctions · leeria un RVA
         * de fuera de AddressOfFunctions. */
        memcpy(bad, MOD, sizeof(bad));
        uint32_t aord;
        memcpy(&aord, bad + ed + 36, 4);
        size_t oo = dave_pe_rva_to_off(&img, aord, 2);
        chk(oo != 0, "el array de ordinales se localiza");
        bad[oo] = 0xFF; bad[oo + 1] = 0xFF;      /* indice 65535 */
        EN = 0;
        r = dave_pe_exports_foreach(bad, sizeof(bad), &img, visit, NULL);
        chk(r >= 0, "un indice fuera de rango no aborta el recorrido");
        chk(EN == (int)INFO.n_exported - 1,
            "pero esa entrada se SALTA · resolverla devolveria el RVA de otra "
            "cosa, y eso no falla: ejecuta otra funcion");

        /* Y un modulo sin exportaciones no es un error. */
        memcpy(bad, MOD, sizeof(bad));
        (void)dave_module_build_ntdll(bad, sizeof(bad), BASE, BUILD, &q);
        dave_pe_image_t none = img;
        none.export_rva = 0; none.export_size = 0;
        EN = 0;
        chk(dave_pe_exports_foreach(bad, sizeof(bad), &none, visit, NULL) == 0,
            "un modulo sin directorio de exportaciones devuelve 0, no error");
    }

    grp("16 · HITO 7 · EL MISMO CONSTRUCTOR, un ntdll de 32 BITS");
    {
        static uint8_t M32[DAVE_MODULE_MIN_SIZE];
        dave_module_info_t i32;
        memset(&i32, 0, sizeof(i32));
        /* La base va POR DEBAJO de 4 GiB · es la clasica de ntdll en XP. */
        const uint64_t B32 = 0x7C900000ull;
        chk(dave_module_build_ntdll_ex(M32, sizeof(M32), B32, BUILD, 32, &i32) == 0,
            "se construye");
        chk(i32.n_stubs == INFO.n_stubs - INFO.n_unmodeled && i32.n_unmodeled == 0,
            "con LOS MISMOS stubs de syscall que el de 64 · una sola tabla, "
            "que es la restriccion del goal");
        chk(i32.n_native < INFO.n_native,
            "y con MUCHO menos codigo nativo · `ntdll_native.c` se compila "
            "para x86-64, y emitirlo aqui pondria exportaciones que ejecutan "
            "instrucciones de otro ancho — eso no falla, hace otra cosa");
        /* La cabecera · las MISMAS diferencias que el parser ya conocia. */
        uint32_t pe = 0; memcpy(&pe, M32 + 0x3C, 4);
        uint16_t machine, magic, optsz;
        memcpy(&machine, M32 + pe + 4, 2);
        memcpy(&optsz,   M32 + pe + 20, 2);
        memcpy(&magic,   M32 + pe + 24, 2);
        chk(machine == 0x014C, "Machine = i386");
        chk(magic   == 0x010B, "Magic = PE32");
        chk(optsz   == 224, "y la opcional mide 224, no 240");
        uint32_t base32 = 0; memcpy(&base32, M32 + pe + 24 + 28, 4);
        chk(base32 == (uint32_t)B32,
            "el ImageBase va en opt+28 y mide CUATRO bytes · escribirlo donde "
            "el PE32+ lo pone daria una base que no es");
        uint32_t edir = 0; memcpy(&edir, M32 + pe + 24 + 96, 4);
        chk(edir != 0, "y el directorio de exportaciones esta en opt+96");

        /* Y el PROPIO parser de daVE lo acepta · es la prueba de que las dos
         * mitades del formato coinciden: la que escribe y la que lee. */
        dave_pe_image_t pi;
        memset(&pi, 0, sizeof(pi));
        chk(dave_pe_parse(M32, sizeof(M32), &pi) == DAVE_PE_OK,
            "y el LECTOR de daVE lo acepta · las dos mitades del formato "
            "coinciden porque son el mismo codigo leido al reves");
        chk(pi.is_pe32 && pi.image_base == B32, "con su base y su ancho");

        EN = 0; prev_cmp_ok = 1;
        dave_pe_exports_foreach(M32, sizeof(M32), &pi, visit, NULL);
        chk(prev_cmp_ok,
            "los nombres siguen saliendo ORDENADOS · el cargador de Windows "
            "hace busqueda binaria sobre AddressOfNames, y sin orden funciona "
            "con quien recorre linealmente y falla con quien no");
        /* La EXCEPCION al «nada de codigo nativo» · el stub de «no
         * implementada» tiene que estar en los dos: es el destino de toda
         * importacion sin resolver, y sin el la IAT queda en cero — un salto
         * a la direccion 0 la primera vez que el programa la use. */
        uint32_t ni32 = 0;
        for (int k = 0; k < EN; ++k)
            if (!strcmp(E[k].name, "DaveNotImplemented")) { ni32 = E[k].rva; break; }
        chk(ni32 != 0, "el stub de «no implementada» SI esta");

        /* ── LA PUERTA DE WoW64 · `Wow64Transition` ───────────────────────
         *
         * Son DOS cosas y confundirlas no falla: HACE OTRA COSA.
         *
         * En Windows `ntdll!Wow64Transition` NO es codigo: es un `PVOID` que
         * CONTIENE la direccion del trampolin, y el llamador hace
         * `call dword ptr [Wow64Transition]` — una llamada INDIRECTA.
         * Exportar el trampolin bajo ese nombre haria que el programa leyera
         * sus primeros cuatro bytes y saltara ahi: a una direccion compuesta
         * por opcodes. */
        uint32_t wvar = 0;
        for (int k = 0; k < EN; ++k)
            if (!strcmp(E[k].name, "Wow64Transition")) { wvar = E[k].rva; break; }
        chk(wvar != 0 && wvar == i32.wow64_var_rva,
            "`Wow64Transition` se exporta, y lo exportado es LA VARIABLE");
        chk(i32.wow64_transition_rva != 0 &&
            i32.wow64_transition_rva != i32.wow64_var_rva,
            "que NO es el trampolin · son dos RVA distintos porque son dos "
            "cosas distintas");
        { uint32_t v = 0; memcpy(&v, M32 + wvar, 4);
          chk(v == (uint32_t)(B32 + i32.wow64_transition_rva),
              "y la variable CONTIENE la direccion absoluta del trampolin · "
              "absoluta porque es lo que el programa mete en un registro y "
              "llama"); }
        { const uint8_t *t = M32 + i32.wow64_transition_rva;
          chk(t[0] == 0xCD && t[1] == 0x2E && t[2] == 0xC3,
              "el trampolin son tres bytes · `int 0x2E` y `ret` · en Windows "
              "salta a modo de 64 bits, aca la puerta YA es `int 0x2E` y el "
              "llamador dejo eax y edx puestos antes del `call`"); }

        /* El de 64 bits NO lleva nada de esto · no hay transicion que hacer,
         * y emitirla ahi seria una exportacion que no existe en ningun ntdll
         * nativo, o sea un tell. */
        chk(INFO.wow64_transition_rva == 0 && INFO.wow64_var_rva == 0,
            "y el ntdll de 64 bits no lleva ninguna de las dos · un proceso "
            "nativo no tiene transicion que hacer, y exportarla seria un tell");
        chk(ni32 && M32[ni32] == 0xB8 && M32[ni32+5] == 0xC3,
            "y son los MISMOS bytes que en 64 · `B8 imm32` y `C3` codifican "
            "igual en los dos anchos; lo que cambia es quien limpia la pila");
        /* El STUB · `mov eax,N; lea edx,[esp+4]; int 0x2E; ret argc*4`. */
        uint32_t text = DAVE_MODULE_TEXT_RVA;
        chk(M32[text] == 0xB8, "el stub empieza con `mov eax, imm32`");
        chk(M32[text+5] == 0x8D && M32[text+6] == 0x54 &&
            M32[text+7] == 0x24 && M32[text+8] == 0x04,
            "y sigue con `lea edx,[esp+4]` · el `lea` saltea la direccion de "
            "retorno que dejo el `call`, y sin el el primer argumento SERIA "
            "esa direccion: un puntero valido y equivocado");
        chk(M32[text+9] == 0xCD && M32[text+10] == 0x2E,
            "la puerta es `int 0x2E`");
        chk(M32[text+11] == 0xC2,
            "y termina en `ret N` · stdcall, el callee limpia · sin eso la "
            "pila del llamante queda con los argumentos puestos y la llamada "
            "siguiente lee los de la anterior");
        chk(M32[text+14] == 0xCC && M32[text+15] == 0xCC,
            "y el relleno sigue siendo int3 · caer ahi tiene que PARAR");
    }

    grp("17 · LO QUE EL ORACULO RESUELVE POR NOMBRE · todo, o un salto a cero");
    {
        /* Las suites hacen `p = GetProcAddress(ntdll, "NtXxx")` y llaman
         * `p(...)` SIN comprobar el resultado.  Un nombre que este ntdll no
         * exporte devuelve NULL y la llamada salta a la DIRECCION 0.
         *
         * No es «una funcion que falta»: es la corrida entera que se pierde,
         * y todo lo que venia detras que no se mide.  Y el sintoma —`rip=0x0`
         * con `ifetch=1`— no dice de donde viene.
         *
         * PASO TRES VECES · `NtOpenKeyedEvent` mataba om.c,
         * `NtWaitForKeyedEvent` mataba sync.c y `NtOpenKeyEx` mataba reg.c.
         * Las dos ultimas se descubrieron juntas, buscando por que ninguna de
         * las tres suites llegaba a su resumen.
         *
         * La lista la GENERA `tools/dave-gen-resolved.py` de las fuentes de
         * las suites · escrita a mano se separaria de ellas en cuanto alguien
         * actualice Wine, y la separacion se notaria como un salto a cero. */
        /* SE RECARGAN LAS EXPORTACIONES DEL ntdll DE 64 BITS.
         *
         * `E[]` la dejo el grupo 16 con las del ntdll32, que no lleva el blob
         * nativo — comprobar contra esa lista daria once faltantes que SI
         * estan.  Un buffer compartido entre grupos es una dependencia de
         * orden invisible; se rompe aqui, en el unico sitio que la nota. */
        { dave_pe_image_t i64; memset(&i64, 0, sizeof(i64));
          chk(dave_pe_parse(MOD, sizeof(MOD), &i64) == DAVE_PE_OK,
              "se releen las exportaciones del ntdll de 64 bits");
          EN = 0; prev_cmp_ok = 1;
          dave_pe_exports_foreach(MOD, sizeof(MOD), &i64, visit, NULL); }

        int faltan = 0;
        const char *primero = NULL;
        for (size_t k = 0; k < DAVE_ORACLE_RESOLVED_N; ++k) {
            int hay = 0;
            for (int j = 0; j < EN; ++j)
                if (!strcmp(E[j].name, DAVE_ORACLE_RESOLVED[k])) { hay = 1; break; }
            if (!hay) { faltan++; if (!primero) primero = DAVE_ORACLE_RESOLVED[k]; }
        }
        if (faltan)
            printf("      (falta %s, y %d mas)\n", primero ? primero : "?", faltan - 1);
        chk(faltan == 0,
            "las 104 estan exportadas · que el nombre exista NO quiere decir "
            "que la funcion este implementada: la mayoria resuelve al stub "
            "que contesta STATUS_NOT_IMPLEMENTED, que es un hallazgo medido "
            "en su linea en vez de un salto a cero");
    }

    printf("dave_module_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
