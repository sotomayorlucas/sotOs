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
#define MAXE 256
static struct { char name[64]; uint16_t ord; uint32_t rva; } E[MAXE];
static int EN;
static int prev_cmp_ok = 1;
static char prev_name[64];

static int visit(void *u, const char *name, uint16_t ord, uint32_t rva)
{
    (void)u;
    if (EN >= MAXE) return 0;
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
        chk(n > 0, "las exportaciones se recorren");
        chk((uint32_t)n == INFO.n_exported,
            "y son EXACTAMENTE las que el constructor dijo haber puesto");
    }

    grp("2 · CADA stub lleva el numero del ntdll REAL");
    {
        int bad = 0, stubs = 0, native = 0, alias = 0;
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
                if (strncmp(E[i].name, "Rtl", 3) != 0 &&
                    strncmp(E[i].name, "Ldr", 3) != 0 &&
                    strncmp(E[i].name, "DbgUi", 5) != 0 &&
                    strcmp(E[i].name, "DaveNotImplemented") != 0) bad++;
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
        chk(getproc("NtGetTickCount") == 0,
            "NtGetTickCount NO se exporta");
        chk(getproc("NtQuerySystemTime") == 0,
            "NtQuerySystemTime tampoco");
        chk(INFO.n_no_syscall == 2,
            "y las dos quedan CONTADAS · en x64 no son syscalls, son `jmp` a "
            "codigo de usuario que lee KUSER_SHARED_DATA (docs/dave-findings.md F1)");
        {
            size_t cov[4];
            dave_nt_coverage(cov);
            size_t ntab = cov[0] + cov[1] + cov[2] + cov[3];
            chk(INFO.n_stubs + INFO.n_no_syscall == ntab,
                "stubs + excluidas = la tabla Nt* entera · ninguna se pierde "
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
        /* El primer byte es `xor eax,eax` · si fuera otra cosa, el modulo
         * estaria exportando un RVA que no es el del codigo. */
        chk(r != 0 && MOD[r] == 0x31 && MOD[r + 1] == 0xC0,
            "empieza donde tiene que empezar");
        chk(INFO.n_native >= 2, "hay nativas · RtlInitUnicodeString y el stub");
        chk(INFO.n_stubs + INFO.n_native == INFO.n_exported,
            "stubs + nativas = todas · ninguna exportacion sin clasificar");
        /* Las que existen en Windows pero daVE no implementa comparten el
         * MISMO stub · exportarlas es mas fiel que devolver NULL, porque en
         * Windows GetProcAddress las encuentra. */
        uint32_t a = getproc("RtlNtStatusToDosError");
        uint32_t bq = getproc("DbgUiGetThreadDebugObject");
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

        /* e_lfanew NEGATIVO · es un LONG con signo, y ampliarlo a cero
         * funciona para todo PE sensato.  Deja de funcionar exactamente en la
         * muestra que uno queria analizar. */
        { int32_t lf = -0x40; memcpy(fake + 0x3C, &lf, 4); }
        chk(f(fake) == 0 || f(fake) == fake - 0x40,
            "con e_lfanew negativo se aplica el SIGNO · una ampliacion a cero "
            "daria base+0xFFFFFFC0, que son 4 GiB mas arriba");
    }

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

    printf("dave_module_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
