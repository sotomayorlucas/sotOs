/*
 * daVE · prueba de host de las consultas de informacion · Hito 2.
 *
 * dave/nt/info.c no tenia ninguna.  Lo unico que lo miraba era la suite de
 * conformidad dentro de QEMU, que tarda diez minutos por vuelta y da el
 * resultado en forma de numero de aserciones rojas — util para SABER que
 * algo esta mal, inutil para decir QUE.
 *
 * Lo que se ataca aqui:
 *
 *   · un INFO_LENGTH_MISMATCH sin ReturnLength no es un error, es un error
 *     que ademas MIENTE · el que llama usa lo que haya en la variable, y lo
 *     que suele haber es su centinela.  Eso costo la mitad de la corrida del
 *     oraculo: info.c dejaba 0xDEADBEEF, lo tomaba por tamaño y pedia 3,7 GiB;
 *   · las clases de tamaño FIJO exigen largo exacto y las de tamaño VARIABLE
 *     no · tratarlas igual rompe justo las que mas se usan;
 *   · el RELLENO de las estructuras x64 es parte del contrato · contar 20
 *     bytes donde hay 24 hace que la primera entrada salga bien y el resto
 *     salga corrida, que es el sintoma mas caro de diagnosticar;
 *   · lo que no se modela se DICE · cero stubs silenciosos.
 */
#include "../../../dave/nt/io.h"
#include "../../../dave/nt_table.h"
#include "../../../dave/vm/vad.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, groups = 0;
static void grp(const char *g) { groups++; printf("  %s\n", g); }
static void chk(int c, const char *w)
{ if (!c) { printf("    FALLA · %s\n", w); fails++; } }

#define GBASE 0x10000u
#define GSIZE 16384u
static uint8_t gm[GSIZE];
static int g_ok(uint64_t a, size_t n){ return a >= GBASE && a + n <= GBASE + GSIZE; }
static int g_read(void *u, uint64_t a, void *d, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(d, gm + (a-GBASE), n); return 0; }
static int g_write(void *u, uint64_t a, const void *s, size_t n)
{ (void)u; if (!g_ok(a,n)) return -1; memcpy(gm + (a-GBASE), s, n); return 0; }

static dave_handle_table_t HT;
static dave_prov_t         PROV;
static dave_io_ctx_t       C;

#define BUF  ((uint64_t)GBASE + 0x400)
#define RLEN ((uint64_t)GBASE + 0x100)

#define DATA ((uint64_t)GBASE + 0x2000)   /* donde cae el nombre de imagen */
static void put64(uint64_t at, uint64_t v){ memcpy(gm + (at-GBASE), &v, 8); }
static void put32(uint64_t at, uint32_t v){ memcpy(gm + (at-GBASE), &v, 4); }
static uint64_t get64(uint64_t at){ uint64_t v; memcpy(&v, gm + (at-GBASE), 8); return v; }
static uint32_t get32(uint64_t at){ uint32_t v; memcpy(&v, gm + (at-GBASE), 4); return v; }
static uint16_t get16(uint64_t at){ uint16_t v; memcpy(&v, gm + (at-GBASE), 2); return v; }

static void reset(void)
{
    memset(gm, 0xEE, sizeof(gm));      /* VENENO · un cero se confunde con
                                        * «lo escribio y valia cero» */
    dave_ht_init(&HT);
    dave_prov_init(&PROV);
    memset(&C, 0, sizeof(C));
    C.ht = &HT; C.prov = &PROV;
    C.mem.read = g_read; C.mem.write = g_write;
    C.pid = 3; C.tid = 3; C.self_process_id = 0x9001;
    C.n_processors = 4;
    dave_nt_stats_reset();
}

static uint32_t nt(const char *name, uint64_t a0, uint64_t a1, uint64_t a2,
                   uint64_t a3)
{
    uint64_t a[4] = { a0, a1, a2, a3 };
    uint64_t out = 0;
    return dave_nt_dispatch(&C, dave_nt_by_name(name)->id, a, &out);
}
static uint32_t nt5(const char *name, uint64_t a0, uint64_t a1, uint64_t a2,
                    uint64_t a3, uint64_t a4)
{
    uint64_t a[5] = { a0, a1, a2, a3, a4 };
    uint64_t out = 0;
    return dave_nt_dispatch(&C, dave_nt_by_name(name)->id, a, &out);
}

/* Lee la cadena UTF-16 a la que apunta la UNICODE_STRING escrita en `buf`,
 * pasandola a ASCII.  Decodificar de verdad no hace falta —daVE arma rutas
 * ASCII— y un caracter fuera de rango se marca, no se ignora. */
static const char *read_us(uint64_t buf, char *out, size_t cap)
{
    uint16_t len; memcpy(&len, gm + (buf - GBASE), 2);
    uint64_t p;   memcpy(&p,   gm + (buf - GBASE) + 8, 8);
    size_t n = len / 2, i = 0;
    for (; i < n && i + 1 < cap; ++i) {
        uint16_t w; memcpy(&w, gm + (p - GBASE) + i * 2, 2);
        out[i] = w < 0x80 ? (char)w : '?';
    }
    out[i] = 0;
    return out;
}
static int starts(const char *s, const char *p)
{ while (*p) { if (*s++ != *p++) return 0; } return 1; }

#define QSI(cls, buf, len, rl) nt("NtQuerySystemInformation", (cls), (buf), (len), (rl))

#define SystemBasicInformation   0u
#define SystemHandleInformation  16u
#define SystemFileCacheInformation 21u

#define ProcessBasicInformation    0u
#define ProcessDebugPort           7u
#define SystemKernelDebuggerInformation    35u
#define SystemKernelDebuggerInformationEx 149u
#define SystemRegistryQuotaInformation     37u
#define SystemTimeAdjustmentInformation    28u
#define SystemLogicalProcessorInformation  73u
#define SystemProcessorPerformanceInformation 8u
#define ProcessWow64Information   26u
#define ProcessImageFileName      27u
#define ProcessImageFileNameWin32 43u
#define CURRENT_THREAD   0xFFFFFFFFFFFFFFFEull
#define ThreadBasicInformation  0u
#define ThreadQuerySetWin32StartAddress 9u
#define ThreadAmILastThread    12u

#define QIT(h, cls, buf, len, rl) \
    nt5("NtQueryInformationThread", (h), (cls), (buf), (len), (rl))
#define CURRENT_PROCESS  0xFFFFFFFFFFFFFFFFull

#define S_INVALID_HANDLE 0xC0000008u
#define S_NOT_IMPL       0xC0000002u

#define QIP(h, cls, buf, len, rl) \
    nt5("NtQueryInformationProcess", (h), (cls), (buf), (len), (rl))

#define S_SUCCESS        0x00000000u
#define S_LEN_MISMATCH   0xC0000004u
#define S_BAD_CLASS      0xC0000003u

int main(void)
{
    printf("dave_info_unit\n");
    chk(dave_info_register() == 8, "se registran las 8 Nt* de informacion");

    grp("1 · SystemHandleInformation · el largo VIENE con el error");
    {
        reset();
        /* Tres handles de tipos distintos · la tabla que se va a enumerar. */
        uint32_t h1 = 0, h2 = 0, h3 = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 11, 0x1F0003, 0, &h1);
        dave_ht_create(&HT, DAVE_OBJ_FILE,  2, 22, 0x120089, DAVE_OBJ_INHERIT, &h2);
        dave_ht_create(&HT, DAVE_OBJ_MUTANT,3, 33, 0x1F0001, 0, &h3);
        chk(h1 && h2 && h3, "tres handles abiertos");

        put64(RLEN, 0xDEADBEEFull);          /* el centinela DEL ORACULO */
        chk(QSI(SystemHandleInformation, BUF, 0, RLEN) == S_LEN_MISMATCH,
            "con buffer de 0 dice INFO_LENGTH_MISMATCH");
        uint64_t need = get32(RLEN);
        chk(need != 0xDEADBEEFull,
            "y DEJA EL LARGO · esta era la linea que faltaba · sin ella el "
            "que llama toma su propio centinela por un tamaño y pide 3,7 GiB");
        chk(need == 8 + 3 * 24,
            "y el largo es cabecera(8) + 3 entradas de 24 · el relleno de x64 "
            "cuenta, contar 20 corre todas las entradas menos la primera");
    }

    grp("2 · y despues CONTESTA, con lo que la tabla dice de verdad");
    {
        reset();
        uint32_t h1 = 0, h2 = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 0xAAAA, 0x1F0003, 0, &h1);
        dave_ht_create(&HT, DAVE_OBJ_FILE,  2, 0xBBBB, 0x120089,
                       DAVE_OBJ_INHERIT | DAVE_OBJ_PROTECT_CLOSE, &h2);

        put64(RLEN, 0xDEADBEEFull);
        chk(QSI(SystemHandleInformation, BUF, 8 + 2 * 24, RLEN) == S_SUCCESS,
            "con el largo justo, exito");
        chk(get32(BUF) == 2, "Count = 2");
        chk(get32(RLEN) == 8 + 2 * 24, "y ReturnLength es el que se escribio");

        /* La primera entrada · h1, el evento. */
        uint64_t e0 = BUF + 8;
        chk(get32(e0 + 0) == 0x9001, "OwnerPid es el de la caja");
        chk(gm[e0 - GBASE + 4] == DAVE_OBJ_EVENT, "ObjectType es el tipo real");
        chk(get16(e0 + 6) == h1,
            "HandleValue es EL HANDLE · si la codificacion de ranura a handle "
            "se separara de la de la tabla, los bajos seguirian coincidiendo "
            "y esto es lo unico que lo notaria");
        chk(get64(e0 + 8) == 0xAAAA,
            "ObjectPointer es la IDENTIDAD del STO · es la arista que deja ver "
            "que dos handles miran el mismo objeto");
        chk(get32(e0 + 16) == 0x1F0003, "AccessMask es el ya expandido");

        /* La segunda · h2, el archivo, con banderas. */
        uint64_t e1 = BUF + 8 + 24;
        chk(gm[e1 - GBASE + 4] == DAVE_OBJ_FILE, "la SEGUNDA entrada tambien "
            "cae donde debe · aqui es donde se ve un tamaño de entrada mal");
        chk(gm[e1 - GBASE + 5] == (DAVE_OBJ_INHERIT | DAVE_OBJ_PROTECT_CLOSE),
            "HandleFlags llegan tal cual · son el unico campo que el oraculo "
            "comprueba de esta estructura");
        chk(get64(e1 + 8) == 0xBBBB, "y su objeto es otro");
    }

    grp("3 · un buffer MAS GRANDE si vale · es de tamaño variable");
    {
        reset();
        uint32_t h = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 7, 3, 0, &h);
        chk(QSI(SystemHandleInformation, BUF, 4096, RLEN) == S_SUCCESS,
            "pasar de mas es valido · exigir largo exacto aqui romperia la "
            "forma normal de llamarla (pedir largo, redondear, reintentar)");
        chk(get32(RLEN) == 8 + 24, "y ReturnLength es lo USADO, no lo dado");
    }

    grp("4 · la tabla vacia es una respuesta, no un error");
    {
        reset();
        chk(QSI(SystemHandleInformation, BUF, 8, RLEN) == S_SUCCESS,
            "sin handles, exito");
        chk(get32(BUF) == 0, "Count = 0");
        chk(get32(RLEN) == 8, "y el largo es solo la cabecera");
    }

    grp("5 · las de tamaño FIJO siguen exigiendo largo EXACTO");
    {
        reset();
        chk(QSI(SystemBasicInformation, BUF, 64 + 8, RLEN) == S_LEN_MISMATCH,
            "SystemBasicInformation con buffer de mas: MISMATCH · lo marco el "
            "oraculo (info.c:163) y es al reves que la de handles");
        chk(QSI(SystemBasicInformation, BUF, 64 - 1, RLEN) == S_LEN_MISMATCH,
            "y con uno corto tambien");

        /* ── Y LOS CAMPOS CAEN DONDE CAEN ──────────────────────────────────
         *
         * `PageSize` es el TERCER campo, no el primero: la estructura empieza
         * con un DWORD sin nombre y con `KeMaximumIncrement`
         * (winternl.h:2723).  Escribirlo en +0 devuelve exito y una
         * estructura que parece razonable, y el sintoma sale a kilometros:
         * virtual.c lee `page_size` UNA vez y despues comprueba alineaciones
         * con `addr & (page_size - 1)` — con cero, esa mascara es 0xFFFFFFFF
         * y toda direccion se declara desalineada. */
        chk(QSI(SystemBasicInformation, BUF, 64, RLEN) == S_SUCCESS,
            "con el largo exacto, exito");
        chk(get32(BUF + 8) == 0x1000,
            "`PageSize` en +8 · no en +0, donde estaba");
        chk(get64(BUF + 24) == 0x10000,
            "`AllocationGranularity` en +24 · un cero ahi hace que quien "
            "redondee por el divida por cero");
        chk(get64(BUF + 32) == 0x10000 && get64(BUF + 40) != 0,
            "y los limites de usuario · en cero dicen que no hay espacio de "
            "direcciones");
        chk(gm[(BUF + 56) - GBASE] == 4,
            "`NumberOfProcessors` en +56 sigue donde estaba");
    }

    grp("5b · SystemFileCacheInformation · ni fija ni variable");
    {
        /* El oraculo recorre TODOS los tamaños de 128 a 64 y exige exito con
         * ReturnLength 64 en cada uno.  O sea: acepta buffer de mas (no es de
         * las fijas) pero el largo no depende del contenido (no es de las
         * variables de verdad).  Se comprueban los dos extremos y el de
         * debajo, que es donde las tres formas se distinguen. */
        reset();
        for (unsigned len = 64; len <= 128; ++len) {
            put64(RLEN, 0xDEADBEEFull);
            if (QSI(SystemFileCacheInformation, BUF, len, RLEN) != S_SUCCESS ||
                get32(RLEN) != 64) {
                chk(0, "exito con ReturnLength 64 para CADA largo de 64 a 128");
                break;
            }
        }
        chk(QSI(SystemFileCacheInformation, BUF, 63, RLEN) == S_LEN_MISMATCH,
            "y con 63 no · por debajo del struct si es un error");
        chk(get32(RLEN) == 64, "que tambien trae el largo");
    }

    grp("P1 · el HANDLE se valida ANTES que la clase · CERO no es «yo»");
    {
        /* NtCurrentProcess() es (HANDLE)-1.  El 0 es un handle invalido, y NT
         * contesta INVALID_HANDLE aunque la clase sea perfectamente valida —
         * valida en ese orden, y el oraculo lo mide.
         *
         * daVE aceptaba el 0 como «yo».  Era permisividad, y tenia el coste
         * de que un calculo que produce un 0 pasara por una llamada legitima
         * sobre el proceso propio, que es justo el error que uno quiere ver. */
        reset();
        chk(QIP(0, ProcessBasicInformation, BUF, 48, RLEN) == S_INVALID_HANDLE,
            "handle 0 con clase VALIDA: INVALID_HANDLE, no INVALID_INFO_CLASS");
        chk(QIP(CURRENT_PROCESS, ProcessBasicInformation, BUF, 48, RLEN) == S_SUCCESS,
            "y -1 si es el proceso propio");

        /* Un handle de proceso AJENO es otra respuesta distinta · tres casos,
         * tres codigos: invalido, ajeno, propio.  Fundir dos cualesquiera hace
         * que el analisis no pueda distinguir un error de una inyeccion. */
        uint32_t hother = 0;
        dave_ht_create(&HT, DAVE_OBJ_PROCESS, 1, 0x7777, 0x1FFFFF, 0, &hother);
        chk(QIP(hother, ProcessBasicInformation, BUF, 48, RLEN) == S_NOT_IMPL,
            "un proceso AJENO dice NOT_IMPLEMENTED y se cuenta");
        chk(C.n_cross_process == 1, "y queda contado como llamada entre procesos");

        /* Un handle que existe pero NO es un proceso tampoco es «yo». */
        uint32_t hev = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 0x5555, 3, 0, &hev);
        chk(QIP(hev, ProcessBasicInformation, BUF, 48, RLEN) == S_INVALID_HANDLE,
            "un handle de EVENTO no sirve de proceso");
    }

    grp("P2 · ProcessImageFileName · dos nombres para la MISMA imagen");
    {
        reset();
        C.image_name = "ntdll_info.exe";
        char txt[256];

        /* El largo primero · con un buffer del tamaño de la UNICODE_STRING
         * sola, que es como el test lo pide. */
        put64(RLEN, 0xDEADBEEFull);
        chk(QIP(CURRENT_PROCESS, ProcessImageFileName, BUF, 16, RLEN)
            == S_LEN_MISMATCH, "con 16 bytes no cabe");
        uint64_t need = get32(RLEN);
        chk(need != 0xDEADBEEFull && need > 16,
            "y TRAE el largo · sin el, el test reserva con su centinela y "
            "despues hace memcmp sobre lo que salga");

        chk(QIP(CURRENT_PROCESS, ProcessImageFileName, BUF, need, RLEN) == S_SUCCESS,
            "con el largo que dijo, exito");
        chk(starts(read_us(BUF, txt, sizeof(txt)), "\\Device\\"),
            "el nombre NT empieza por \\Device\\");

        /* Y el Buffer apunta DENTRO del buffer del cliente, justo detras de
         * la estructura · si cayera en el offset 4 (sin el relleno de x64) se
         * leeria medio puntero, que casi siempre apunta a algo mapeado. */
        chk(get64(BUF + 8) == BUF + 16,
            "Buffer apunta justo detras de la UNICODE_STRING · los 4 bytes de "
            "relleno de x64 son parte del contrato");
        { uint16_t l = (uint16_t)get32(BUF) & 0xFFFF;
          chk(l == (uint16_t)((need - 16 - 2)),
              "Length va en BYTES y SIN el NUL · MaximumLength lo incluye"); }

        /* La de Win32 es OTRA · que sean iguales es el atajo evidente, y es
         * un tell: el espacio de nombres de NT y el de Win32 son dos. */
        reset(); C.image_name = "ntdll_info.exe";
        put64(RLEN, 0);
        QIP(CURRENT_PROCESS, ProcessImageFileNameWin32, BUF, 16, RLEN);
        uint64_t need2 = get32(RLEN);
        chk(QIP(CURRENT_PROCESS, ProcessImageFileNameWin32, BUF, need2, RLEN)
            == S_SUCCESS, "la Win32 tambien contesta");
        chk(!starts(read_us(BUF, txt, sizeof(txt)), "\\Device\\"),
            "y NO empieza por \\Device\\ · el oraculo comprueba exactamente eso");
    }

    grp("D · DEP · apagarlo se honra Y SE CUENTA");
    {
        /* Apagar DEP lo pide justo quien va a ejecutar desde una pagina de
         * datos.  daVE lo honra para poder ver lo que hace despues, y lo
         * cuenta porque es de las cosas mas informativas que un binario hace
         * antes de desempacarse. */
        reset();
        C.execute_flags = 1;                     /* la VERDAD · NX se aplica */
        chk(QIP(CURRENT_PROCESS, 34u, BUF, 4, RLEN) == S_SUCCESS,
            "se puede consultar ProcessExecuteFlags");
        chk(get32(BUF) == 1,
            "y dice la VERDAD · contestar «ya esta apagado» haria que el "
            "programa se saltara la llamada y midiera sobre una premisa falsa");

        uint32_t on = 2;                          /* MEM_EXECUTE_OPTION_ENABLE */
        memcpy(gm + (BUF - GBASE), &on, 4);
        { uint64_t a[4] = { CURRENT_PROCESS, 34u, BUF, 4 };
          uint64_t out = 0;
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtSetInformationProcess")->id,
                               a, &out) == S_SUCCESS, "y se puede apagar"); }
        chk(C.execute_flags == 2, "el estado cambio");
        chk(C.n_dep_disabled == 1, "y QUEDO CONTADO");

        /* Con DEP apagado, lo que se le pide al respaldo lleva EXEC · pero
         * lo que el modelo guarda NO cambia.  Son dos hechos: lo que el
         * programa pidio y lo que la politica del proceso permite.  Fundirlos
         * rompe la asercion de info.c:2868, que mira justo eso. */
        chk((dave_nt_backend_prot(&C, DAVE_PAGE_READWRITE) & 0x4) != 0,
            "el respaldo recibe EXEC");
        chk(dave_vm_prot_to_page(DAVE_PAGE_READWRITE) == (0x1 | 0x2),
            "y la traduccion del MODELO sigue siendo RW a secas · "
            "VirtualQuery tiene que seguir diciendo PAGE_READWRITE");

        /* PERMANENT es permanente. */
        reset();
        C.execute_flags = 1 | 8;
        memcpy(gm + (BUF - GBASE), &on, 4);
        { uint64_t a[4] = { CURRENT_PROCESS, 34u, BUF, 4 }; uint64_t out = 0;
          chk(dave_nt_dispatch(&C, dave_nt_by_name("NtSetInformationProcess")->id,
                               a, &out) != S_SUCCESS,
              "con PERMANENT no se deja cambiar · regalar una vuelta atras que "
              "Windows no da es una diferencia que un binario puede medir"); }
    }

    grp("L · ReturnLength son CUATRO bytes, no ocho");
    {
        /* NtQuerySystemInformation / ...InformationProcess / ...Thread lo
         * declaran PULONG (winternl.h:4641, 4623, 4624).  Los de SIZE_T* son
         * otros (NtQuerySection, NtQueryVirtualMemory) y viven en otro sitio.
         *
         * Escribir 8 no falla: escribe los 4 buenos y PISA LOS 4 DE AL LADO
         * en la pila del que llama.  El sintoma sale en la variable
         * siguiente, que es el peor sitio posible — el test declara
         * `ULONG len;` junto a `ULONG data;` y de golpe `data` vale otra cosa
         * sin que nadie la haya tocado. */
        reset();
        put64(RLEN, 0xAAAAAAAAAAAAAAAAull);   /* VENENO en los 8 */
        chk(QSI(SystemBasicInformation, BUF, 64, RLEN) == S_SUCCESS, "consulta");
        chk(get32(RLEN) == 64, "los 4 bajos llevan el largo");
        chk(get32(RLEN + 4) == 0xAAAAAAAAu,
            "y LOS 4 DE ARRIBA NO SE TOCAN · ahi vive la variable siguiente "
            "del que llama");

        reset();
        put64(RLEN, 0xAAAAAAAAAAAAAAAAull);
        QIP(CURRENT_PROCESS, ProcessBasicInformation, BUF, 48, RLEN);
        chk(get32(RLEN + 4) == 0xAAAAAAAAu, "lo mismo en los procesos");
    }

    grp("T · NtQueryInformationThread · no modelaba NI UNA clase");
    {
        reset();
        C.teb_base = 0x7FFE10000000ull;
        C.image_entry = 0x140001500ull;
        C.tid = 7;

        chk(QIT(0, ThreadBasicInformation, BUF, 48, RLEN) == S_INVALID_HANDLE,
            "handle 0: INVALID_HANDLE · NtCurrentThread() es (HANDLE)-2");

        chk(QIT(CURRENT_THREAD, ThreadBasicInformation, BUF, 48, RLEN) == S_SUCCESS,
            "ThreadBasicInformation");
        chk(get64(BUF + 8) == C.teb_base,
            "TebBaseAddress en +8 · en +4 caeria medio puntero, y los 4 de "
            "relleno tras el NTSTATUS son parte del contrato de x64");
        chk(get64(BUF + 16) == C.pid && get64(BUF + 24) == C.tid,
            "el CLIENT_ID lleva proceso y hilo, en ese orden · y el proceso "
            "es el PID que ve el programa, no el id de objeto del proceso: "
            "son dos numeros distintos con nombres parecidos");
        chk(get64(BUF + 32) == 0xF, "AffinityMask · los cuatro procesadores que presenta la caja (C.n_processors)");

        /* La que mataba la corrida. */
        chk(QIT(CURRENT_THREAD, ThreadQuerySetWin32StartAddress, BUF, 8, RLEN)
            == S_SUCCESS, "ThreadQuerySetWin32StartAddress");
        chk(get64(BUF) == 0x140001500ull,
            "y es EL punto de entrada de esta imagen · el oraculo lo compara "
            "contra module+AddressOfEntryPoint, asi que un valor plausible no "
            "alcanza.  Es ademas con lo que se ve una inyeccion: un hilo que "
            "empieza fuera de todo modulo mapeado");

        /* En el exito SI se escribe · «no tocarlo» vale solo cuando el largo
         * no cuadra.  Las dos mitades de la regla hacen falta: con solo una,
         * una clase que nunca escribiera ReturnLength pasaria igual, y el
         * oraculo lo comprueba (info.c:3181). */
        reset();
        C.teb_base = 0x7FFE10000000ull;
        put64(RLEN, 0xDEADBEEFull);
        chk(QIT(CURRENT_THREAD, ThreadAmILastThread, BUF, 4, RLEN) == S_SUCCESS,
            "con el largo justo, exito");
        chk(get32(RLEN) == 4, "y ReturnLength queda escrito");

        /* Y el largo equivocado NO toca ReturnLength · al reves que las de
         * tamaño variable.  Lo dice info.c:3186. */
        reset();
        put64(RLEN, 0xDEADBEEFull);
        chk(QIT(CURRENT_THREAD, ThreadAmILastThread, BUF, 3, RLEN) == S_LEN_MISMATCH,
            "un largo corto falla");
        chk(get32(RLEN) == 0xDEADBEEFu,
            "y DEJA ReturnLength como estaba · para una clase de tamaño fijo "
            "no hay nada que negociar, y el oraculo comprueba justo eso");
        put64(RLEN, 0xDEADBEEFull);
        chk(QIT(CURRENT_THREAD, ThreadAmILastThread, BUF, 5, RLEN) == S_LEN_MISMATCH,
            "y uno largo tambien falla");
        chk(get32(RLEN) == 0xDEADBEEFu, "sin tocarlo tampoco");
    }

    grp("6 · CERO STUBS SILENCIOSOS · lo que no se modela se cuenta");
    {
        reset();
        uint32_t n0 = C.n_info_unmodeled;
        chk(QSI(0x7F, BUF, 4096, RLEN) == S_BAD_CLASS,
            "una clase que daVE no modela dice INVALID_INFO_CLASS");
        chk(C.n_info_unmodeled == n0 + 1,
            "y queda CONTADA · un no-implementado que no se cuenta se lee "
            "despues como «esa clase no la pide nadie»");
    }

    grp("7 · un buffer que no se puede escribir no deja media respuesta");
    {
        reset();
        uint32_t h = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 7, 3, 0, &h);
        /* Un buffer que ARRANCA dentro y se sale · la cabecera entra, las
         * entradas no. */
        uint64_t edge = (uint64_t)GBASE + GSIZE - 16;
        chk(QSI(SystemHandleInformation, edge, 8 + 24, RLEN) != S_SUCCESS,
            "no dice que si · escribir lo que quepa y devolver exito deja al "
            "programa con basura que cree buena");
    }

    grp("14 · SystemTimeOfDayInformation acepta un PREFIJO · en ciertos cortes");
    {
        reset();
        /* Ni fija ni libre.  NT devuelve EXITO con 0, 24, 32 o 48 —los
         * limites de sus campos— y INFO_LENGTH_MISMATCH con cualquier otro.
         * Tratarla como fija rechaza los tres prefijos validos; tratarla como
         * libre acepta el 49 y escribe de mas.  Son DOS hechos (cuanto cabe y
         * donde se puede cortar) y un solo largo no los lleva. */
        static const struct { uint32_t len; uint32_t st; } cortes[] = {
            {  0, 0x00000000u }, { 24, 0x00000000u }, { 32, 0x00000000u },
            { 48, 0x00000000u }, { 49, 0xC0000004u }, {  8, 0xC0000004u },
            { 40, 0xC0000004u },
        };
        for (unsigned i = 0; i < sizeof(cortes)/sizeof(cortes[0]); ++i) {
            /* el centinela detras de lo que se pide */
            uint32_t dead = 0xdeadbeefu;
            memcpy(gm + (BUF - GBASE) + 20, &dead, 4);
            uint32_t st = QSI(3, BUF, cortes[i].len, RLEN);
            if (st != cortes[i].st) {
                printf("    FALLA · len=%u esperaba %08x, dio %08x\n",
                       cortes[i].len, cortes[i].st, st);
                fails++;
            }
            if (cortes[i].st == 0) {
                uint32_t rl = get32(RLEN);
                if (rl != cortes[i].len) {
                    printf("    FALLA · len=%u ReturnLength dio %u\n",
                           cortes[i].len, rl); fails++;
                }
                if (cortes[i].len <= 20) {
                    uint32_t v = get32(BUF + 20);
                    if (v != 0xdeadbeefu) {
                        printf("    FALLA · len=%u piso mas alla de lo pedido\n",
                               cortes[i].len); fails++;
                    }
                }
            }
        }
        chk(1, "0, 24, 32 y 48 pasan; 8, 40 y 49 no · y lo que no se pidio "
               "NO se pisa");
    }

    grp("15 · SystemProcessInformation · LA sonda anti-sandbox");
    {
        reset();
        C.image_name = "muestra.exe";
        C.self_process_id = 0x9001;    /* la identidad como OBJETO */
        C.pid = 3 * DAVE_NT_ID_STRIDE; /* el pid que ve el programa */
        C.image_entry = 0x140001000ull;
        uint32_t h1 = 0;
        dave_ht_create(&HT, DAVE_OBJ_EVENT, 1, 11, 0x1F0003, 0, &h1);

        put64(RLEN, 0xDEADBEEFull);
        chk(QSI(5, BUF, 0, RLEN) == S_LEN_MISMATCH,
            "con buffer de 0 dice INFO_LENGTH_MISMATCH");
        uint32_t need = get32(RLEN);
        chk(need == 0x100 + 0x50 + 12 * 2,
            "y el largo es cabecera(0x100) + un hilo(0x50) + el nombre · el "
            "nombre va DETRAS de los hilos porque `ti[]` es un arreglo "
            "flexible que el llamante indexa desde +0x100");

        chk(QSI(5, BUF, need, RLEN) == S_SUCCESS, "y despues contesta");
        chk(get32(BUF + 0x00) == 0,
            "NextEntryOffset = 0 · es la ultima (y la unica) entrada");
        chk(get32(BUF + 0x04) == 1, "un hilo");
        chk(get64(BUF + 0x50) == C.pid,
            "el PID es el MISMO que ve el programa en su TEB · el primer "
            "intento uso `self_process_id`, que es la identidad del proceso "
            "como OBJETO, y el test no se encontraba a si mismo");
        chk((get64(BUF + 0x50) & 3) == 0,
            "y los dos bits bajos en CERO · NT reparte los ids de cliente de "
            "cuatro en cuatro (info.c:595), y la conversion se hace UNA VEZ "
            "al armar la caja y no aqui");
        chk(get32(BUF + 0x60) == 1, "un handle abierto");
        char nm[64];
        chk(strcmp(read_us(BUF + 0x38, nm, sizeof(nm)), "muestra.exe") == 0,
            "y el NOMBRE del binario · es lo que una muestra compara contra "
            "su lista de vmtoolsd.exe y wireshark.exe");
        uint64_t sb; memcpy(&sb, gm + (BUF - GBASE) + 0x38 + 8, 8);
        chk(sb == BUF + 0x100 + 0x50,
            "el Buffer del nombre apunta DETRAS del arreglo de hilos");
        chk(get64(BUF + 0x100 + 0x20) == 0x140001000ull,
            "y el hilo lleva SU direccion de arranque · es el dato con el que "
            "se ve una inyeccion");
    }

    grp("W · EL ANCHO DEL LLAMADOR · una estructura de punteros tiene dos tamaños");
    {
        /* PROCESS_BASIC_INFORMATION son todos campos del ancho del puntero:
         *
         *   64 bits: Reserved1(8) PebBaseAddress(8) Reserved2[2](16)
         *            UniqueProcessId(8) Reserved3(8)       = 48 · Peb en +8
         *   32 bits: los mismos de cuatro                  = 24 · Peb en +4
         *
         * Contestar el de 64 a un hilo de 32 no le escribe de mas: la
         * comprobacion de largo es EXACTA, asi que la llamada vuelve con
         * INFO_LENGTH_MISMATCH sobre un buffer que tenia el tamanio correcto.
         * El programa deduce que la clase no esta soportada — y el sintoma
         * manda a mirar la tabla de clases, que esta bien.
         *
         * `PebBaseAddress` no es un campo cualquiera: es COMO una muestra de
         * 32 bits encuentra su PEB sin exhibir `fs:[0x30]`, que es la
         * instruccion que todo el mundo mira. */
        reset();
        C.peb_base   = 0x00007FF700000000ull;   /* el de 64 */
        C.peb32_base = 0x0000000000021000ull;   /* el de 32 · los DOS existen */

        C.is32 = 0;
        chk(QIP(CURRENT_PROCESS, ProcessBasicInformation, BUF, 48, RLEN)
                == S_SUCCESS, "un llamador de 64 pide 48 y los recibe");
        chk(get64(BUF + 8) == C.peb_base, "con el PEB de 64 en +8");
        chk(QIP(CURRENT_PROCESS, ProcessBasicInformation, BUF, 24, RLEN)
                == S_LEN_MISMATCH, "…y 24 no le sirven");

        reset();
        C.peb_base   = 0x00007FF700000000ull;
        C.peb32_base = 0x0000000000021000ull;
        C.is32 = 1;
        chk(QIP(CURRENT_PROCESS, ProcessBasicInformation, BUF, 24, RLEN)
                == S_SUCCESS, "y uno de 32 pide 24 y los recibe");
        chk(get32(BUF + 4) == (uint32_t)C.peb32_base,
            "con el PEB DE 32 en +4 · en WoW64 un proceso tiene los DOS, y "
            "darle el de 64 le entrega una direccion que no le cabe en un "
            "registro");
        chk(get32(BUF + 24) == 0xEEEEEEEEu,
            "y lo que sigue a los 24 bytes NO se toca · ahi ya es pila suya");

        /* «¿Estoy bajo WoW64?» · la respuesta es la direccion del PEB de 32,
         * y era un cero declarado como pendiente hasta el Hito 7.  Un cero
         * ahi hace que el programa se crea nativo y lea todo con el layout
         * equivocado — el stub silencioso mas caro que quedaba aqui. */
        reset();
        C.peb32_base = 0x0000000000021000ull;
        C.is32 = 0;
        chk(QIP(CURRENT_PROCESS, ProcessWow64Information, BUF, 8, RLEN)
                == S_SUCCESS, "ProcessWow64Information contesta");
        chk(get64(BUF) == C.peb32_base,
            "…con el PEB DE 32 BITS · «estoy bajo WoW64» se responde con una "
            "direccion, no con un booleano");

        reset();
        C.peb32_base = 0;                   /* un x64 nativo NO tiene PEB32 */
        C.is32 = 0;
        chk(QIP(CURRENT_PROCESS, ProcessWow64Information, BUF, 8, RLEN)
                == S_SUCCESS, "y un proceso nativo tambien contesta");
        chk(get64(BUF) == 0,
            "…con cero, que ahi SI es la verdad · no hay PEB de 32 que dar");

        /* Los PVOID/HANDLE sueltos siguen la misma regla · un anti-depurador
         * de 32 bits que pregunta por su puerto recibia un error de TAMANIO,
         * y de ahi se deduce «no soportado». */
        reset();
        C.debug_port = 0;
        C.is32 = 1;
        chk(QIP(CURRENT_PROCESS, ProcessDebugPort, BUF, 4, RLEN) == S_SUCCESS,
            "ProcessDebugPort mide CUATRO para un llamador de 32");
        chk(QIP(CURRENT_PROCESS, ProcessDebugPort, BUF, 8, RLEN)
                == S_LEN_MISMATCH, "…y ocho no");
        C.is32 = 0;
        chk(QIP(CURRENT_PROCESS, ProcessDebugPort, BUF, 8, RLEN) == S_SUCCESS,
            "y OCHO para uno de 64 · el mismo campo, dos anchos");
    }

    grp("S · SIETE CLASES NUEVAS · las que una muestra usa para medir la maquina");
    {
        /* Cada una con su tamaño verificado contra las cabeceras del oraculo,
         * y todas del mismo tipo: aceptan un buffer MAS GRANDE y devuelven
         * siempre el tamaño real.  Tratarlas como fijas rechaza una llamada
         * legitima; tratarlas como variables acepta cualquier cosa. */
        reset();
        C.n_processors = 4;

        /* EL DEPURADOR DE KERNEL · los dos campos estan AL REVES uno del
         * otro, y esa es toda la trampa. */
        chk(QSI(SystemKernelDebuggerInformation, BUF, 2, RLEN) == S_SUCCESS,
            "SystemKernelDebuggerInformation contesta con sus DOS bytes");
        chk(get32(RLEN) == 2, "y el largo es 2");
        { uint8_t a = gm[BUF - GBASE], b = gm[BUF - GBASE + 1];
          chk(a == 0, "DebuggerEnabled = FALSE · no hay depurador de kernel");
          chk(b == 1,
              "y DebuggerNotPresent = TRUE · el campo esta NEGADO respecto "
              "del anterior, asi que copiarle el valor contesta «hay un "
              "depurador conectado» a una maquina limpia"); }
        chk(QSI(SystemKernelDebuggerInformation, BUF, 8, RLEN) == S_SUCCESS,
            "un buffer mas grande vale");
        chk(get32(RLEN) == 2, "…y el largo sigue siendo 2");
        chk(QSI(SystemKernelDebuggerInformation, BUF, 1, RLEN)
                == S_LEN_MISMATCH, "uno mas chico no");

        reset(); C.n_processors = 4;
        chk(QSI(SystemKernelDebuggerInformationEx, BUF, 3, RLEN) == S_SUCCESS,
            "la version Ex son TRES bytes");
        chk(gm[BUF - GBASE + 2] == 0,
            "y su tercer campo es `DebuggerPresent`, NO negado · la Ex "
            "invierte el sentido del ultimo campo respecto de la vieja, asi "
            "que reusar la estructura de dos y sumarle un byte contesta lo "
            "contrario justo donde importa");

        /* LA TOPOLOGIA · el numero sale del MISMO sitio que SystemBasic. */
        reset(); C.n_processors = 4;
        chk(QSI(SystemLogicalProcessorInformation, BUF, 6 * 32, RLEN)
                == S_SUCCESS, "SystemLogicalProcessorInformation contesta");
        chk(get32(RLEN) == 6 * 32,
            "cuatro nucleos + un nodo NUMA + un paquete, de 32 bytes cada "
            "uno · 32 y no 16: la union lleva un ULONGLONG[2] que la alinea "
            "a ocho, y contar la rama corta corre todas las entradas menos "
            "la primera");
        { uint32_t bits = 0;
          for (int i = 0; i < 6; ++i) {
              uint32_t rel = get32(BUF + (uint64_t)i * 32 + 8);
              if (rel != 0) continue;              /* RelationProcessorCore */
              uint64_t m = get64(BUF + (uint64_t)i * 32);
              for (; m; m >>= 1) bits += (uint32_t)(m & 1);
          }
          chk(bits == C.n_processors,
              "y los bits de las mascaras de tipo Core suman EXACTAMENTE el "
              "numero de procesadores · el oraculo lo cruza contra el que "
              "saco de SystemBasicInformation (info.c:1225), asi que dos "
              "registros del mismo hecho se veria desde afuera"); }

        /* LOS TIEMPOS POR PROCESADOR · la sonda del reloj. */
        reset(); C.n_processors = 2; C.uptime_100ns = 36000000000ull; /* 1 h */
        chk(QSI(SystemProcessorPerformanceInformation, BUF, 2 * 48, RLEN)
                == S_SUCCESS, "SystemProcessorPerformanceInformation contesta");
        chk(get32(RLEN) == 2 * 48,
            "48 bytes por procesador · con el relleno final que imponen los "
            "LARGE_INTEGER; contar 44 corre todas las entradas menos la "
            "primera");
        { uint64_t idle0 = get64(BUF), kern0 = get64(BUF + 8);
          uint64_t idle1 = get64(BUF + 48);
          chk(idle0 + kern0 == C.uptime_100ns,
              "ocioso + kernel = el UPTIME que daVE ya publica por otro lado "
              "· una maquina cuyo tiempo encendida no cuadra con lo que sus "
              "nucleos hicieron es un tell PEOR que un uptime corto, porque "
              "ninguna maquina real lo tiene");
          chk(idle1 == C.uptime_100ns,
              "y el segundo nucleo esta ocioso entero, que es literalmente "
              "cierto en esta caja"); }

        /* LA CUOTA DEL REGISTRO Y EL AJUSTE DEL RELOJ · los tamaños. */
        reset(); C.n_processors = 1;
        chk(QSI(SystemRegistryQuotaInformation, BUF, 16, RLEN) == S_SUCCESS,
            "SystemRegistryQuotaInformation son DIECISEIS bytes");
        chk(get32(RLEN) == 16,
            "…y no doce · el PVOID final alinea la estructura a ocho, asi "
            "que hay cuatro bytes de relleno tras el segundo ULONG");
        chk(QSI(SystemTimeAdjustmentInformation, BUF, 12, RLEN) == S_SUCCESS,
            "SystemTimeAdjustmentInformation son DOCE");
        chk(get32(BUF) == get32(BUF + 4),
            "TimeAdjustment y TimeIncrement coinciden · daVE no sincroniza "
            "con nada, y el incremento es SU periodo, no una constante");
        chk(gm[BUF - GBASE + 8] == 1, "y el ajuste esta DESACTIVADO");
    }

    grp("Q · pid → NOMBRE DE IMAGEN · un protocolo de cuatro pasos");
    {
        /* El buffer es de ENTRADA Y SALIDA, y NT contesta en cuatro pasos
         * distinguibles.  Fundirlos en «fallo» le quita al programa la unica
         * forma de saber si tiene que agrandar el buffer o si el pid no
         * estaba. */
        #define SPII 88u
        reset();
        C.pid = 3; C.image_name = "muestra.exe";

        /* Paso 0 · `ImageName.Length` tiene que venir en CERO, Y ESO SE
         * COMPRUEBA ANTES QUE EL PID.  El oraculo lo mide con un pid
         * inexistente Y un Length puesto, y exige INVALID_PARAMETER: el
         * ORDEN de las comprobaciones es observable. */
        put64(BUF, 0xDEADBEEFull);          /* pid que no existe */
        put32(BUF + 8, 0x00040004u);        /* Length = 4 (bajo), MaximumLength = 4 */
        put64(BUF + 16, DATA);
        chk(QSI(SPII, BUF, 24, RLEN) == 0xC000000Du,
            "con `Length` puesto: INVALID_PARAMETER · y NO INVALID_CID, "
            "aunque el pid tampoco exista · la comprobacion del campo de "
            "salida va PRIMERO");

        /* Paso 1 · el pid no existe. */
        put64(BUF, 0xDEADBEEFull);
        put32(BUF + 8, 0);
        put64(BUF + 16, 0);
        chk(QSI(SPII, BUF, 24, RLEN) == 0xC000000Bu,
            "un pid que no existe: INVALID_CID · no INVALID_PARAMETER y no "
            "INVALID_HANDLE · son tres respuestas distintas sobre tres "
            "preguntas distintas");
        chk(get32(RLEN) == 24, "y el largo de la estructura sale igual");
        chk(get32(BUF + 8) == 0, "sin tocar `ImageName`");

        /* Paso 2 · existe, pero no hay sitio · se dice CUANTO hace falta. */
        put64(BUF, 3);
        put32(BUF + 8, 0);
        put64(BUF + 16, 0);
        chk(QSI(SPII, BUF, 24, RLEN) == S_LEN_MISMATCH,
            "el pid propio con MaximumLength 0: INFO_LENGTH_MISMATCH");
        uint16_t maxl = (uint16_t)(get32(BUF + 8) >> 16);
        uint16_t len0 = (uint16_t)get32(BUF + 8);
        chk(len0 == 0, "`Length` queda en cero · todavia no se escribio nada");
        chk(maxl > 2 && (maxl & 1) == 0,
            "y `MaximumLength` dice cuanto hace falta · el nombre MAS los dos "
            "bytes del terminador");

        /* Paso 3 · hay sitio pero el Buffer no se puede escribir · el largo
         * YA sale puesto, porque se supo antes de intentar. */
        put64(BUF, 3);
        { uint32_t lm = ((uint32_t)maxl << 16); put32(BUF + 8, lm); }
        put64(BUF + 16, 0);                 /* Buffer NULL */
        chk(QSI(SPII, BUF, 24, RLEN) == 0xC0000005u,
            "con sitio y sin Buffer: ACCESS_VIOLATION");
        chk((uint16_t)get32(BUF + 8) == maxl - 2,
            "…pero `Length` YA salio puesto · el llamador se queda sabiendo "
            "cuanto medía aunque la escritura no se haya podido hacer");

        /* Paso 4 · y ahora si. */
        put64(BUF, 3);
        { uint32_t lm = ((uint32_t)maxl << 16); put32(BUF + 8, lm); }
        put64(BUF + 16, DATA);
        chk(QSI(SPII, BUF, 24, RLEN) == S_SUCCESS, "con todo puesto: exito");
        chk((uint16_t)get32(BUF + 8) == maxl - 2, "con su largo");
        chk(get32(DATA) == 0x005Cu || (get32(DATA) & 0xFFFFu) == 0x005Cu,
            "y el nombre empieza por `\\` · es la ruta del espacio de NT, la "
            "MISMA que devuelve ProcessImageFileName · dos rutas para un pid "
            "harian creer a un analista que hay dos imagenes");
    }

    grp("VM · `ProcessVmCounters` e `IoCounters` · LO QUE UN PROCESO DICE DE SI");
    {
        #define C_VM 3u
        #define C_IO 2u
        reset();
        /* TRES TAMAÑOS VALIDOS Y NINGUNO MAS · el largo viene CON el error,
         * porque es lo que el llamador usa para reintentar. */
        put32(RLEN, 0);
        chk(QIP(CURRENT_PROCESS, C_VM, BUF, 24, RLEN) == S_LEN_MISMATCH,
            "24 bytes no es un `VM_COUNTERS`");
        chk(get32(RLEN) == 88,
            "…y el largo sale igual · 88, que es el de la estructura corta");
        chk(QIP(CURRENT_PROCESS, C_VM, BUF, 46, RLEN) == S_LEN_MISMATCH, "46 tampoco");
        chk(QIP(CURRENT_PROCESS, C_VM, BUF, 88, RLEN) == S_SUCCESS, "88 si · `VM_COUNTERS`");
        chk(get32(RLEN) == 88, "y el largo lo confirma");
        chk(QIP(CURRENT_PROCESS, C_VM, BUF, 96, RLEN) == S_SUCCESS, "96 tambien · la `_EX`");

        /* `PrivateUsage` TIENE QUE SER IGUAL a `PagefileUsage` · el oraculo
         * lo comprueba tres veces (info.c:1914).  Son el mismo hecho con dos
         * nombres, y que se separen es justo lo que delata un contador
         * llevado aparte. */
        chk(get64(BUF + 72) == get64(BUF + 88),
            "`PagefileUsage` y `PrivateUsage` coinciden · son el mismo hecho");

        /* LOS NUMEROS SALEN DEL MODELO · se le da un VAD con una region
         * conocida y se comprueba que es ESA y no otra.  Un contador llevado
         * aparte pasaria esta prueba igual el dia que se separe del modelo;
         * comparar contra el tamaño exacto es lo que no. */
        static dave_vm_t VM;
        dave_vm_init(&VM, 0x10000, 0x7FFF0000);
        C.vm = &VM;
        uint64_t base = 0, size = 0x30000;
        chk(dave_vm_alloc(&VM, &base, &size, 0,
                          DAVE_MEM_RESERVE | DAVE_MEM_COMMIT,
                          DAVE_PAGE_READWRITE) == S_SUCCESS,
            "hay una region comprometida de 0x30000");
        chk(QIP(CURRENT_PROCESS, C_VM, BUF, 96, RLEN) == S_SUCCESS,
            "se consulta con el VAD puesto");
        chk(get64(BUF + 8) == 0x30000,
            "`VirtualSize` es EXACTAMENTE lo reservado · no un numero que "
            "alguien lleva aparte");
        chk(get64(BUF + 32) == 0x30000, "y `WorkingSetSize`, lo comprometido");
        chk(get64(BUF + 72) == 0x30000,
            "y `PagefileUsage`, lo comprometido PRIVADO · es el numero que "
            "crece cuando un binario se desempaqueta en memoria");
        chk(get32(BUF + 16) == 0x30000 / 4096,
            "y `PageFaultCount` no es cero · un cero ahi es una huella");

        /* `IO_COUNTERS` · el largo es EXACTO, ni prefijo ni sufijo. */
        put32(RLEN, 0);
        chk(QIP(CURRENT_PROCESS, C_IO, BUF, 24, RLEN) == S_LEN_MISMATCH, "24 no es `IO_COUNTERS`");
        chk(get32(RLEN) == 48, "y dice 48");
        chk(QIP(CURRENT_PROCESS, C_IO, BUF, 96, RLEN) == S_LEN_MISMATCH,
            "y 96 TAMPOCO · esta clase no acepta buffer de mas");
        chk(QIP(CURRENT_PROCESS, C_IO, BUF, 48, RLEN) == S_SUCCESS, "48 si");
        /* `OtherOperationCount` sale del contador del contexto · la propia
         * consulta de arriba no cuenta (no es E/S de archivos), asi que se
         * comprueba el CABLEADO con un valor puesto a mano. */
        C.n_io_other = 7;
        chk(QIP(CURRENT_PROCESS, C_IO, BUF, 48, RLEN) == S_SUCCESS, "se relee");
        chk(get64(BUF + 16) == 7,
            "`OtherOperationCount` sale del contador de verdad · abrir y "
            "consultar son E/S, y ningun proceso real tiene cero");
        chk(get64(BUF + 40) == 0,
            "y `OtherTransferCount` SI es cero · esas operaciones no mueven "
            "bytes de usuario, y un numero inventado ahi no cuadraria con "
            "las otras dos familias");
    }


    grp("CL · las clases que el oraculo pedia · y el LARGO POR PROCESADOR");
    {
        reset();
        /* `SYSTEM_CPU_INFORMATION` · 12 bytes, y la version `Emulation` es la
         * MISMA estructura vista desde el otro ancho. */
        chk(QSI(1u /*SystemCpuInformation*/, BUF, 12, RLEN) == S_SUCCESS,
            "`SystemCpuInformation` contesta");
        chk(get32(RLEN) == 12, "y mide 12");
        { uint16_t a; memcpy(&a, gm + (BUF - GBASE), 2);
          chk(a == 9, "arquitectura AMD64"); }
        chk(QSI(63u /*SystemEmulationProcessorInformation*/, BUF, 12, RLEN)
            == S_SUCCESS, "y la version `Emulation` contesta LO MISMO");
        chk(QSI(62u /*SystemEmulationBasicInformation*/, BUF, 64, RLEN)
            == S_SUCCESS, "igual que la `Basic`");

        /* `SYSTEM_INTERRUPT_INFORMATION` · el largo es POR PROCESADOR.
         * Tratarla como fija contesta el de uno y el llamador lee de mas en
         * los otros siete. */
        put32(RLEN, 0);
        chk(QSI(23u /*SystemInterruptInformation*/, BUF, 0, RLEN)
            == S_LEN_MISMATCH, "con cero dice que no");
        chk(get32(RLEN) == 4 * 24,
            "…y el largo es 24 POR PROCESADOR · con cuatro nucleos, 96");
        chk(QSI(23u, BUF, 4 * 24, RLEN) == S_SUCCESS, "y con ese largo, si");

        /* `ProcessTimes` · ningun proceso real lleva cero tiempo. */
        C.boot_time_100ns = 0x01D000000000000ull;
        C.uptime_100ns    = 300ull * 10000000ull;   /* cinco minutos */
        chk(QIP(CURRENT_PROCESS, 4u /*ProcessTimes*/, BUF, 32, RLEN) == S_SUCCESS,
            "`ProcessTimes` contesta");
        chk(get64(BUF) == C.boot_time_100ns, "`CreateTime` es el de la caja");
        chk(get64(BUF + 8) == 0,
            "`ExitTime` es CERO y es la verdad · el proceso esta vivo");
        chk(get64(BUF + 16) > 0 && get64(BUF + 24) > 0,
            "y ni el tiempo de nucleo ni el de usuario son cero · un proceso "
            "que no ejecuto nada es el tell mas facil de todos");
        chk(get64(BUF + 16) + get64(BUF + 24) == C.uptime_100ns,
            "los dos SUMAN el tiempo de la caja · dos relojes que no cierran "
            "delatan mejor que cualquiera de los dos");

        /* `ProcessHandleCount` · sale de CONTAR la tabla. */
        chk(QIP(CURRENT_PROCESS, 20u, BUF, 4, RLEN) == S_SUCCESS,
            "`ProcessHandleCount` contesta");
        chk(get32(BUF) == HT.n_open,
            "y es el numero que la tabla mantiene · no uno llevado aparte");
    }


    grp("QUOTA_LIMITS · cuatro numeros que NO se inventan");
    {
        reset();
        /* Los valores son los de Windows y no una eleccion: todo proceso
         * arranca con el mismo conjunto minimo de trabajo —204800 y 1413120
         * bytes, o sea 50 y 345 paginas— y sin limite de paginacion ni de
         * tiempo.  Poner ceros «porque daVE no tiene cuotas» le diria al
         * programa que no puede usar NADA de memoria, y hay codigo que
         * reacciona a eso. */
        chk(nt5("NtQueryInformationProcess", CURRENT_PROCESS, 1 /*QuotaLimits*/,
                BUF, 48, RLEN) == 0, "`ProcessQuotaLimits` contesta");
        chk(get32(RLEN) == 48, "y mide 48 · seis SIZE_T");
        chk(get64(BUF + 0) == 0 && get64(BUF + 8) == 0,
            "los dos limites de pool en cero · es lo que Windows devuelve "
            "para un proceso sin cuota de pool asignada");
        chk(get64(BUF + 16) == 204800, "MinimumWorkingSetSize = 204800");
        chk(get64(BUF + 24) == 1413120, "MaximumWorkingSetSize = 1413120");
        chk(get64(BUF + 32) == ~(uint64_t)0, "PagefileLimit sin limite");
        chk(get64(BUF + 40) == ~(uint64_t)0, "TimeLimit tampoco");

        /* LA LONGITUD SE COMPRUEBA EXACTA · es de las pocas clases donde NT
         * rechaza un buffer MAS GRANDE, y `ReturnLength` trae el bueno igual
         * para que el llamador sepa cuanto reservar. */
        chk(nt5("NtQueryInformationProcess", CURRENT_PROCESS, 1, BUF, 96, RLEN)
                == 0xC0000004u /*INFO_LENGTH_MISMATCH*/,
            "un buffer MAS GRANDE tambien se rechaza");
        chk(get32(RLEN) == 48, "y `ReturnLength` sigue diciendo 48");
        chk(nt5("NtQueryInformationProcess", CURRENT_PROCESS, 1, BUF, 47, RLEN)
                == 0xC0000004u, "y uno mas chico");
    }

    grp("RESERVAR UNA PILA SIN CREAR EL HILO");
    {
        reset();
        static dave_vm_t VM;
        dave_vm_init(&VM, 0x100000ull, 0x40000000ull);
        C.vm = &VM;

        /* PROCESS_STACK_ALLOCATION_INFORMATION · ReserveSize, ZeroBits y
         * StackBase, y el tercero es de SALIDA. */
        put64(BUF + 0, 0x100000);           /* ReserveSize */
        put64(BUF + 8, 0);                  /* ZeroBits    */
        put64(BUF + 16, 0xDEADBEEFull);     /* StackBase, veneno */
        chk(nt("NtSetInformationProcess", CURRENT_PROCESS, 41 /*ThreadStackAllocation*/,
               BUF, 24) == 0, "reserva una pila de 1 MB");
        uint64_t base = get64(BUF + 16);
        chk(base != 0xDEADBEEFull && base != 0, "y devuelve DONDE la puso");

        /* ES UNA RESERVA · nada comprometido.  Una region comprometida ahi le
         * diria al programa que ya puede escribir en su pila futura. */
        dave_vm_query_t q;
        chk(dave_vm_query(&VM, base, &q) == 0, "la region existe");
        chk(q.state == 0x2000u /*MEM_RESERVE*/,
            "y esta RESERVADA, no comprometida");
        chk(q.protect == 0, "con proteccion CERO · una reserva no tiene");
        chk(q.size == 0x100000, "y mide lo que se pidio");
        chk(q.alloc_base == base, "y su base es la que se devolvio");

        /* LA VARIANTE EX · cuatro ULONG delante (el nodo NUMA preferido y
         * tres reservados), asi que la estructura de verdad empieza en +16 y
         * el total mide 40. */
        memset(gm + (BUF - GBASE), 0, 64);
        put64(BUF + 16 + 0, 0x20000);
        put64(BUF + 16 + 16, 0xDEADBEEFull);
        chk(nt("NtSetInformationProcess", CURRENT_PROCESS, 41, BUF, 40) == 0,
            "la variante EX tambien");
        chk(get64(BUF + 16 + 16) != 0xDEADBEEFull,
            "y escribe la base en SU sitio · en +32, no en +16");

        /* LAS DOS LONGITUDES SON EXACTAS · un `>=` dejaria pasar una
         * estructura que no es ninguna de las dos formas. */
        chk(nt("NtSetInformationProcess", CURRENT_PROCESS, 41, BUF, 23) == 0xC0000004u,
            "23 no es ninguna de las dos");
        chk(nt("NtSetInformationProcess", CURRENT_PROCESS, 41, BUF, 25) == 0xC0000004u,
            "25 tampoco");
        chk(nt("NtSetInformationProcess", CURRENT_PROCESS, 41, BUF, 41) == 0xC0000004u,
            "ni 41");
        C.vm = 0;
    }

    printf("dave_info_unit · %d grupos · %s\n", groups, fails ? "FALLAS" : "OK");
    return fails ? 1 : 0;
}
