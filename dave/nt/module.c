/*
 * daVE · ntdll sintetizado · el porque esta en module.h.
 */
#include "module.h"
#include "../nt_table.h"
#include "../nt_syscalls.h"
#include "native/ntdll_native_blob.h"
#include <string.h>

/* ── ALIAS · un nombre mas para una direccion QUE YA EXISTE ───────────
 *
 * No toda exportacion de ntdll es una funcion distinta.  Algunas son DOS
 * NOMBRES DE LA MISMA DIRECCION, y eso no es un detalle interno: es
 * observable.  `GetProcAddress(ntdll,"RtlGetNativeSystemInformation")` y
 * `GetProcAddress(ntdll,"NtQuerySystemInformation")` devuelven el MISMO
 * puntero en Windows, y un binario que los compare lo ve.
 *
 * Comprobado sobre el ntdll de este disco (10.0.26100), leyendo su tabla
 * de exportaciones y no de memoria:
 *
 *   NtQuerySystemInformation        RVA 0x161470
 *   RtlGetNativeSystemInformation   RVA 0x161470   ← la misma
 *
 * Tenerlas como dos cosas distintas era el mismo defecto de siempre —
 * dos registros del mismo hecho — y costaba 251 aserciones de info.c en
 * un solo bucle: el test recorre las 256 clases llamando a las dos y
 * exige que contesten IGUAL.  Con una apuntando a «no implementada» no
 * coincidian en ninguna.
 *
 * En x64 nativo no hay diferencia que modelar: «native» y «emulada» son
 * la misma maquina.  La distincion solo existe bajo WoW64, y cuando el
 * hito 7 la traiga, ESTA es la linea que deja de ser un alias. */
static const struct { const char *name; const char *of; } ALIAS[] = {
    { "RtlGetNativeSystemInformation", "NtQuerySystemInformation" },
};
#define DAVE_N_ALIAS ((uint32_t)(sizeof(ALIAS) / sizeof(ALIAS[0])))

const char *dave_module_alias_of(const char *name)
{
    if (!name) return 0;
    for (uint32_t i = 0; i < DAVE_N_ALIAS; ++i)
        if (!strcmp(ALIAS[i].name, name)) return ALIAS[i].of;
    return 0;
}

static uint32_t g_notimpl_rva;
uint32_t dave_module_notimpl_rva(void) { return g_notimpl_rva; }

static void w16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v)
{ p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

long dave_module_stub_sysno(const uint8_t *img, size_t cap, uint32_t rva)
{
    if (!img || (size_t)rva + 12 > cap) return -1;
    const uint8_t *s = img + rva;
    if (s[0] != 0x4C || s[1] != 0x8B || s[2] != 0xD1) return -1;   /* mov r10,rcx */
    if (s[3] != 0xB8) return -1;                                   /* mov eax,imm32 */
    if (s[8] != 0x0F || s[9] != 0x05) return -1;                   /* syscall */
    if (s[10] != 0xC3) return -1;                                  /* ret */
    return (long)((uint32_t)s[4] | ((uint32_t)s[5] << 8) |
                  ((uint32_t)s[6] << 16) | ((uint32_t)s[7] << 24));
}

int dave_module_build_ntdll(uint8_t *img, size_t cap, uint64_t base,
                            uint32_t build, dave_module_info_t *out)
{ return dave_module_build_ntdll_ex(img, cap, base, build, 64, out); }

int dave_module_build_ntdll_ex(uint8_t *img, size_t cap, uint64_t base,
                               uint32_t build, int bits,
                               dave_module_info_t *out)
{
    const int is32 = (bits == 32);
    if (!img || cap < DAVE_MODULE_MIN_SIZE) return -1;
    if (out) memset(out, 0, sizeof(*out));

    const dave_syscall_build_t *b = dave_syscalls_for_build(build);
    if (!b) return -2;                     /* sin tabla de numeros · no se inventa */

    size_t ntab = 0;
    const dave_nt_entry_t *tbl = dave_nt_table(&ntab);
    if (!tbl || ntab == 0) return -3;

    memset(img, 0, cap);

    /* ── que se exporta ───────────────────────────────────────────────────
     * Solo lo que ES syscall en este build · ver la nota de module.h sobre
     * NtGetTickCount y NtQuerySystemTime. */
    static uint16_t idx[1024];
    static uint16_t sysno[1024];
    /* El NOMBRE de cada stub · sale de la tabla de daVE para lo modelado y,
     * en 64 bits, de las filas del build para el resto (ver abajo). */
    static const char *sname[1024];
    uint32_t n = 0, skipped = 0, w32k = 0, unmodeled = 0;
    for (size_t i = 0; i < ntab && n < 1024; ++i) {
        int found = -1;
        for (size_t k = 0; k < b->n; ++k)
            if (strcmp(b->rows[k].name, tbl[i].name) == 0) { found = (int)b->rows[k].sysno; break; }
        if (found < 0) {
            /* NO ESTAR EN ntdll TIENE DOS MOTIVOS DISTINTOS.
             *
             *   · es de WIN32K · `NtUserCreateWindowEx` y companyia viven en
             *     win32u.dll, y este modulo es ntdll: que no esten aqui es
             *     CORRECTO, no un hueco;
             *   · o es una exportacion que NO es syscall en x64
             *     (NtGetTickCount, NtQuerySystemTime · hallazgo F1).
             *
             * Contarlas juntas daba un numero con dos significados — el
             * defecto de siempre— y ademas rompio la asercion que vigila F1
             * en cuanto entraron las ventanas.  Se separan. */
            size_t wn = 0;
            const dave_raw_syscall_t *wr = dave_win32k_rows(&wn);
            int es_w32 = 0;
            for (size_t k = 0; k < wn; ++k)
                if (!strcmp(wr[k].name, tbl[i].name)) { es_w32 = 1; break; }
            if (es_w32) w32k++; else skipped++;
            continue;
        }
        idx[n] = (uint16_t)i;
        sysno[n] = (uint16_t)found;
        sname[n] = tbl[i].name;
        n++;
    }
    if (n == 0) return -4;
    /* K1 · TODAS LAS SYSCALLS DEL BUILD, no solo las que daVE modela.  El ntdll
     * de Windows exporta un stub por cada una, y una DLL real (kernelbase de
     * Wine: NtAccessCheck, NtAdjustGroupsToken, NtAllocateLocallyUniqueId…) las
     * importa por nombre.  Sin el stub la importacion caia al NOT_IMPLEMENTED
     * comun, sin numero y sin rastro; con el, la llamada llega al despacho por
     * su numero de Windows y, si daVE no la modela, se rechaza con
     * INVALID_SYSCALL y la traza dice «existe en Windows · sin modelar» — que
     * es la lista de lo que falta, medida por lo que los programas piden.
     * Solo 64 bits: el ntdll32 sigue con lo modelado (su tabla de WoW64). */
    if (!is32) {
        for (size_t k = 0; k < b->n && n < 1024; ++k) {
            int dup = 0;
            for (uint32_t j = 0; j < n; ++j) if (!strcmp(sname[j], b->rows[k].name)) { dup = 1; break; }
            if (dup) continue;
            idx[n] = 0xFFFF; sysno[n] = b->rows[k].sysno; sname[n] = b->rows[k].name; n++; unmodeled++;
        }
    }

    /* Orden alfabetico · AddressOfNames lo exige (busqueda binaria). */
    for (uint32_t i = 1; i < n; ++i) {
        uint16_t ki = idx[i], ks = sysno[i]; const char *kn = sname[i];
        int j = (int)i - 1;
        while (j >= 0 && strcmp(sname[j], kn) > 0) {
            idx[j + 1] = idx[j]; sysno[j + 1] = sysno[j]; sname[j + 1] = sname[j]; --j;
        }
        idx[j + 1] = ki; sysno[j + 1] = ks; sname[j + 1] = kn;
    }

    /* ── los stubs ────────────────────────────────────────────────────────*/
    uint32_t text_rva = DAVE_MODULE_TEXT_RVA;
    uint32_t text_size = n * DAVE_MODULE_STUB_SIZE;
    if ((size_t)text_rva + text_size > cap) return -5;
    if (text_rva + text_size > DAVE_MODULE_EDATA_RVA) return -5;   /* los stubs no pueden pisar .edata */
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t *s = img + text_rva + i * DAVE_MODULE_STUB_SIZE;
        int k;
        if (is32) {
            /* EL STUB DE 32 BITS · otra puerta y otra convencion.
             *
             *   mov eax, N
             *   lea edx, [esp+4]   ; saltea la direccion de retorno
             *   int 0x2E
             *   ret argc*4         ; stdcall · el callee limpia
             *
             * El `lea` no es adorno: al stub se llega con `call`, asi que en
             * `[esp]` hay una direccion de RETORNO y los argumentos empiezan
             * cuatro bytes mas arriba.  Y el `ret N` tampoco: sin el, la pila
             * del llamante queda con los argumentos puestos y la siguiente
             * llamada lee los de la anterior. */
            const dave_nt_entry_t *ent = dave_nt_by_name(sname[i]);
            uint16_t pop = (uint16_t)((ent ? ent->argc : 0) * 4);
            s[0] = 0xB8; w32(s + 1, sysno[i]);           /* mov eax, N      */
            s[5] = 0x8D; s[6] = 0x54; s[7] = 0x24; s[8] = 0x04; /* lea edx,[esp+4] */
            s[9] = 0xCD; s[10] = 0x2E;                   /* int 0x2E        */
            s[11] = 0xC2; w16(s + 12, pop);              /* ret argc*4      */
            k = 14;
        } else {
            s[0] = 0x4C; s[1] = 0x8B; s[2] = 0xD1;          /* mov r10, rcx */
            s[3] = 0xB8; w32(s + 4, sysno[i]);              /* mov eax, N    */
            s[8] = 0x0F; s[9] = 0x05;                        /* syscall      */
            s[10] = 0xC3;                                    /* ret          */
            k = 11;
        }
        /* El relleno hasta 16 es 0xCC (int3) y no 0x00 · caer en el relleno
         * por un salto mal calculado tiene que PARAR, no ejecutar `add
         * [rax],al` y seguir corrompiendo. */
        for (; k < DAVE_MODULE_STUB_SIZE; ++k) s[k] = 0xCC;
    }

    /* ── exportaciones con CODIGO DE VERDAD, no stubs de syscall ──────────
     *
     * Hay funciones de ntdll que NO son syscalls: se ejecutan en usuario.
     *
     * La mayoria ya NO se escriben aqui.  Se COMPILAN — ver
     * dave/nt/native/ntdll_native.c — y llegan como un blob que se copia tal
     * cual unos renglones mas abajo.  Escribir codigo maquina a mano alcanzo
     * para dos funciones y no escala: `reg.c` del oraculo se detenia en su
     * primera linea pidiendo RtlCreateUnicodeStringFromAsciiz, y detras venian
     * seis mas.
     *
     * Lo que queda a mano es lo que NO conviene compilar: el stub de «no
     * implementada», que son seis bytes y tiene que estar aunque el blob
     * falte, y RtlImageNtHeader, que es aritmetica pura sobre una cabecera y
     * cuya version a mano ya tiene su prueba de mutacion. */
    /* El stub de «no implementada» · b8 02 00 00 c0 · c3
     *   mov eax, 0xC0000002   (STATUS_NOT_IMPLEMENTED)
     *   ret
     * Es la unica exportacion que NO corresponde a una funcion de Windows: es
     * el destino de las importaciones que el cargador no sabe resolver.  Lleva
     * un nombre que ningun ntdll real exporta, justo para que se note. */
    static const uint8_t NOT_IMPL[] = { 0xB8, 0x02, 0x00, 0x00, 0xC0, 0xC3 };
    /* …y su gemelo de 32 bits · MISMOS BYTES, y eso NO es una coincidencia
     * afortunada: `B8 imm32` y `C3` codifican igual en los dos anchos.
     *
     * Lo que si cambia es la pila.  En stdcall el callee limpia, y este stub
     * no sabe cuantos argumentos le pasaron —si lo supiera, la importacion se
     * habria podido resolver— asi que vuelve SIN limpiar.  El llamante queda
     * con sus argumentos puestos.  Es una divergencia, y es la menos mala:
     * Windows directamente se NIEGA a arrancar el proceso, y un proceso que
     * no arranca no dice nada sobre la muestra. */

    /* RtlImageNtHeader(Base en rcx) → PIMAGE_NT_HEADERS, o NULL.
     *
     * No es una syscall: es aritmetica sobre la cabecera de un modulo que YA
     * esta mapeado, y se ejecuta entera en usuario.  Se emite como codigo por
     * el mismo motivo que RtlInitUnicodeString — exportarla como stub de
     * syscall inventaria una diferencia que un binario puede medir.
     *
     * Estaba atada al stub de «no implementada», y eso no fallaba una
     * asercion: devolvia 0xC0000002 en eax, el test lo tomaba por un puntero
     * y leia `nt->OptionalHeader.MajorSubsystemVersion` en 0xC000004A.  La
     * direccion del fault era literalmente esa.  Treinta funciones de prueba
     * detras.
     *
     *   48 85 c9              test rcx,rcx
     *   74 18                 je   fail
     *   66 81 39 4d 5a        cmpw [rcx],0x5A4D      ¿«MZ»?
     *   75 11                 jne  fail
     *   8b 41 3c              mov  eax,[rcx+0x3C]    e_lfanew
     *   48 98                 cdqe                   ← SIGNO, no cero
     *   48 01 c8              add  rax,rcx
     *   81 38 50 45 00 00     cmpl [rax],0x00004550  ¿«PE\0\0»?
     *   75 01                 jne  fail
     *   c3                    ret
     * fail:
     *   31 c0                 xor  eax,eax
     *   c3                    ret
     *
     * El `cdqe` es lo que importa y lo que es facil de perder: `e_lfanew` es
     * un LONG con signo.  Ampliarlo a cero funciona para todo PE sensato y
     * deja de funcionar exactamente cuando alguien pone un e_lfanew negativo
     * a proposito — o sea, en la muestra que uno queria analizar. */
    static const uint8_t RTL_IMAGE_NT_HDR[] = {
        0x48,0x85,0xC9,
        0x74,0x18,
        0x66,0x81,0x39,0x4D,0x5A,
        0x75,0x11,
        0x8B,0x41,0x3C,
        0x48,0x98,
        0x48,0x01,0xC8,
        0x81,0x38,0x50,0x45,0x00,0x00,
        0x75,0x01,
        0xC3,
        0x31,0xC0,
        0xC3
    };

    /* Funciones que EXISTEN en un ntdll real pero NO son syscalls · se
     * ejecutan en usuario.  daVE todavia no las implementa, asi que se
     * exportan apuntando al stub de «no implementada».
     *
     * Exportarlas es MAS fiel que no hacerlo: en Windows `GetProcAddress` las
     * encuentra, asi que devolver NULL seria la divergencia.  Y devolver NULL
     * tenia ademas un coste concreto — info.c llamaba al puntero igual y la
     * corrida moria en la direccion 0, perdiendo las 2770 aserciones que
     * venian detras.
     *
     * Cada nombre esta COMPROBADO contra la tabla de exportaciones del ntdll
     * real de este disco, no escrito de memoria. */
    static const char *const NOT_IMPL_EXPORTS[] = {
        /* ── LAS Rtl* QUE EL ORACULO RESUELVE POR NOMBRE ──────────────────
         *
         * Mismo caso que las Nt* de `nt_table.c`: las suites las resuelven
         * con `GetProcAddress` y llaman sin comprobar, asi que un nombre
         * ausente es un salto a la direccion 0 y la corrida entera perdida.
         *
         * Aqui NO van implementadas: van al stub que contesta
         * STATUS_NOT_IMPLEMENTED, que es una respuesta medida en su linea.
         *
         * Y queda dicho lo que NO cubre: las que devuelven BOOLEAN reciben el
         * 0xC0000002 del stub en `eax`, que leido como BOOLEAN es «si».  Para
         * `RtlAcquireResourceExclusive` eso significa que el test cree haber
         * tomado un lock que no existe.  Es peor que un cero y mejor que un
         * salto a cero, y se arregla implementandolas — no cambiando el stub,
         * que para las que devuelven NTSTATUS esta bien. */
        "RtlInitializeResource",
        "RtlDeleteResource",
        "RtlAcquireResourceShared",
        "RtlAcquireResourceExclusive",
        "RtlReleaseResource",
        "RtlIsEcCode",
        /* `NtQuerySystemTime` y `NtGetTickCount` ESTAN en la tabla Nt* y aun
         * asi no se exportaban.
         *
         * No era un olvido: en x64 no son syscalls — son `jmp` a codigo de
         * usuario que lee `KUSER_SHARED_DATA` (ver nt_table.c).  Por eso no
         * tienen numero en el build 26100 y el constructor las salta, que es
         * correcto.  Pero ntdll SI las exporta.
         *
         * No exportarlas es ademas un TELL: cualquier packer resuelve
         * `NtGetTickCount` y en Windows le sale un puntero.  Resistir el
         * fingerprinting es lo que el goal pide, y la superficie de NOMBRES
         * cuenta tanto como la de respuestas.
         *
         * La version fiel son cinco instrucciones que leen la pagina, y no se
         * puede escribir todavia porque daVE no la mapea — el mismo requisito
         * del Hito 5 ya anotado (docs/dave-findings.md F1).  Rutearlas por el
         * kernel «para que funcionen» seria contestar por un camino que
         * Windows no usa: un hook de TIMING se aplicaria aqui y no en la
         * pagina, y esa diferencia es observable. */
    };
    const uint32_t n_notimpl = (uint32_t)(sizeof(NOT_IMPL_EXPORTS) /
                                          sizeof(NOT_IMPL_EXPORTS[0]));

    /* Los alias apuntan a exportaciones del BLOB, que no existe en 32 bits. */
    const uint32_t n_alias = is32 ? 0 : DAVE_N_ALIAS;

    /* UNA sola tabla y un INDICE DE ARRANQUE · el ntdll de 32 bits emite
     * solo la ultima entrada.  Dos tablas se separarian en cuanto alguien
     * agregara una funcion nativa a la de 64 y se olvidara de la otra; con un
     * indice, agregar una la deja automaticamente fuera del ntdll32, que es
     * lo correcto porque el codigo es de 64 bits. */
    static const struct { const char *name; const uint8_t *code; uint32_t len; }
    NATIVE_ALL[] = {
        { "RtlImageNtHeader", RTL_IMAGE_NT_HDR, (uint32_t)sizeof(RTL_IMAGE_NT_HDR) },
        /* La ULTIMA tiene que ser esta · `nat_off[n_native-1]` es su RVA. */
        { "DaveNotImplemented",   NOT_IMPL,    (uint32_t)sizeof(NOT_IMPL) },
    };
    const uint32_t nat_all = (uint32_t)(sizeof(NATIVE_ALL) / sizeof(NATIVE_ALL[0]));
    const uint32_t nat_first = is32 ? (nat_all - 1) : 0;
    #define NATIVE(i) NATIVE_ALL[nat_first + (i)]
    /* EL CODIGO NATIVO ES DE 64 BITS · casi todo el no va en el ntdll de 32.
     *
     * `RTL_IMAGE_NT_HDR` esta escrito a mano en x86-64 y el blob compilado
     * tambien.  Emitirlos en un ntdll32 pondria exportaciones que al llamarse
     * ejecutarian instrucciones de otro ancho — y eso no falla: hace otra
     * cosa.
     *
     * La EXCEPCION es el stub de «no implementada», que si tiene que estar en
     * los dos: es el destino de toda importacion que el cargador no sabe
     * resolver, y sin el la IAT quedaria en cero — o sea un salto a la
     * direccion 0 la primera vez que el programa la use.  Por eso hay una
     * version de 32 bits, y se emite PRIMERA para que `NATIVE[n_native-1]`
     * siga siendo ella en los dos anchos. */
    const uint32_t n_native = nat_all - nat_first;

    /* ── EL BLOB COMPILADO ────────────────────────────────────────────────
     *
     * Se copia tal cual · va enlazado a `base + DAVE_MODULE_NATIVE_RVA`, asi
     * que no lleva reubicaciones.  Eso funciona porque daVE no le pone ASLR a
     * su ntdll, que es una divergencia que ya estaba anotada; aqui se cobra.
     *
     * Si el blob no cupiera se ABORTA la construccion en vez de dejarlo
     * afuera: un ntdll al que le faltan las Rtl* arranca igual y falla mucho
     * despues, en la primera cadena que alguien intente crear. */
    if (!is32) {
        if ((size_t)DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_BLOB_SIZE > cap) return -7;
        memcpy(img + DAVE_NATIVE_BLOB_RVA, DAVE_NATIVE_BLOB, DAVE_NATIVE_BLOB_SIZE);
    }

    /* La IAT hecha a mano · module.c la rellena porque es quien sabe donde
     * quedaron los stubs.  El ORDEN es el contrato, y esta escrito en el enum
     * de ntdll_native.c: agregar una en el medio las corre todas. */
    if (!is32) {
        static const char *const IMP[] = {
            "NtAllocateVirtualMemory",   /* DN_IMP_AllocVM */
            "NtFreeVirtualMemory",       /* DN_IMP_FreeVM  */
            "NtOpenKey",                 /* DN_IMP_OpenKey */
            "NtCreateKey",               /* DN_IMP_CreateKey */
            "NtContinue",                /* DN_IMP_Continue  */
            "NtRaiseException",          /* DN_IMP_RaiseException */
            "NtQueryValueKey",           /* DN_IMP_QueryValueKey  */
            "NtSetValueKey",             /* DN_IMP_SetValueKey    */
            "NtDeleteValueKey",          /* DN_IMP_DeleteValueKey */
            "NtClose",                   /* DN_IMP_Close          */
            "NtEnumerateValueKey",       /* DN_IMP_EnumValueKey   */
            "NtDelayExecution",          /* DN_IMP_Delay          */
            "NtCreateThreadEx",          /* DN_IMP_CreateThread   */
            "NtQueryInformationThread",  /* DN_IMP_QueryThread    */
            "NtTerminateThread",         /* DN_IMP_TerminateThread */
            "NtTerminateProcess",        /* DN_IMP_TerminateProcess */
            "NtQueryPerformanceCounter", /* DN_IMP_QueryPerf */
            "NtInitializeNlsFiles",      /* DN_IMP_InitNls */
            "NtOpenFile",                /* DN_IMP_OpenFile */
            "NtReadFile",                /* DN_IMP_ReadFile */
            "NtQueryInformationFile",    /* DN_IMP_QueryInfoFile */
            "NtQuerySystemInformation",  /* DN_IMP_QuerySysInfo · la zona horaria sale de info.c, una sola fuente */
            "NtQueryAttributesFile",     /* DN_IMP_QueryAttr · RtlDoesFileExists_U y la busqueda de rutas */
            /* el pool de hilos (Tp*, RtlQueueWorkItem, RtlRegisterWait, timers) · bloquearse de verdad, no girar */
            "NtCreateSemaphore",         /* DN_IMP_CreateSem */
            "NtReleaseSemaphore",        /* DN_IMP_ReleaseSem */
            "NtCreateEvent",             /* DN_IMP_CreateEvent */
            "NtSetEvent",                /* DN_IMP_SetEvent */
            "NtWaitForSingleObject",     /* DN_IMP_Wait1 */
            "NtWaitForMultipleObjects",  /* DN_IMP_WaitN */
            "NtReleaseMutant",           /* DN_IMP_ReleaseMutant */
            /* lote 11 · objetos de seguridad, RtlImpersonateSelf y la interfaz de depurador */
            "NtOpenProcessToken",        /* DN_IMP_OpenProcTok */
            "NtQueryInformationToken",   /* DN_IMP_QueryTok */
            "NtDuplicateToken",          /* DN_IMP_DupTok */
            "NtSetInformationThread",    /* DN_IMP_SetInfoThr */
            "NtCreateDebugObject",       /* DN_IMP_MkDbg */
            "NtDebugActiveProcess",      /* DN_IMP_DbgActive */
            "NtWaitForDebugEvent",       /* DN_IMP_DbgWait */
            "NtDebugContinue",           /* DN_IMP_DbgCont */
            "NtRemoveProcessDebug",      /* DN_IMP_DbgRemove */
        };
        uint8_t *itbl = img + DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_IMP_OFF;
        for (uint32_t i = 0; i < sizeof(IMP) / sizeof(IMP[0]); ++i) {
            uint32_t k = 0;
            for (; k < n; ++k) if (!strcmp(sname[k], IMP[i])) break;
            /* Si una importacion no existe se ABORTA · dejarla en cero haria
             * que el codigo compilado salte a la direccion 0 la primera vez
             * que alguien pida una cadena, y el fault no diria de donde
             * viene. */
            if (k == n) return -8;
            w64(itbl + i * 8, base + text_rva + k * DAVE_MODULE_STUB_SIZE);
        }
    }

    uint32_t nat_rva = (text_rva + text_size + 15u) & ~15u;
    uint32_t nat_off[8];
    uint32_t wow_stub_rva = 0, wow_var_rva = 0;
    {
        uint32_t at = nat_rva;
        for (uint32_t i = 0; i < n_native; ++i) {
            if ((size_t)at + NATIVE(i).len > cap) return -5;
            memcpy(img + at, NATIVE(i).code, NATIVE(i).len);
            nat_off[i] = at;
            at = (at + NATIVE(i).len + 15u) & ~15u;
        }

        /* ── HITO 7 · LA PUERTA DE WoW64 ──────────────────────────────────
         *
         * En Windows, un stub de syscall de 32 bits bajo WoW64 NO ejecuta
         * `int 0x2E`: llama por un trampolin, y llega a el de dos maneras
         * que apuntan al MISMO sitio —
         *
         *     call dword ptr fs:[0xC0]          ; TEB32->WOW32Reserved
         *     call dword ptr [ntdll!Wow64Transition]
         *
         * Las dos importan para analizar, y por la misma razon: son el camino
         * documentado por el que codigo de 32 bits alcanza el kernel, y por
         * eso son tambien el camino que una muestra usa cuando quiere
         * ejecutar en 64 bits desde un proceso de 32 («Heaven's Gate»).  Un
         * binario que LEE `fs:[0xC0]` esta haciendo algo que un programa
         * normal no hace nunca.
         *
         * DOS COSAS DISTINTAS, Y CONFUNDIRLAS NO FALLA · HACE OTRA COSA
         *
         * `Wow64Transition` no es codigo: es un `PVOID` que CONTIENE la
         * direccion del trampolin, y el llamador hace una llamada INDIRECTA a
         * traves de el.  Exportar el trampolin bajo ese nombre haria que el
         * programa leyera los primeros cuatro bytes del trampolin y saltara
         * ahi — a una direccion compuesta por opcodes.
         *
         * QUE HACE EL TRAMPOLIN EN daVE
         *
         * En Windows salta a modo de 64 bits.  Aca la puerta ya es `int 0x2E`
         * y el llamador dejo `eax` y `edx` puestos antes del `call`, asi que
         * el trampolin son tres bytes:
         *
         *     int 0x2E
         *     ret
         *
         * Y el `ret` es el del trampolin, no el del stub: el stub sigue
         * teniendo su `ret argc*4` para limpiar la pila del llamante, porque
         * la convencion sigue siendo stdcall. */
        if (is32) {
            static const uint8_t WOW_STUB[] = { 0xCD, 0x2E, 0xC3 };
            if ((size_t)at + sizeof(WOW_STUB) > cap) return -5;
            memcpy(img + at, WOW_STUB, sizeof(WOW_STUB));
            wow_stub_rva = at;
            at = (at + (uint32_t)sizeof(WOW_STUB) + 15u) & ~15u;

            /* La VARIABLE · cuatro bytes con la direccion ABSOLUTA del
             * trampolin.  Absoluta y no RVA porque es lo que el programa
             * mete en un registro y llama, y daVE no le pone ASLR a su ntdll
             * (divergencia ya anotada; aqui se cobra otra vez). */
            if ((size_t)at + 4 > cap) return -5;
            w32(img + at, (uint32_t)(base + wow_stub_rva));
            wow_var_rva = at;
            at = (at + 4 + 15u) & ~15u;
        }
        text_size = at - text_rva;
    }

    /* ── el directorio de exportaciones ───────────────────────────────────
     * IMAGE_EXPORT_DIRECTORY (40 B) · AddressOfFunctions (4*n) ·
     * AddressOfNames (4*n) · AddressOfNameOrdinals (2*n) · los nombres. */
    const uint32_t n_blob = is32 ? 0 : (uint32_t)(sizeof(DAVE_NATIVE_EXPORTS) /
                                       sizeof(DAVE_NATIVE_EXPORTS[0]));
    /* `Wow64Transition` se exporta como DATO · es una exportacion mas en la
     * tabla, y eso es exactamente lo que es en el ntdll de Windows. */
    const uint32_t n_wow = is32 ? 1u : 0u;
    uint32_t total = n + n_native + n_notimpl + n_alias + n_blob + n_wow;
    uint32_t ed = DAVE_MODULE_EDATA_RVA;
    uint32_t afun = ed + 40;
    uint32_t anam = afun + total * 4;
    uint32_t aord = anam + total * 4;
    uint32_t strs = aord + total * 2;
    uint32_t p = strs;

    /* El nombre del modulo va primero · `Name` del directorio lo apunta y
     * GetModuleHandleA/las herramientas lo leen de ahi. */
    uint32_t modname_rva = p;
    static const char MODNAME[] = "ntdll.dll";
    if ((size_t)p + sizeof(MODNAME) > cap) return -5;
    memcpy(img + p, MODNAME, sizeof(MODNAME));
    p += (uint32_t)sizeof(MODNAME);

    /* Las nativas se MEZCLAN en el orden alfabetico, no se pegan al final ·
     * AddressOfNames tiene que salir ordenado ENTERO o la busqueda binaria
     * falla justo en las que se agregaron. */
    /* 512 stubs de syscall y hasta 512 mas entre nativas, blob, alias y el
     * stub comun: el blob paso de 165 a 276 exportaciones con K1 (lo que
     * kernelbase y companyia importan) y la tabla vieja (544) se quedaba
     * corta SIN decirlo —se caia la sintesis entera, «no se pudo sintetizar
     * ntdll» en cada caja. */
    /* 2048 · el blob paso de 412 a 544 exportaciones con el pool de hilos y lo que kernel32 reenvia, y 488 stubs + 544 ya no
     * entraban en 1024.  Y el desborde tiene su PROPIO codigo (-10): con el mismo -9 que el nombre duplicado, «no se pudo sintetizar
     * ntdll» no decia cual de los dos era. */
#define DAVE_MODULE_MAX_EXPORTS 2048
    static const char *names[DAVE_MODULE_MAX_EXPORTS];
    static uint32_t    rvas[DAVE_MODULE_MAX_EXPORTS];
    if ((size_t)n + n_native + n_notimpl + n_blob + n_alias + (n_wow ? 1u : 0u) > DAVE_MODULE_MAX_EXPORTS) return -10;
    for (uint32_t i = 0; i < n; ++i) {
        names[i] = sname[i];
        rvas[i]  = text_rva + i * DAVE_MODULE_STUB_SIZE;
    }
    for (uint32_t i = 0; i < n_native; ++i) {
        names[n + i] = NATIVE(i).name;
        rvas[n + i]  = nat_off[i];
    }
    /* Todas al MISMO stub · comparten codigo porque comparten respuesta. */
    for (uint32_t i = 0; i < n_notimpl; ++i) {
        names[n + n_native + i] = NOT_IMPL_EXPORTS[i];
        rvas[n + n_native + i]  = nat_off[n_native - 1];
    }
    /* El alias NO copia codigo · busca la RVA que ya se emitio y la repite.
     * Si el nombre apuntado no esta en la tabla se ABORTA la construccion:
     * un alias que resuelve a 0 seria peor que no exportarlo. */
    /* Las del blob · nombre y offset salen de la tabla de exportaciones del
     * PE recien enlazado (ver el script), no de una lista escrita al lado. */
    for (uint32_t i = 0; i < n_blob; ++i) {
        names[n + n_native + n_notimpl + i] = DAVE_NATIVE_EXPORTS[i].name;
        rvas[n + n_native + n_notimpl + i]  =
            DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_EXPORTS[i].off;
    }
    for (uint32_t i = 0; i < n_alias; ++i) {
        uint32_t k = 0;
        for (; k < n; ++k) if (!strcmp(sname[k], ALIAS[i].of)) break;
        if (k == n) return -6;
        names[n + n_native + n_notimpl + n_blob + i] = ALIAS[i].name;
        rvas[n + n_native + n_notimpl + n_blob + i]  = text_rva + k * DAVE_MODULE_STUB_SIZE;
    }
    if (n_wow) {
        names[n + n_native + n_notimpl + n_blob + n_alias] = "Wow64Transition";
        rvas [n + n_native + n_notimpl + n_blob + n_alias] = wow_var_rva;
    }
    /* NINGUN NOMBRE DOS VECES.
     *
     * Paso: `RtlNtStatusToDosError` estaba en la lista de «no implementadas»
     * y al COMPILARLA quedo tambien en el blob — dos entradas con el mismo
     * nombre, una apuntando al stub que dice que no y otra a la funcion de
     * verdad.  Cual gana depende del orden, o sea de nada.
     *
     * Lo cazo el test del orden alfabetico (dos iguales no son «estrictamente
     * creciente»), pero eso solo si alguien lo corre.  Que el constructor se
     * niegue es mas barato y llega antes. */
    for (uint32_t i = 0; i < total; ++i)
        for (uint32_t j = i + 1; j < total; ++j)
            if (!strcmp(names[i], names[j])) return -9;

    for (uint32_t i = 1; i < total; ++i) {
        const char *kn = names[i]; uint32_t kr = rvas[i];
        int j = (int)i - 1;
        while (j >= 0 && strcmp(names[j], kn) > 0)
        { names[j + 1] = names[j]; rvas[j + 1] = rvas[j]; --j; }
        names[j + 1] = kn; rvas[j + 1] = kr;
    }

    for (uint32_t i = 0; i < total; ++i) {
        const char *nm = names[i];
        size_t l = strlen(nm) + 1;
        if ((size_t)p + l > cap) return -5;
        memcpy(img + p, nm, l);
        w32(img + anam + i * 4, p);
        w32(img + afun + i * 4, rvas[i]);
        /* El ordinal que va en AddressOfNameOrdinals es el INDICE dentro de
         * AddressOfFunctions, no el ordinal publico.  Confundirlos hace que
         * GetProcAddress devuelva la funcion de al lado — y eso no falla:
         * ejecuta otra cosa. */
        w16(img + aord + i * 2, (uint16_t)i);
        p += (uint32_t)l;
    }

    w32(img + ed + 12, modname_rva);
    w32(img + ed + 16, 1);          /* Base · el primer ordinal publico */
    w32(img + ed + 20, total);      /* NumberOfFunctions */
    w32(img + ed + 24, total);      /* NumberOfNames */
    w32(img + ed + 28, afun);
    w32(img + ed + 32, anam);
    w32(img + ed + 36, aord);

    /* EL TAMAÑO TIENE QUE CUBRIR EL BLOB.
     *
     *  va contando lo que se emite en orden, y el blob compilado NO esta
     * en ese orden: vive en una RVA fija, por encima de todo.  Sin este
     * maximo la imagen decia medir 20 KiB, la caja mapeaba esos 20 KiB, y el
     * blob quedaba fuera — el primer binario que pidiera una cadena saltaria
     * a memoria sin mapear.  Y no lo habria dicho ninguna asercion de las de
     * construir: el modulo se construye igual de bien. */
    uint32_t end_blob = is32 ? 0 : (DAVE_NATIVE_BLOB_RVA + DAVE_NATIVE_BLOB_VSIZE);
    uint32_t size_of_image = ((p > end_blob ? p : end_blob) + 0xFFFu) & ~0xFFFu;
    if (size_of_image > cap) return -5;

    /* ── las cabeceras ────────────────────────────────────────────────────*/
    img[0] = 'M'; img[1] = 'Z';
    w32(img + 0x3C, 0x80);
    uint8_t *pe = img + 0x80;
    pe[0] = 'P'; pe[1] = 'E';
    /* LA CABECERA, PARAMETRIZADA · las mismas diferencias que el PARSER ya
     * conocia, escritas del otro lado.  Que las dos listas coincidan no es
     * casualidad: es el mismo formato leido y escrito. */
    const uint16_t opt_size = is32 ? 224 : 240;
    const uint32_t off_ndirs = is32 ? 92 : 108;
    const uint32_t off_dirs  = is32 ? 96 : 112;
    const uint16_t nsec = is32 ? 2 : 3;   /* sin `.dnat` en 32 bits */
    w16(pe + 4, is32 ? 0x014C : 0x8664);            /* Machine */
    w16(pe + 6, nsec);
    w16(pe + 20, opt_size);
    w16(pe + 22, is32 ? 0x2102 : 0x2022);  /* DLL|EXEC|(32BIT|LARGE_ADDRESS) */
    uint8_t *opt = pe + 24;
    w16(opt, is32 ? 0x010B : 0x020B);
    w32(opt + 16, 0);               /* AddressOfEntryPoint · un ntdll sintetico
                                     * no tiene DllMain: no hay nada que correr
                                     * y poner una direccion falsa seria invitar
                                     * al cargador a saltar a ella. */
    if (is32) w32(opt + 28, (uint32_t)base);
    else      w64(opt + 24, base);
    w32(opt + 32, 0x1000);          /* SectionAlignment */
    w32(opt + 36, 0x200);           /* FileAlignment */
    w16(opt + 40, 10);              /* MajorOperatingSystemVersion */
    w32(opt + 56, size_of_image);
    w32(opt + 60, 0x400);           /* SizeOfHeaders */
    w16(opt + 68, 3);
    w32(opt + off_ndirs, 16);       /* NumberOfRvaAndSizes */
    w32(opt + off_dirs, ed);        /* DataDirectory[0] · EXPORT */
    w32(opt + off_dirs + 4, p - ed);

    uint8_t *sec = opt + opt_size;
    memcpy(sec, ".text\0\0\0", 8);
    w32(sec + 8, text_size);
    w32(sec + 12, text_rva);
    w32(sec + 16, text_size);
    w32(sec + 20, text_rva);
    w32(sec + 36, 0x60000020);      /* CODE | EXECUTE | READ */
    sec += 40;
    memcpy(sec, ".edata\0\0", 8);
    w32(sec + 8, p - ed);
    w32(sec + 12, ed);
    w32(sec + 16, p - ed);
    w32(sec + 20, ed);
    w32(sec + 36, 0x40000040);      /* INITIALIZED_DATA | READ */
    sec += 40;

    /* ── LA TERCERA SECCION · el blob compilado ───────────────────────────
     *
     * Sin ella el blob esta EN el buffer pero fuera de toda seccion, y el
     * plan de mapeo va por secciones: la caja mapeaba .text y .edata, y el
     * primer binario que llamara a RtlInitUnicodeString saltaba a una pagina
     * sin mapear.  El fault decia `faultIP=0x7ffe000200bb ifetch=1` — la
     * direccion exacta de la funcion, y ni una palabra sobre secciones.
     *
     * Va EJECUTABLE y ESCRIBIBLE: ejecutable porque es codigo, y escribible
     * porque lleva adentro la tabla de importaciones y el estado del monton.
     * Un ntdll real tiene eso en secciones separadas y daVE no: queda
     * ANOTADO, porque una pagina de codigo escribible es justo lo que un
     * detector de W^X marcaria — y aqui la marca seria correcta. */
    if (is32) goto secs_done;   /* el blob compilado es de 64 bits */
    memcpy(sec, ".dnat\0\0\0", 8);
    /* VirtualSize incluye el .bss · SizeOfRawData solo lo que hay en el
     * buffer.  Es la distincion de siempre del formato PE, y aqui hace falta
     * de verdad: `dn_arena` vive en .bss, y declarar solo los bytes copiados
     * hace que la caja mapee de menos y que la primera llamada que toque una
     * estatica falle LEYENDO justo detras del blob. */
    w32(sec + 8,  DAVE_NATIVE_BLOB_VSIZE);
    w32(sec + 12, DAVE_NATIVE_BLOB_RVA);
    w32(sec + 16, DAVE_NATIVE_BLOB_SIZE);
    w32(sec + 20, DAVE_NATIVE_BLOB_RVA);
    w32(sec + 36, 0xE0000020);      /* CODE | EXECUTE | READ | WRITE */

secs_done:
    /* EL STUB DE «NO IMPLEMENTADA» ES CODIGO DE 64 BITS.
     *
     * En un ntdll32 no se emite, asi que no hay RVA que publicar — y NO se
     * pisa el del ntdll de 64, que la caja sigue usando para atar sus
     * importaciones.  Ponerlo en cero aqui haria que un binario de 64 bits
     * construido DESPUES de un ntdll32 atara sus importaciones sin resolver a
     * la direccion 0, que es el fallo que ese stub existe para no tener. */
    /* El RVA del stub de «no implementada» · se publica SOLO para el ntdll de
     * 64 bits, que es el que la caja usa para atar importaciones de PE32+.
     * El de 32 lo lleva en su propia tabla de exportaciones y lo resuelve por
     * nombre, como cualquier otra.  Pisarlo aqui haria que un binario de 64
     * construido DESPUES de un ntdll32 atara sus importaciones sin resolver a
     * la RVA del OTRO modulo. */
    if (!is32) g_notimpl_rva = nat_off[n_native - 1];
    if (out) {
        out->n_exported = total;
        out->n_stubs = n;
        out->n_unmodeled = unmodeled;
        out->n_native = n_native + n_notimpl + n_alias + n_blob;
        out->n_no_syscall = skipped;
        out->n_win32k = w32k;
        out->size = size_of_image;
        out->wow64_transition_rva = wow_stub_rva;
        out->wow64_var_rva        = wow_var_rva;
    }
    return 0;
}
