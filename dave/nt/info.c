/*
 * daVE · Nt*Query*Information · Hito 2, y LA SUPERFICIE DEL HITO 5
 *
 * Estas son las funciones que un binario usa para preguntarle a la maquina
 * como es.  Un analista las llama «anti-VM» o «anti-debug»; desde aqui son
 * simplemente las preguntas, y la cadena de deception es la que decide las
 * respuestas.
 *
 * POR QUE ESTA CAPA NO MIENTE
 *
 * Aqui se contesta LA VERDAD de lo que daVE es.  La mentira la aplica el hook
 * F_n del despachador, por categoria (DAVE_HOOK_PROCINFO, DAVE_HOOK_SYSINFO,
 * DAVE_HOOK_TIMING), sobre el resultado.
 *
 * La separacion no es estetica: si cada Nt* decidiera su propia mentira,
 * «cambiar de politica» seria editar veinte funciones y la politica limpia y
 * la honey podrian contradecirse sin que nadie lo note.  Es la misma forma que
 * `truth_get_machine(st, ...)` tomo en lucAs — un unico punto de despacho, y
 * los renderers no se tocan.
 *
 * LAS CLASES SALEN DE um/winternl.h
 *
 *   ProcessBasicInformation = 0 · ProcessDebugPort = 7 ·
 *   ProcessWow64Information = 26 · SystemBasicInformation = 0 ·
 *   SystemTimeOfDayInformation = 3
 *
 * ProcessDebugObjectHandle (30) y ProcessDebugFlags (31) NO estan en esa
 * cabecera: se marcan SIN VERIFICAR donde se declaran (deception/policy.h).
 */
#include "peb.h"
#include "io.h"
#include "tz.h"
#include "../deception/desktop_procs.h"
#include "../deception/smbios.h"
#include "../deception/hw_persona.h"

/* La mascara de afinidad de `n` procesadores (un bit cada uno) · la MISMA cuenta que NumberOfProcessors, en todas las clases que la
 * informan: decia 1 fija mientras la cuenta podia ser 8. */
static uint64_t dave_cpu_mask(uint32_t n) { if (!n) n = 1; return n >= 64 ? ~0ull : ((1ull << n) - 1); }
#include "../reg/store.h"
#include "token.h"
#include "object.h"     /* la lista de procesos enumera los HILOS vivos */
#include "../nt_table.h"
#include "../vm/vad.h"   /* los totales de `ProcessVmCounters` salen del modelo */
#include "../fs/store.h" /* y los de `ProcessIoCounters`, del almacen */
#include "../deception/policy.h"
#include <string.h>

/* um/winternl.h:353 */
#define DAVE_ProcessBasicInformation   0
#define DAVE_ProcessWow64Information  26
#define DAVE_ProcessImageFileName     27
#define DAVE_ProcessImageFileNameWin32 43
#define DAVE_ProcessExecuteFlags      34
#define DAVE_ProcessVmCounters         3
#define DAVE_ProcessIoCounters         2
#define DAVE_ProcessTimes              4
#define DAVE_ProcessPriorityClass     18
#define DAVE_ProcessHandleCount       20
#define DAVE_ProcessQuotaLimits        1
#define DAVE_ProcessThreadStackAllocation 41
/* um/winternl.h:391 */
#define DAVE_SystemBasicInformation    0
#define DAVE_SystemPerformanceInformation 2
#define DAVE_SystemProcessInformation  5
/* La misma lista con hilos MAS GORDOS · cada SYSTEM_EXTENDED_THREAD_INFORMATION
 * agrega StackBase, StackLimit, Win32StartAddress y TebBase (winternl.h:2447).
 * Son 0x88 en vez de 0x50, y los cuatro campos de mas son justo los que una
 * herramienta de analisis usa para atribuir un hilo — asi que son tambien los
 * que interesa que daVE conteste de verdad. */
#define DAVE_SystemExtendedProcessInformation 57
#define DAVE_SystemTimeOfDayInformation 3
#define DAVE_SystemCurrentTimeZoneInformation 44
#define DAVE_SystemDynamicTimeZoneInformation 102
#define DAVE_SystemHandleInformation   16
#define DAVE_SystemFileCacheInformation 21
/* Los numeros salen del enum de `external/wine-tests/include/winternl.h`, que
 * es la misma cabecera contra la que compila el oraculo.  Escribirlos de
 * memoria haria que daVE contestara una clase por otra — y eso no falla:
 * devuelve una estructura perfectamente formada sobre otra pregunta. */
#define DAVE_SystemProcessorPerformanceInformation  8    /* winternl.h:1923 */
#define DAVE_SystemTimeAdjustmentInformation       28    /* :1944 */
#define DAVE_SystemKernelDebuggerInformation       35    /* :1952 */
#define DAVE_SystemRegistryQuotaInformation        37    /* :1954 */
#define DAVE_SystemLogicalProcessorInformation     73    /* :1990 */
#define DAVE_SystemCpuInformation                   1    /* :1916 */
#define DAVE_SystemInterruptInformation            23    /* :1938 */
#define DAVE_SystemEmulationBasicInformation       62    /* :1979 */
#define DAVE_SystemEmulationProcessorInformation   63    /* :1980 */
#define DAVE_SystemProcessIdInformation            88    /* :2005 */
#define DAVE_SystemKernelDebuggerInformationEx    149    /* :2066 */
#define DAVE_SystemFirmwareTableInformation        76    /* lo que hay detras de GetSystemFirmwareTable */

/* `fixed` = la clase tiene un tamaño FIJO.
 *
 * Para esas, NT exige que el largo sea EXACTO: un buffer mas grande tambien
 * devuelve STATUS_INFO_LENGTH_MISMATCH.  daVE solo rechazaba los cortos, asi
 * que un programa que pasa de mas recibia exito donde Windows le da un error —
 * lo marco el oraculo (info.c:163).
 *
 * Para las clases de tamaño variable (listas de procesos, de handles) un
 * buffer mas grande SI es valido, y tratarlas igual romperia justo las que
 * mas se usan. */
/* EL ANCHO DE ReturnLength · CUATRO BYTES, no ocho.
 *
 * `NtQuerySystemInformation`, `NtQueryInformationProcess` y
 * `NtQueryInformationThread` lo declaran PULONG (winternl.h:4623, 4624,
 * 4641).  Los que lo declaran SIZE_T* son otros — `NtQuerySection` y
 * `NtQueryVirtualMemory` — y esos viven en otro archivo.
 *
 * daVE escribia 8 en todos.  Eso no falla: escribe los 4 bytes buenos y
 * ademas PISA LOS 4 DE AL LADO en la pila del que llama.  El sintoma aparece
 * en la variable siguiente, que es el peor sitio donde puede aparecer — el
 * test declara `ULONG len;` junto a `ULONG data;` y de golpe `data` vale otra
 * cosa sin que nadie la haya tocado.
 *
 * Es el mismo defecto de siempre con otra cara: un campo con DOS ANCHOS. */
#define RETLEN_W 4

static uint32_t put_out_ex(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                           const void *src, uint64_t n, uint64_t retlen_ptr,
                           int fixed)
{
    /* El largo se comprueba ANTES de escribir · escribir lo que quepa y
     * devolver error dejaria al programa con media estructura y un codigo de
     * error que dice "pasame un buffer mas grande", o sea con basura que el
     * cree descartada. */
    if (DAVE_ARG_U32(buflen) < n || (fixed && DAVE_ARG_U32(buflen) != n)) {
        if (retlen_ptr) c->mem.write(c->mem.user, retlen_ptr, &n, RETLEN_W);
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    if (c->mem.write(c->mem.user, buf, src, (size_t)n) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (retlen_ptr && c->mem.write(c->mem.user, retlen_ptr, &n, RETLEN_W) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* Las clases que daVE contesta hoy son TODAS de tamaño fijo. */
static uint32_t put_out(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                        const void *src, uint64_t n, uint64_t retlen_ptr)
{ return put_out_ex(c, buf, buflen, src, n, retlen_ptr, 1); }


static uint16_t id_of(const char *n)
{ const dave_nt_entry_t *e = dave_nt_by_name(n); return e ? e->id : DAVE_NT_ID_NONE; }

/* Escribe un valor del ancho del PUNTERO del llamador · HITO 7.
 *
 * Un `PVOID` o un `HANDLE` devueltos por `NtQueryInformationProcess` miden lo
 * que mide un puntero para QUIEN PREGUNTA: cuatro bytes para un hilo de 32 y
 * ocho para uno de 64.  Y el largo se comprueba con `fixed`, asi que darle
 * ocho a un llamador de 32 no le escribe de mas: le devuelve
 * INFO_LENGTH_MISMATCH sobre un buffer que era del tamanio correcto.
 *
 * El sintoma es de los que mandan a buscar al lado equivocado: una muestra de
 * 32 bits que pregunta por su puerto de depuracion —la comprobacion
 * anti-depurador mas comun despues de `BeingDebugged`— recibe un error de
 * TAMANIO.  Se deduce que la clase no esta soportada, cuando lo que pasa es
 * que se le contesto en el ancho de otro. */
static uint32_t put_ptr(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                        uint64_t v, uint64_t retlen_ptr)
{
    if (c->is32) { uint32_t v32 = (uint32_t)v;
                   return put_out(c, buf, buflen, &v32, 4, retlen_ptr); }
    return put_out(c, buf, buflen, &v, 8, retlen_ptr);
}

/* LA RUTA DE LA IMAGEN · UN SOLO SITIO QUE LA ARMA.
 *
 * La piden TRES clases distintas —`ProcessImageFileName`, su gemela de Win32
 * y `SystemProcessIdInformation`— y las tres tienen que dar exactamente la
 * misma respuesta.  Un analista que las cruce y vea dos rutas para un mismo
 * pid concluye que hay dos imagenes, y eso es un hecho falso construido por
 * tener el nombre armado en dos sitios.  Es la familia de defecto que este
 * arbol lleva pagando; aqui se corta antes de que aparezca. */
static void image_path(dave_io_ctx_t *c, int nt_space, char *out, size_t cap)
{
    /* Una sola funcion arma la ruta (io.c) · con el directorio de la corrida, que ya no es siempre C:\sotOs. */
    dave_nt_image_path(c, nt_space, out, cap);
}

/* NtQueryInformationProcess(ProcessHandle, Class, Buffer, Length, *ReturnLength)
 *
 * PROCESS_BASIC_INFORMATION en x64 · um/winternl.h:243:
 *   Reserved1(8) PebBaseAddress(8) Reserved2[2](16) UniqueProcessId(8)
 *   Reserved3(8)  = 48 bytes · PebBaseAddress en 8, UniqueProcessId en 32.
 *
 * …Y EN 32 BITS SON 24, NO 48 · todos sus campos son punteros o enteros del
 * ancho del puntero, asi que la estructura entera se parte al medio:
 *   Reserved1(4) PebBaseAddress(4) Reserved2[2](8) UniqueProcessId(4)
 *   Reserved3(4)  = 24 bytes · PebBaseAddress en 4, UniqueProcessId en 16.
 *
 * No es un detalle: `PebBaseAddress` es COMO una muestra de 32 bits encuentra
 * su PEB cuando no quiere usar `fs:[0x30]` —justamente para no exhibir la
 * instruccion que todo el mundo mira—, y con el layout de 64 ni siquiera
 * llega a leerlo: el largo no cuadra y la llamada falla entera. */
static uint32_t nt_qip(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    /* LA EXCEPCION A "EL HANDLE ANTES QUE LA CLASE" · info.c:2552 pide
     * `NtQueryInformationProcess(NULL, ProcessDebugFlags, NULL, 0, NULL)` y
     * espera INFO_LENGTH_MISMATCH, con handle Y buffer los dos invalidos.
     * O sea que ProcessDebugFlags valida el LARGO antes que el handle —
     * al reves que el resto de esta funcion.  Si el largo pedido YA es el
     * correcto (4), no hace falta esta rama: el camino generico de abajo
     * (`who<0` -> INVALID_HANDLE, `put_out` -> ACCESS_VIOLATION sobre un
     * buffer nulo) contesta lo mismo que NT real para esos casos. */
    if (DAVE_ARG_U32(args[1]) == DAVE_PROCESS_DEBUG_FLAGS &&
        DAVE_ARG_U32(args[3]) != 4) {
        uint64_t n = 4;
        if (args[4]) c->mem.write(c->mem.user, args[4], &n, RETLEN_W);
        return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    }
    /* EL HANDLE ANTES QUE LA CLASE · NT valida en ese orden, y se nota: el
     * oraculo llama con handle NULL a una clase valida y espera
     * INVALID_HANDLE.  Contestar INVALID_INFO_CLASS ahi diria que la clase no
     * existe, que es una respuesta distinta sobre una pregunta distinta. */
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }

    switch (DAVE_ARG_U32(args[1])) {
    case DAVE_ProcessBasicInformation: {
        if (c->is32) {
            uint8_t pbi[24];
            memset(pbi, 0, sizeof(pbi));
            /* El PEB que se devuelve es el DE 32 · en WoW64 un proceso tiene
             * los dos, y darle el de 64 a un hilo de 32 le entrega una
             * direccion que ni siquiera cabe en sus registros. */
            { uint32_t peb = (uint32_t)(c->peb32_base ? c->peb32_base
                                                      : c->peb_base);
              memcpy(pbi + 4, &peb, 4); }
            { uint32_t pid = (uint32_t)c->pid; memcpy(pbi + 16, &pid, 4); }
            return put_out(c, args[2], args[3], pbi, sizeof(pbi), args[4]);
        }
        uint8_t pbi[48];
        memset(pbi, 0, sizeof(pbi));
        memcpy(pbi + 8,  &c->peb_base, 8);
        { uint64_t pid = c->pid; memcpy(pbi + 32, &pid, 8); }
        return put_out(c, args[2], args[3], pbi, sizeof(pbi), args[4]);
    }
    case DAVE_ProcessTimes: {
        /* `KERNEL_USER_TIMES` · CreateTime, ExitTime, KernelTime, UserTime ·
         * cuatro LARGE_INTEGER, 32 bytes exactos.
         *
         * ES SUPERFICIE DE HUELLA · un proceso que dice llevar CERO tiempo de
         * nucleo y cero de usuario no ha ejecutado nada, y el que lo pregunta
         * suele estar midiendo cuanto tarda en correr para ver si hay alguien
         * mirando.  Los numeros salen del reloj de la caja, que es lo mismo
         * que alimenta `KUSER_SHARED_DATA`: dos relojes se separan y la resta
         * entre ellos delata la caja mejor que cualquiera de los dos.
         *
         * `ExitTime` es CERO y es la verdad: el proceso esta vivo, y el
         * llamador es el. */
        uint8_t kut[32];
        memset(kut, 0, sizeof(kut));
        uint64_t create = c->boot_time_100ns;
        uint64_t up     = c->uptime_100ns;
        memcpy(kut + 0,  &create, 8);
        /* El reparto nucleo/usuario · dos tercios en usuario es lo que da un
         * proceso normal que no hace E/S pesada.  Es una APROXIMACION y esta
         * dicha; lo que NO puede ser es cero. */
        { uint64_t k = up / 3, u = up - k;
          memcpy(kut + 16, &k, 8);
          memcpy(kut + 24, &u, 8); }
        return put_out(c, args[2], args[3], kut, sizeof(kut), args[4]);
    }
    case DAVE_ProcessHandleCount: {
        /* Un ULONG · y sale de CONTAR la tabla, no de un contador aparte.
         * `n_open` es el numero que la propia tabla mantiene y que su
         * invariante `dave_ht_inv_count` comprueba. */
        uint32_t n = c->ht ? c->ht->n_open : 0;
        return put_out(c, args[2], args[3], &n, 4, args[4]);
    }
    case DAVE_ProcessPriorityClass: {
        /* `PROCESS_PRIORITY_CLASS` · Foreground(1) PriorityClass(1).
         *
         * daVE no modela prioridades: contesta NORMAL (2), que es lo que
         * tiene un proceso lanzado desde un shell.  La divergencia esta
         * dicha, y su filo es que `SetPriorityClass` no cambia esto — un
         * programa que baje su prioridad para pasar desapercibido lo vera
         * ignorado. */
        uint8_t pc[2] = { 0, 2 /*PROCESS_PRIOCLASS_NORMAL*/ };
        return put_out(c, args[2], args[3], pc, sizeof(pc), args[4]);
    }
    case DAVE_ProcessIoCounters: {
        /* ── `IO_COUNTERS` · SEIS ULONGLONG, NI UNO MENOS ────────────────
         *
         * Operaciones y BYTES, por separado y en tres familias: leer,
         * escribir, y todo lo demas.  El par (operaciones, bytes) es lo que
         * hace util al contador: mil lecturas de cuatro bytes y una de cuatro
         * mil son la misma cifra de bytes y dos comportamientos distintos.
         *
         * Los numeros salen de SUMAR los contadores por archivo del almacen.
         * Llevar un segundo juego global aqui se separaria en cuanto un
         * camino olvidara incrementar el suyo, y el sintoma seria un proceso
         * que dice haber leido mas bytes de los que ningun archivo entrego.
         *
         * El LARGO ES EXACTO · el oraculo prueba 24 y 96 y exige
         * INFO_LENGTH_MISMATCH en los dos, con `ReturnLength` en 48 las dos
         * veces (info.c:1984-1993).  No acepta prefijos ni sufijos. */
        if (DAVE_ARG_U32(args[3]) != 48) {
            if (args[4]) { uint32_t r = 48;
                           if (c->mem.write(c->mem.user, args[4], &r, 4) != 0)
                               return DAVE_STATUS_ACCESS_VIOLATION; }
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        uint64_t ro = 0, wo = 0, rb = 0, wb = 0;
        dave_fs_totals(c->fs, &ro, &wo, &rb, &wb);
        uint8_t io[48];
        memset(io, 0, sizeof(io));
        memcpy(io + 0,  &ro, 8);
        memcpy(io + 8,  &wo, 8);
        memcpy(io + 16, &c->n_io_other, 8);
        memcpy(io + 24, &rb, 8);
        memcpy(io + 32, &wb, 8);
        /* `OtherTransferCount` queda en CERO y es la verdad: las operaciones
         * «otras» de daVE no mueven bytes de usuario.  Inventarle un numero
         * seria el tipo de dato que un analista cruza contra las otras dos
         * familias y no cuadra. */
        return put_out(c, args[2], args[3], io, sizeof(io), args[4]);
    }
    case DAVE_ProcessVmCounters: {
        /* ── `VM_COUNTERS` · LO QUE UN PROCESO DICE DE SU PROPIA MEMORIA ──
         *
         * Es superficie de analisis de primera: un proceso cuyo
         * `PagefileUsage` es varias veces el tamaño de su imagen SE
         * DESEMPAQUETO en memoria, y eso se ve aqui antes que en ningun otro
         * sitio.  Y al reves, un `WorkingSetSize` en cero es un tell tan
         * bueno como un solo nucleo: ningun proceso real tiene cero.
         *
         * LOS NUMEROS SALEN DEL MODELO DE VADs, no de un contador aparte.
         * Un segundo registro de «cuanta memoria hay» se separaria del
         * primero en cuanto una region se parta, y el sintoma seria un
         * proceso que informa mas memoria de la que tiene mapeada.
         *
         * x64 · PeakVirtualSize(8) VirtualSize(8) PageFaultCount(4)+pad(4)
         *       PeakWorkingSetSize(8) WorkingSetSize(8)
         *       QuotaPeak/PagedPool(8+8) QuotaPeak/NonPagedPool(8+8)
         *       PagefileUsage(8) PeakPagefileUsage(8)   = 88
         *       PrivateUsage(8)                         = 96 (la `_EX`)
         *
         * TRES TAMAÑOS VALIDOS Y NINGUNO MAS · 88, 96 y 112 (la `_EX2`).  El
         * oraculo prueba 24 y 46 y exige INFO_LENGTH_MISMATCH con
         * `ReturnLength` en 88 (info.c:1886-1893): el largo viene CON el
         * error, porque es lo que el llamador usa para reintentar. */
        uint32_t want = DAVE_ARG_U32(args[3]);
        if (want != 88 && want != 96 && want != 112) {
            if (args[4]) { uint32_t r = 88;
                           if (c->mem.write(c->mem.user, args[4], &r, 4) != 0)
                               return DAVE_STATUS_ACCESS_VIOLATION; }
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }

        uint64_t virt = 0, commit = 0, priv = 0;
        dave_vm_counters(c->vm, &virt, &commit, &priv);

        uint8_t vc[112];
        memset(vc, 0, sizeof(vc));
        memcpy(vc + 0,  &virt, 8);      /* PeakVirtualSize · daVE no lleva
                                         * picos y lo dice: el pico ES el
                                         * valor actual, no un cero que
                                         * contradiga al de al lado */
        memcpy(vc + 8,  &virt, 8);
        /* PageFaultCount · las paginas comprometidas.  En esta caja el
         * respaldo mapea por demanda a traves del bucle de faults, asi que
         * cada pagina comprometida costo al menos uno.  Es lo que daVE PUEDE
         * decir con honestidad, y un cero ahi seria una huella. */
        { uint32_t pf = (uint32_t)(commit / 4096u); memcpy(vc + 16, &pf, 4); }
        memcpy(vc + 24, &commit, 8);    /* PeakWorkingSetSize */
        memcpy(vc + 32, &commit, 8);    /* WorkingSetSize     */
        /* Las cuotas de pool son del NUCLEO, no del proceso · daVE no tiene
         * pools paginado y no paginado, y un numero inventado ahi seria
         * exactamente el tipo de dato que un analista cruza y no cuadra. */
        memcpy(vc + 72, &priv, 8);      /* PagefileUsage      */
        memcpy(vc + 80, &priv, 8);      /* PeakPagefileUsage  */
        if (want >= 96) memcpy(vc + 88, &priv, 8);   /* PrivateUsage · el
                                                      * oraculo exige que sea
                                                      * IGUAL a PagefileUsage
                                                      * (info.c:1914) */
        return put_out(c, args[2], args[3], vc, want, args[4]);
    }
    case DAVE_PROCESS_DEBUG_PORT: {
        /* LA VERDAD · daVE no es un depurador de NT, asi que no hay puerto.
         * Que eso coincida con lo que quiere ver una muestra es una
         * casualidad afortunada, no una mentira: la mentira, si hace falta,
         * la pone la politica honey. */
        return put_ptr(c, args[2], args[3], c->debug_port, args[4]);
    }
    case DAVE_PROCESS_DEBUG_OBJECT_HANDLE: {
        uint64_t h = c->debug_object;
        if (h == 0) {
            /* NT devuelve PORT_NOT_SET cuando no hay depurador · un proceso
             * sin depurar NO devuelve exito con handle 0, y el malware
             * comprueba el NTSTATUS, no el valor. */
            /* `ReturnLength` es un PULONG · cuatro bytes.  Escribir ocho
             * pisa la variable de al lado en la pila del llamador, que es el
             * defecto que costo veinticinco aserciones en sync.c. */
            if (args[4]) { uint32_t z = 8; c->mem.write(c->mem.user, args[4], &z, RETLEN_W); }
            return DAVE_STATUS_PORT_NOT_SET;
        }
        return put_ptr(c, args[2], args[3], h, args[4]);
    }
    case DAVE_PROCESS_DEBUG_FLAGS: {
        /* El bit 0 significa "NO heredar el depurador al salir" · un proceso
         * normal lo tiene a 1.  Devolver 0 es justo lo que hace un proceso
         * con PROCESS_DEBUG_INHERIT, o sea que el 0 es el tell. */
        uint32_t f = c->debug_flags;
        return put_out(c, args[2], args[3], &f, 4, args[4]);
    }
    case DAVE_ProcessWow64Information: {
        /* LA PREGUNTA ES «¿ESTOY BAJO WoW64?» Y AHORA HAY QUE CONTESTARLA.
         *
         * Un proceso x64 nativo devuelve 0; uno de WoW64 devuelve la
         * direccion de su PEB DE 32 BITS.  Mientras daVE no cargaba PE32 la
         * respuesta verdadera era 0 — ahora carga, y seguir diciendo 0 seria
         * el stub silencioso mas caro que queda en esta funcion: el programa
         * concluye que es nativo, elige el camino de 64 bits, y lee
         * estructuras con el layout equivocado. */
        return put_ptr(c, args[2], args[3], c->peb32_base, args[4]);
    }
    case DAVE_ProcessQuotaLimits: {
        /* ── QUOTA_LIMITS · SEIS `SIZE_T`, Y CUATRO DE ELLOS SON FIJOS ──
         *
         * PagedPoolLimit, NonPagedPoolLimit, MinimumWorkingSetSize,
         * MaximumWorkingSetSize, PagefileLimit, TimeLimit · 48 bytes en x64.
         *
         * Los valores NO se inventan: Windows arranca todo proceso con el
         * mismo conjunto minimo de trabajo —204800 y 1413120 bytes, o sea 50
         * y 345 paginas— y sin limite de archivo de paginacion ni de tiempo
         * (los dos en ~0).  El oraculo los compara uno por uno
         * (info.c:2708-2715), asi que poner ceros «porque daVE no tiene
         * cuotas» seria decir que el proceso no puede usar NADA de memoria.
         *
         * Los dos limites de pool quedan en cero, que es lo que Windows
         * devuelve para un proceso sin cuota de pool asignada.
         *
         * Y LA LONGITUD SE COMPRUEBA EXACTA · ni mas ni menos.  Es de las
         * pocas clases donde NT rechaza un buffer MAS GRANDE, y el oraculo lo
         * mide con `sizeof*2`, `sizeof-1` y `sizeof+1` (info.c:2724-2737)
         * exigiendo que `ReturnLength` traiga el tamaño bueno igual. */
        uint8_t q[48];
        memset(q, 0, sizeof(q));
        { uint64_t v = 204800;  memcpy(q + 16, &v, 8); }
        { uint64_t v = 1413120; memcpy(q + 24, &v, 8); }
        { uint64_t v = ~(uint64_t)0; memcpy(q + 32, &v, 8);
                                     memcpy(q + 40, &v, 8); }
        if (args[4] && c->mem.write(c->mem.user, args[4], &(uint32_t){48}, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (DAVE_ARG_U32(args[3]) != 48) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        if (c->mem.write(c->mem.user, args[2], q, sizeof(q)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_ProcessExecuteFlags: {
        /* La VERDAD · NX se aplica, asi que la ejecucion esta DESACTIVADA.
         * Que sea la verdad importa: el test lee esto para decidir si puede
         * apagar DEP, y contestarle que ya esta apagado le haria saltarse la
         * llamada y medir sobre una premisa falsa. */
        uint32_t f = c->execute_flags;
        return put_out(c, args[2], args[3], &f, 4, args[4]);
    }
    case DAVE_ProcessImageFileName:
    case DAVE_ProcessImageFileNameWin32: {
        /* LA MISMA imagen, DOS NOMBRES DISTINTOS · y el oraculo comprueba
         * justo que sean distintos:
         *
         *   ProcessImageFileName       →  \Device\HarddiskVolume1\…\x.exe
         *   ProcessImageFileNameWin32  →  C:\…\x.exe
         *
         * info.c exige que la primera EMPIECE por «\Device\» y que la
         * segunda NO.  Contestar lo mismo a las dos es el atajo evidente y es
         * ademas un tell: ninguna maquina real responde igual, porque el
         * espacio de nombres de NT y el de Win32 son dos espacios.
         *
         * Y era el sitio donde la corrida se moria.  Ninguna de las dos estaba
         * implementada, asi que el test se llevaba INVALID_INFO_CLASS,
         * reservaba con un ReturnLength que nadie habia escrito y hacia
         * memcmp sobre el buffer sin mirar el status — treinta funciones de
         * prueba detras no llegaron a correr nunca. */
        char path[160];
        image_path(c, DAVE_ARG_U32(args[1]) == DAVE_ProcessImageFileName,
                   path, sizeof(path));
        return dave_nt_put_unicode_string(c, args[2], args[3], args[4], path,
                                         RETLEN_W);
    }
    default:
        dave_nt_unmodeled(c, "NtQueryInformationProcess", DAVE_ARG_U32(args[1]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQuerySystemInformation(Class, Buffer, Length, *ReturnLength)
 *
 * SYSTEM_BASIC_INFORMATION en x64 · um/winternl.h:318:
 *   Reserved1[24] Reserved2[4] (PVOID) NumberOfProcessors(CCHAR)
 *   → NumberOfProcessors en el offset 24 + 4*8 = 56. */
#define DAVE_SBI_SIZE 64
#define DAVE_SBI_NPROC_OFF 56

/* ── LOS PROCESOS DEL ESCRITORIO (dave/deception/desktop_procs.h) · SystemProcessInformation con la politica de escritorio ── */
static uint64_t desk_entry_size(const dave_desktop_proc_t *p, uint32_t sti)
{
    uint32_t n = 0; while (p->name[n]) n++;
    uint64_t sz = 0x100u + (uint64_t)p->threads * sti + (n ? (n + 1u) * 2u : 0u);
    return (sz + 7u) & ~7ull;                   /* NextEntryOffset alineado a 8, como NT */
}
/* un pid de la lista que choque con el de la caja (o su hijo) se corre: dos procesos con el mismo id no existen */
static uint64_t desk_pid(const dave_io_ctx_t *c, uint32_t pid)
{
    if (pid && (pid == c->pid || (uint64_t)pid == c->child_process_id)) return (uint64_t)pid + 0x40000u;
    return pid;
}
static uint32_t desk_write_all(dave_io_ctx_t *c, uint64_t base, uint32_t sti)
{
    static uint8_t buf[0x100 + 200 * 0x88 + 128];
    uint64_t off = 0, tid = 0x30000u;
    for (unsigned i = 0; i < DAVE_DESKTOP_N; ++i) {
        const dave_desktop_proc_t *p = &DAVE_DESKTOP_PROCS[i];
        uint64_t sz = desk_entry_size(p, sti);
        if (sz > sizeof(buf)) return DAVE_STATUS_INSUFFICIENT_RESOURCES;
        memset(buf, 0, (size_t)sz);
        uint32_t n = 0; while (p->name[n]) n++;
        uint32_t next = (uint32_t)sz;            /* el propio va detras: ninguna de estas es la ultima */
        uint32_t th = p->threads;
        uint64_t ct = c->boot_time_100ns + (uint64_t)p->start_s * 10000000ull;
        memcpy(buf + 0x00, &next, 4);
        memcpy(buf + 0x04, &th, 4);
        memcpy(buf + 0x20, &ct, 8);                                   /* CreateTime */
        if (n) { uint16_t l = (uint16_t)(n * 2), m = (uint16_t)(n * 2 + 2); uint64_t pn = base + off + 0x100u + (uint64_t)th * sti;
                 memcpy(buf + 0x38, &l, 2); memcpy(buf + 0x3A, &m, 2); memcpy(buf + 0x40, &pn, 8);
                 for (uint32_t k = 0; k < n; ++k) buf[0x100 + th * sti + 2 * k] = (uint8_t)p->name[k]; }
        { uint32_t prio = 8; memcpy(buf + 0x48, &prio, 4); }
        { uint64_t v = desk_pid(c, p->pid);  memcpy(buf + 0x50, &v, 8); }
        { uint64_t v = desk_pid(c, p->ppid); memcpy(buf + 0x58, &v, 8); }
        { uint32_t h = 40u + 12u * th; memcpy(buf + 0x60, &h, 4); }  /* HandleCount */
        { uint32_t sid = p->session; memcpy(buf + 0x64, &sid, 4); }
        { uint64_t ws = (uint64_t)(2u + th) << 20; memcpy(buf + 0x90, &ws, 8); memcpy(buf + 0x88, &ws, 8); }   /* WorkingSet / Peak */
        for (uint32_t k = 0; k < th; ++k) {
            uint8_t *t = buf + 0x100 + k * sti;
            uint64_t pid = desk_pid(c, p->pid);
            memcpy(t + 0x10, &ct, 8);                                 /* CreateTime del hilo */
            memcpy(t + 0x28, &pid, 8);
            memcpy(t + 0x30, &tid, 8); tid += 4;
            uint32_t prio = 8; memcpy(t + 0x38, &prio, 4); memcpy(t + 0x3C, &prio, 4);
            uint32_t state = 5; memcpy(t + 0x44, &state, 4);          /* Waiting · casi todos los hilos de un escritorio esperan */
        }
        if (c->mem.write(c->mem.user, base + off, buf, (size_t)sz) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        off += sz;
    }
    return DAVE_STATUS_SUCCESS;
}


static uint32_t nt_qsi(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    switch (DAVE_ARG_U32(args[0])) {
    case DAVE_SystemCpuInformation:
    case DAVE_SystemEmulationProcessorInformation: {
        /* `SYSTEM_CPU_INFORMATION` · Arquitectura(2) Nivel(2) Revision(2)
         * MaximumProcessors(2) FeatureBits(4) · 12 bytes exactos.
         *
         * La version `Emulation` es la MISMA estructura vista desde el otro
         * ancho: en una maquina x64 sin WoW64 contestan igual, y por eso
         * comparten cuerpo.  Darles dos seria garantizar que se separen.
         *
         * ES SUPERFICIE DE HUELLA · `ProcessorLevel` y `ProcessorRevision`
         * identifican el modelo, y coinciden con lo que ya dice
         * `PROCESSOR_IDENTIFIER` del entorno.  Un procesador que el entorno
         * llama de una forma y que aqui dijera otra
         * es una contradiccion que un analista cruza en dos lineas. */
        uint8_t sci[12];
        memset(sci, 0, sizeof(sci));
        { uint16_t arch = 9;        /* PROCESSOR_ARCHITECTURE_AMD64 */
          uint16_t lvl  = (uint16_t)DHW_CPU_FAMILY;                                  /* como el entorno y SMBIOS */
          uint16_t rev  = (uint16_t)((DHW_CPU_MODEL << 8) | DHW_CPU_STEPPING);       /* Model|Stepping           */
          uint16_t maxp = (uint16_t)c->n_processors;
          memcpy(sci + 0, &arch, 2); memcpy(sci + 2, &lvl, 2);
          memcpy(sci + 4, &rev, 2);  memcpy(sci + 6, &maxp, 2); }
        return put_out(c, args[1], args[2], sci, sizeof(sci), args[3]);
    }
    case DAVE_SystemFirmwareTableInformation: {
        /* ── LA TABLA DE FIRMWARE · 'RSMB' ──────────────────────────────────
         *
         * Es lo que hay debajo de `GetSystemFirmwareTable` y de WMI (Win32_BIOS, Win32_ComputerSystem): la via por la que una muestra
         * lee el fabricante, el modelo y el numero de serie de la maquina.  Sin ella, media deteccion de VM no tiene de que agarrarse —
         * y con una tabla que dijera «QEMU» diria lo contrario que el registro, que es peor que no tenerla.
         *
         * SYSTEM_FIRMWARE_TABLE_INFORMATION: ProviderSignature(4) Action(4) TableID(4) TableBufferLength(4) TableBuffer[].
         * Action 0 = enumerar (la lista de IDs; para RSMB es una sola, 0), 1 = traer.  Para RSMB el buffer lleva un RawSMBIOSData:
         * Used20CallingMethod(1) Major(1) Minor(1) DmiRevision(1) Length(4) y la tabla de estructuras.
         *
         * La identidad sale de dave/deception/hw_persona.h, la misma que el registro: una sola maquina contada por dos puertas. */
        uint8_t hdr[16];
        uint32_t sig, action, want;
        struct smbios_id id;
        static uint8_t raw[8 + 1536];   /* con la memoria (tipos 16, 17×4, 19) ya no entra en 512 */
        size_t tl;

        if (DAVE_ARG_U32(args[2]) < 16) {
            uint32_t need = 16;
            if (args[3]) c->mem.write(c->mem.user, args[3], &need, RETLEN_W);
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        if (c->mem.read(c->mem.user, args[1], hdr, 16) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        memcpy(&sig, hdr, 4); memcpy(&action, hdr + 4, 4);
        /* 'RSMB' es una constante MULTICARACTER de C: vale 0x52534D42, que en memoria son los bytes 42 4D 53 52.  Compararla con los
         * bytes "R","S","M","B" en orden (0x424D5352) es el error que hace que toda consulta de firmware conteste "no implementada". */
        if (sig != 0x52534D42u)
            return DAVE_STATUS_NOT_IMPLEMENTED;  /* ACPI y FIRM: no modeladas, y decirlo es mejor que inventar una tabla */
        memset(&id, 0, sizeof id);
        id.bios_vendor = DHW_BIOS_VENDOR; id.bios_version = DHW_BIOS_VERSION; id.bios_date = DHW_BIOS_DATE;
        id.sys_manufacturer = DHW_SYS_MANUFACTURER; id.sys_product = DHW_SYS_PRODUCT; id.sys_version = DHW_SYS_VERSION;
        id.sys_serial = DHW_SYS_SERIAL;
        (void)smbios_uuid_parse(DHW_SYS_UUID, id.sys_uuid);
        id.board_manufacturer = DHW_BOARD_MANUFACTURER; id.board_product = DHW_BOARD_PRODUCT;
        id.board_version = DHW_BOARD_VERSION; id.board_serial = DHW_BOARD_SERIAL;
        id.chassis_manufacturer = DHW_CHASSIS_MANUFACTURER; id.chassis_type = DHW_CHASSIS_TYPE;
        id.cpu_version = DHW_CPU_VERSION; id.cpu_mhz = DHW_CPU_MHZ;
        id.cpu_signature = DHW_CPU_SIGNATURE; id.cpu_features = DHW_CPU_FEATURES;
        id.cpu_cores = id.cpu_threads = (uint8_t)(c->n_processors ? c->n_processors : 1);
        id.cpu_family = DHW_CPU_SMBIOS_FAMILY;
        /* la memoria: la MISMA que SystemBasicInformation y KUSER_SHARED_DATA (c->ram_total) */
        { static const char *const LOC[4] = DHW_MEM_LOCATORS, *const BNK[4] = DHW_MEM_BANKS, *const SER[4] = DHW_MEM_SERIALS;
          id.ram_bytes = c->ram_total; id.mem_slots = DHW_MEM_SLOTS; id.mem_type = DHW_MEM_TYPE; id.mem_speed = DHW_MEM_SPEED;
          id.mem_manufacturer = DHW_MEM_MANUFACTURER; id.mem_part = DHW_MEM_PART;
          for (int k = 0; k < 4; ++k) { id.mem_locator[k] = LOC[k]; id.mem_bank[k] = BNK[k]; id.mem_serial[k] = SER[k]; } }
        tl = smbios_build_table(&id, raw + 8, sizeof(raw) - 8);
        if (tl == 0) return DAVE_STATUS_INVALID_PARAMETER;
        raw[0] = 0; raw[1] = 3; raw[2] = 0; raw[3] = 0;          /* no 2.0 calling method; SMBIOS 3.0; DMI revision 0 */
        { uint32_t l = (uint32_t)tl; memcpy(raw + 4, &l, 4); }
        if (action == 0) {                                        /* enumerar: para RSMB hay UNA tabla, con identificador 0 */
            uint32_t four = 4, zero = 0;

            want = 16 + 4;
            if (DAVE_ARG_U32(args[2]) < want) {
                (void)c->mem.write(c->mem.user, args[1] + 12, &four, 4);
                if (args[3]) c->mem.write(c->mem.user, args[3], &want, RETLEN_W);
                return DAVE_STATUS_BUFFER_TOO_SMALL;
            }
            if (c->mem.write(c->mem.user, args[1] + 12, &four, 4) != 0 ||     /* TableBufferLength */
                c->mem.write(c->mem.user, args[1] + 16, &zero, 4) != 0)       /* el unico identificador */
                return DAVE_STATUS_ACCESS_VIOLATION;
            if (args[3] && c->mem.write(c->mem.user, args[3], &want, RETLEN_W) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
            return DAVE_STATUS_SUCCESS;
        }
        want = (uint32_t)(16 + 8 + tl);
        if (DAVE_ARG_U32(args[2]) < want) {                       /* el protocolo de dos llamadas: primero el tamaño */
            uint32_t bl = (uint32_t)(8 + tl);
            (void)c->mem.write(c->mem.user, args[1] + 12, &bl, 4);
            if (args[3]) c->mem.write(c->mem.user, args[3], &want, RETLEN_W);
            return DAVE_STATUS_BUFFER_TOO_SMALL;
        }
        { uint32_t bl = (uint32_t)(8 + tl);
          if (c->mem.write(c->mem.user, args[1] + 12, &bl, 4) != 0) return DAVE_STATUS_ACCESS_VIOLATION; }
        if (c->mem.write(c->mem.user, args[1] + 16, raw, 8 + tl) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        if (args[3] && c->mem.write(c->mem.user, args[3], &want, RETLEN_W) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_SystemInterruptInformation: {
        /* `SYSTEM_INTERRUPT_INFORMATION` · SEIS ULONG **POR PROCESADOR**.
         *
         * El largo no es fijo: es `n_processors * 24`, y el oraculo lo pide
         * primero con cero para que le digan cuanto (info.c:1080).  Tratarla
         * como de largo fijo contesta el de UN procesador y el llamador lee
         * de mas en los otros siete.
         *
         * `TimeIncrement` es el quantum del reloj —lo mismo que informa
         * `KUSER_SHARED_DATA`— y los contadores de cambios de contexto son
         * huella: un sistema con cero cambios de contexto no esta corriendo
         * nada mas que a quien pregunta. */
        uint32_t np = c->n_processors ? c->n_processors : 1;
        uint32_t need = np * 24u;
        if (DAVE_ARG_U32(args[2]) < need) {
            if (args[3]) { uint32_t r = need;
                           if (c->mem.write(c->mem.user, args[3], &r, 4) != 0)
                               return DAVE_STATUS_ACCESS_VIOLATION; }
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        static uint8_t sii[32 * 24];
        if (need > sizeof(sii)) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        memset(sii, 0, need);
        for (uint32_t i = 0; i < np; ++i) {
            uint8_t *p = sii + i * 24;
            /* Los cambios de contexto se derivan del tiempo que lleva la
             * caja · no son un numero fijo, que seria el tell. */
            uint32_t cs = (uint32_t)(c->uptime_100ns / 100000u) + i;
            uint32_t ti = 156250u;         /* 15.625 ms en unidades de 100ns */
            memcpy(p + 0,  &cs, 4);
            memcpy(p + 12, &ti, 4);
        }
        return put_out(c, args[1], args[2], sii, need, args[3]);
    }
    case DAVE_SystemEmulationBasicInformation:
    case DAVE_SystemBasicInformation: {
        uint8_t sbi[DAVE_SBI_SIZE];
        memset(sbi, 0, sizeof(sbi));
        /* La VERDAD: cuantos procesadores tiene esta caja.  «Menos de dos
         * nucleos» es una de las comprobaciones anti-sandbox mas comunes, y
         * es la politica —no esta funcion— la que decide que numero mostrar. */
        sbi[DAVE_SBI_NPROC_OFF] = (uint8_t)c->n_processors;
        /* Y su MASCARA (ActiveProcessorsAffinityMask, +48) · iba en cero: «ningun procesador activo» al lado de «hay N». */
        { uint64_t m = dave_cpu_mask(c->n_processors); memcpy(sbi + 48, &m, 8); }
        /* LA MEMORIA FISICA · NumberOfPhysicalPages (+12), Lowest (+16) y HighestPhysicalPageNumber (+20).  Iban en cero: «esta maquina
         * no tiene RAM», que es de donde GlobalMemoryStatusEx saca ullTotalPhys.  La pagina mas alta deja el hueco PCI que toda maquina
         * de mas de 3 GiB remapea por encima de 4 GiB (2 GiB · un numero de pagina igual a la cuenta solo existe sin ese hueco). */
        { uint32_t np = (uint32_t)(c->ram_total >> 12), lo = np ? 1 : 0;
          uint32_t hi = np ? np - 1 + ((c->ram_total > (3ull << 30)) ? 0x80000u : 0u) : 0;
          memcpy(sbi + 12, &np, 4); memcpy(sbi + 16, &lo, 4); memcpy(sbi + 20, &hi, 4); }
        /* ── `PageSize` VA EN +8, NO EN +0 ───────────────────────────────
         *
         * `SYSTEM_BASIC_INFORMATION` empieza con un DWORD sin nombre y con
         * `KeMaximumIncrement`; `PageSize` es el TERCER campo
         * (winternl.h:2723-2735).  Escribirlo en el offset 0 no se parece a
         * un error: la llamada devuelve EXITO y la estructura entera parece
         * razonable.
         *
         * El sintoma aparece en otro sitio y no dice de donde viene.  Todo
         * virtual.c hace `page_size = sbi.PageSize` una sola vez al arrancar
         * y despues comprueba alineaciones con `addr & (page_size - 1)`.  Con
         * `page_size` en CERO, esa mascara es 0xFFFFFFFF y TODA direccion
         * distinta de cero se declara desalineada — treinta y dos «got
         * unaligned memory» sobre direcciones que estaban perfectamente
         * alineadas.
         *
         * Los otros campos se llenan porque un cero ahi es igual de
         * peligroso: `AllocationGranularity` en cero hace que quien redondee
         * por el divida por cero, y los limites de usuario en cero dicen que
         * no hay espacio de direcciones. */
        #define DAVE_SBI_PAGESIZE_OFF    8
        #define DAVE_SBI_GRAN_OFF       24
        #define DAVE_SBI_LOWADDR_OFF    32
        #define DAVE_SBI_HIGHADDR_OFF   40
        { uint32_t pg = 0x1000;
          memcpy(sbi + DAVE_SBI_PAGESIZE_OFF, &pg, 4); }
        { uint64_t gran = 0x10000;
          memcpy(sbi + DAVE_SBI_GRAN_OFF, &gran, 8); }
        { uint64_t lo = 0x10000;
          memcpy(sbi + DAVE_SBI_LOWADDR_OFF, &lo, 8); }
        { uint64_t hi = 0x00007FFFFFFEFFFFull;
          memcpy(sbi + DAVE_SBI_HIGHADDR_OFF, &hi, 8); }
        return put_out(c, args[1], args[2], sbi, sizeof(sbi), args[3]);
    }
    case DAVE_SystemCurrentTimeZoneInformation:
    case DAVE_SystemDynamicTimeZoneInformation: {
        /* LA ZONA HORARIA · RTL_TIME_ZONE_INFORMATION (172 B) y su forma dinamica (432 B: + TimeZoneKeyName[128] y
         * DynamicDaylightTimeDisabled).  Es la UNICA fuente: RtlQueryTimeZoneInformation del ntdll de daVE la pide aca, y time.c compara
         * las dos puertas byte a byte.  La verdad de la caja es UTC (sesgo 0, como KUSER_SHARED_DATA.TimeZoneBias y
         * SystemTimeOfDayInformation), y los nombres son los de Windows 11 para UTC: cadenas INDIRECTAS a tzres.dll (MUI_Std -932,
         * MUI_Dlt -931 en HKLM\...\Time Zones\UTC), no el texto — una muestra que lee «Coordinated Universal Time» en claro ve otra cosa
         * que un Windows. */
        /* Y CON UNA PERSONA, la zona de la persona (tz.h): la misma tabla que siembra el registro y KUSER_SHARED_DATA */
        uint8_t tz[432];
        dave_tz_rtl(dave_tz_at(c->tz_index), tz);
        uint32_t n = (DAVE_ARG_U32(args[0]) == DAVE_SystemCurrentTimeZoneInformation) ? 172u : 432u;
        return put_out(c, args[1], args[2], tz, n, args[3]);
    }
    case DAVE_SystemTimeOfDayInformation: {
        /* SE ACEPTA UN PREFIJO, Y SOLO EN CIERTOS CORTES.
         *
         * Esta clase no es de largo fijo ni de largo libre: NT devuelve
         * EXITO con 0, 24, 32 o 48 bytes —los limites naturales de sus
         * campos— y INFO_LENGTH_MISMATCH con cualquier otro (info.c:479-497
         * lo mide con 0, 24, 32, 49 y 48).  Escribe SOLO lo que se pidio: con
         * 24 el `uCurrentTimeZoneId` del llamante queda intacto, y el oraculo
         * lo comprueba dejandolo en 0xdeadbeef.
         *
         * Tratarla como fija —que es lo que daVE hacia— rechaza los tres
         * prefijos validos; tratarla como libre acepta el 49 y escribe de
         * mas.  Las dos son un largo con un solo significado donde hacen
         * falta dos: cuanto cabe, y donde se puede cortar. */
        uint8_t tod[48];
        memset(tod, 0, sizeof(tod));
        /* BootTime y CurrentTime, en unidades de 100 ns · un uptime ridiculo
         * («la maquina lleva encendida 40 segundos») es otro tell clasico. */
        uint64_t boot = c->boot_time_100ns;
        uint64_t now  = boot + (uint64_t)c->uptime_100ns;
        memcpy(tod + 0, &boot, 8);
        memcpy(tod + 8, &now, 8);
        /* TimeZoneBias (+16, en 100 ns) · la zona de la caja: UTC si no hay persona, la de la persona si la hay (tz.h).  TimeZoneId
         * (+24) queda en 0 (TIME_ZONE_ID_UNKNOWN): ninguna zona de la tabla esta EN horario de verano en la fecha de la persona. */
        { int64_t tb = (int64_t)dave_tz_at(c->tz_index)->bias * 600000000ll; memcpy(tod + 16, &tb, 8); }
        uint32_t want = DAVE_ARG_U32(args[2]);
        if (want != 0 && want != 24 && want != 32 && want != 48) {
            if (args[3]) { uint64_t z = 0;
                           c->mem.write(c->mem.user, args[3], &z, RETLEN_W); }
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        if (want && c->mem.write(c->mem.user, args[1], tod, want) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (args[3]) {
            uint64_t r = want;
            if (c->mem.write(c->mem.user, args[3], &r, RETLEN_W) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_SystemExtendedProcessInformation:
    case DAVE_SystemProcessInformation: {
        /* ── LA LISTA DE PROCESOS ─────────────────────────────────────────
         *
         * Es LA sonda anti-sandbox.  Una muestra recorre esta lista buscando
         * `vmtoolsd.exe`, `wireshark.exe`, `procmon.exe`, `ollydbg.exe`; si
         * encuentra alguno, no ejecuta el payload.  Que daVE no la conteste
         * no la vuelve invisible: la vuelve INOBSERVABLE, que es peor — el
         * binario se va por la rama de error y el analisis ve «no hizo nada».
         *
         * daVE contesta LA VERDAD de esta maquina: los procesos que hay, que
         * hoy es UNO.  Inventar aqui una lista de procesos de escritorio
         * pondria la mentira fuera de la politica de deception, que es justo
         * lo que el goal no quiere; el hook de esta Nt* es donde una politica
         * «sandbox-limpio» agrega sus explorer.exe y svchost.exe.
         *
         * Layout x64 · winternl.h:2790, los offsets estan en el comentario de
         * cada campo del propio encabezado:
         *   +0x00 NextEntryOffset   +0x04 dwThreadCount
         *   +0x38 ProcessName (UNICODE_STRING)
         *   +0x48 dwBasePriority    +0x50 UniqueProcessId
         *   +0x58 ParentProcessId   +0x60 HandleCount
         *   +0x64 SessionId         +0x100 ti[]
         * SYSTEM_THREAD_INFORMATION mide 0x50 y su ClientId va en +0x28.
         *
         * EL NOMBRE VA DETRAS DE LOS HILOS, no entre la cabecera y ellos:
         * `ti[]` es un arreglo flexible y el llamante lo indexa desde +0x100.
         * Ponerlo en medio le haria leer el nombre como si fuera un hilo. */
        enum { SPI_HDR = 0x100, STI_BASE = 0x50, STI_EXT = 0x88 };

        int ext = (DAVE_ARG_U32(args[0]) == DAVE_SystemExtendedProcessInformation);
        const uint32_t STI = ext ? STI_EXT : STI_BASE;
        const char *nm = c->image_name ? c->image_name : "dave.exe";
        uint32_t nch = 0; while (nm[nch]) nch++;

        /* Los hilos VIVOS de esta caja · salen del almacen de objetos, que es
         * donde viven.  Contarlos aqui y no llevar un contador aparte es lo
         * que impide que los dos se separen. */
        uint32_t nthr = 0;
        if (c->objs) {
            for (int i = 0; i < DAVE_NT_OBJ_MAX; ++i) {
                const dave_nt_obj_t *o = &c->objs->o[i];
                if (o->in_use && o->type == DAVE_OBJ_THREAD && !o->thr_exited
                    && o->thr_owner_proc_id == c->self_process_id) nthr++;
            }
        }
        if (!nthr) nthr = 1;         /* el principal siempre esta */

        uint32_t namebytes = (nch + 1) * 2;
        uint32_t entry = SPI_HDR + nthr * STI;
        /* CON LA POLITICA DE ESCRITORIO, los procesos de un Windows con sesion abierta van DELANTE (dave/deception/desktop_procs.h): la
         * decision es de la politica (dave_policy_desktop), aca solo se escriben.  El propio va ultimo, hijo de explorer.exe. */
        uint64_t own_off = 0;
        if (c->desktop_procs)
            for (unsigned i = 0; i < DAVE_DESKTOP_N; ++i) own_off += desk_entry_size(&DAVE_DESKTOP_PROCS[i], STI);
        uint64_t need = own_off + entry + namebytes;

        if (DAVE_ARG_U32(args[2]) < need) {
            if (args[3]) c->mem.write(c->mem.user, args[3], &need, RETLEN_W);
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }
        if (c->desktop_procs) {
            uint32_t r = desk_write_all(c, args[1], STI);
            if (r != DAVE_STATUS_SUCCESS) return r;
        }
        const uint64_t ob = args[1] + own_off;   /* donde va la entrada del propio proceso */

        uint8_t hdr[SPI_HDR];
        memset(hdr, 0, sizeof(hdr));
        { uint32_t z = 0; memcpy(hdr + 0x00, &z, 4); }   /* NextEntryOffset=0:
                                                          * es la ULTIMA */
        memcpy(hdr + 0x04, &nthr, 4);
        { uint16_t l = (uint16_t)(nch * 2), m = (uint16_t)namebytes;
          memcpy(hdr + 0x38, &l, 2); memcpy(hdr + 0x3A, &m, 2); }
        { uint64_t p = ob + entry; memcpy(hdr + 0x40, &p, 8); }
        { uint32_t prio = 8; memcpy(hdr + 0x48, &prio, 4); }
        /* El PID · el oraculo comprueba que los dos bits bajos son CERO
         * (info.c:595), porque NT reparte los ids de cliente de cuatro en
         * cuatro.  Un pid impar delata la maquina tanto como un uptime de
         * cuarenta segundos. */
        /* EL PID QUE VE EL PROGRAMA · `c->pid`, el mismo que el TEB.
         *
         * El primer intento uso `self_process_id`, que es la identidad del
         * proceso COMO OBJETO (un id de STO) y no el pid: el test buscaba su
         * propio `GetCurrentProcessId()` en la lista y no se encontraba —
         * «Test process not found».  Dos registros del mismo hecho, otra vez,
         * y aqui la consecuencia era que el proceso no existiera para si
         * mismo. */
        { uint64_t pid = c->pid; memcpy(hdr + 0x50, &pid, 8); }
        { uint64_t ppid = c->desktop_procs ? desk_pid(c, DAVE_DESKTOP_EXPLORER_PID) : 0; memcpy(hdr + 0x58, &ppid, 8); }
        uint32_t nh = 0;
        for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
            if (c->ht && c->ht->e[i].in_use) nh++;
        memcpy(hdr + 0x60, &nh, 4);
        { uint32_t sid = DAVE_SESSION_ID; memcpy(hdr + 0x64, &sid, 4); }
        if (c->mem.write(c->mem.user, ob, hdr, sizeof(hdr)) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        /* Los hilos · cada uno con SU direccion de arranque, que es el dato
         * con el que se ve una inyeccion. */
        uint32_t k = 0;
        uint8_t ti[STI_EXT];
        if (c->objs) {
            for (int i = 0; i < DAVE_NT_OBJ_MAX && k < nthr; ++i) {
                const dave_nt_obj_t *o = &c->objs->o[i];
                if (!(o->in_use && o->type == DAVE_OBJ_THREAD && !o->thr_exited
                      && o->thr_owner_proc_id == c->self_process_id)) continue;
                memset(ti, 0, sizeof(ti));
                { uint64_t sa = o->thr_start; memcpy(ti + 0x20, &sa, 8); }
                { uint64_t pid = c->pid; memcpy(ti + 0x28, &pid, 8); }
                { uint64_t tid = o->thr_tid; memcpy(ti + 0x30, &tid, 8); }
                { uint32_t prio = 8;
                  memcpy(ti + 0x38, &prio, 4); memcpy(ti + 0x3C, &prio, 4); }
                if (ext) {
                    /* La pila y la direccion Win32 · es con lo que una
                     * herramienta atribuye un hilo a su modulo, y por eso es
                     * tambien con lo que se ve una inyeccion. */
                    /* El hilo PRINCIPAL no lleva su pila en el objeto —es de
                     * la caja, no del objeto, para no soltarla dos veces— asi
                     * que sus limites salen del contexto.  Los demas si. */
                    uint64_t sb = o->thr_is_main ? c->stack_base : o->thr_stack_top;
                    uint64_t sl = o->thr_is_main ? c->stack_limit : o->thr_stack_limit;
                    memcpy(ti + 0x50, &sb, 8);
                    memcpy(ti + 0x58, &sl, 8);
                    memcpy(ti + 0x60, &o->thr_start, 8);
                    if (o->thr_is_main) memcpy(ti + 0x68, &c->teb_base, 8);
                    /* El TEB de los hilos que creo daVE sale del fondo de
                     * TEBs y su direccion la sabe la caja, no el objeto.
                     * Decir cero es mejor que inventar una direccion
                     * plausible: una herramienta que la siga leeria basura. */
                }
                if (c->mem.write(c->mem.user, ob + SPI_HDR + k * STI,
                                 ti, STI) != 0)
                    return DAVE_STATUS_ACCESS_VIOLATION;
                k++;
            }
        }
        for (; k < nthr; ++k) {
            memset(ti, 0, sizeof(ti));
            { uint64_t sa = c->image_entry; memcpy(ti + 0x20, &sa, 8); }
            { uint64_t pid = c->pid; memcpy(ti + 0x28, &pid, 8); }
            { uint64_t tid = (uint64_t)c->tid; memcpy(ti + 0x30, &tid, 8); }
            { uint32_t prio = 8;
              memcpy(ti + 0x38, &prio, 4); memcpy(ti + 0x3C, &prio, 4); }
            if (ext) {
                /* El hilo PRINCIPAL · su pila y su TEB salen del contexto,
                 * que es donde los dejo el que armo la caja.  El oraculo
                 * comprueba que el TebBase coincide con el que
                 * `NtQueryInformationThread(ThreadBasicInformation)` devuelve
                 * (info.c:655): dos respuestas sobre el mismo hilo que no
                 * coincidan harian que una herramienta lo cuente dos veces. */
                memcpy(ti + 0x50, &c->stack_base, 8);
                memcpy(ti + 0x58, &c->stack_limit, 8);
                memcpy(ti + 0x60, &c->image_entry, 8);
                memcpy(ti + 0x68, &c->teb_base, 8);
            }
            if (c->mem.write(c->mem.user, ob + SPI_HDR + k * STI,
                             ti, STI) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }

        for (uint32_t i = 0; i < nch; ++i) {
            uint16_t w = (uint8_t)nm[i];
            if (c->mem.write(c->mem.user, ob + entry + i * 2, &w, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        { uint16_t z = 0;
          if (c->mem.write(c->mem.user, ob + entry + nch * 2, &z, 2) != 0)
              return DAVE_STATUS_ACCESS_VIOLATION; }

        if (args[3] && c->mem.write(c->mem.user, args[3], &need, RETLEN_W) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    case DAVE_SystemPerformanceInformation: {
        /* SYSTEM_PERFORMANCE_INFORMATION · 312 bytes en x64 (winternl.h:2790,
         * contados campo a campo con su alineacion).
         *
         * Son CONTADORES: paginas escritas, faltas de pagina, cambios de
         * contexto, llamadas al sistema.  daVE no los lleva y contesta CEROS
         * — que es la verdad de esta caja y no un relleno.  Una maquina con
         * cero cambios de contexto es un tell enorme, y por eso el sitio
         * donde ese numero se convierte en otro es el hook de deception y no
         * esta funcion: inventarlo aqui pondria la mentira fuera de la
         * politica.
         *
         * Acepta un buffer MAS GRANDE (el oraculo prueba size+2) y devuelve
         * siempre 312 · o sea que no es «fija» en el sentido de exigir el
         * largo exacto. */
        uint8_t spi[312];
        memset(spi, 0, sizeof(spi));
        /* SALVO LA MEMORIA · AvailablePages (+44), CommittedPages (+48), CommitLimit (+52), PeakCommitment (+56): de aca salen
         * ullAvailPhys, ullTotalPageFile y la carga de GlobalMemoryStatusEx.  En cero decian «sin memoria libre, carga 100%» al lado de
         * un total de varios GiB.  Salen del MISMO total y libre que SystemBasicInformation (c->ram_*): lo comprometido es lo usado y el
         * limite es la RAM, sin archivo de paginacion (en la verdad no lo hay). */
        { uint32_t tot = (uint32_t)(c->ram_total >> 12), av = (uint32_t)(c->ram_avail >> 12);
          if (av > tot) av = tot;
          uint32_t com = tot - av;
          memcpy(spi + 44, &av, 4); memcpy(spi + 48, &com, 4); memcpy(spi + 52, &tot, 4); memcpy(spi + 56, &com, 4); }
        return put_out_ex(c, args[1], args[2], spi, sizeof(spi), args[3], 0);
    }
    case DAVE_SystemFileCacheInformation: {
        /* SYSTEM_CACHE_INFORMATION · winternl.h:2870 · 64 bytes en x64.
         *
         * Los 64 salen del relleno tanto como de los campos: PageFaultCount
         * es un ULONG entre dos SIZE_T, asi que arrastra 4 bytes de relleno
         * detras.  El oraculo lo dice sin rodeos — «expected 64» — y son 65
         * aserciones de un solo bucle, porque recorre todos los tamaños de
         * buffer de 128 hasta 64.
         *
         * Ese bucle dice ademas COMO es la clase: acepta un buffer mas
         * grande, pero ReturnLength es SIEMPRE 64.  O sea que no es de las
         * «fijas» (que exigen largo exacto) ni de las variables de verdad
         * (cuyo largo depende del contenido).
         *
         * daVE no modela cache de archivos, y aqui contesta con ceros: es la
         * VERDAD de esta caja, no un relleno.  El sitio donde ese numero se
         * convierte en otro es el hook de deception, igual que con el numero
         * de nucleos — inventarlo aqui pondria la mentira fuera de la
         * politica, que es justo lo que el goal no quiere. */
        uint8_t sci[64];
        memset(sci, 0, sizeof(sci));
        return put_out_ex(c, args[1], args[2], sci, sizeof(sci), args[3], 0);
    }
    /* ── EL DEPURADOR DE KERNEL · la sonda anti-depurador de sistema ──────
     *
     * `SystemKernelDebuggerInformation` es como un programa pregunta si la
     * MAQUINA esta bajo un depurador de kernel (WinDbg en modo kernel).  No
     * es la misma pregunta que `PEB->BeingDebugged`, que es sobre el PROCESO,
     * y el malware hace las dos porque las dos se responden distinto.
     *
     * winternl.h:3020 · DOS BOOLEAN:
     *   DebuggerEnabled    · hay un depurador de kernel habilitado
     *   DebuggerNotPresent · …y NO esta conectado  (notar la NEGACION)
     *
     * El segundo campo esta al reves del primero A PROPOSITO en el ABI de
     * Windows, y copiar el valor del primero en el segundo —que es lo que
     * sale de leer el nombre rapido— contesta «hay un depurador conectado» a
     * una maquina limpia.  Una muestra que lee esto se va por su rama de
     * evasion y el analisis no ve el payload.
     *
     * La VERDAD de daVE: no hay depurador de kernel.  Que eso coincida con
     * lo que una muestra quiere ver es casualidad; la mentira, si hace falta,
     * la pone la politica. */
    case DAVE_SystemKernelDebuggerInformation: {
        uint8_t k[2];
        k[0] = 0;                        /* DebuggerEnabled    = FALSE */
        k[1] = 1;                        /* DebuggerNotPresent = TRUE  */
        return put_out_ex(c, args[1], args[2], k, sizeof(k), args[3], 0);
    }
    case DAVE_SystemKernelDebuggerInformationEx: {
        /* winternl.h:3025 · TRES BOOLEAN, y el tercero NO esta negado:
         *   DebuggerAllowed · DebuggerEnabled · DebuggerPresent
         * O sea que la version Ex invierte el sentido del ultimo campo
         * respecto de la vieja.  Reusar la estructura de dos y sumarle un
         * byte —que es lo que parece razonable— contesta «hay un depurador»
         * justo donde la otra contestaba que no. */
        uint8_t k[3] = { 0, 0, 0 };
        return put_out_ex(c, args[1], args[2], k, sizeof(k), args[3], 0);
    }

    /* ── LA CUOTA DEL REGISTRO ────────────────────────────────────────────
     *
     * winternl.h:3098 · ULONG, ULONG, PVOID.  En x64 el puntero fuerza
     * alineacion a ocho, asi que la estructura mide DIECISEIS y no doce: hay
     * cuatro bytes de relleno detras del segundo ULONG.  Contar doce hace que
     * el llamador lea el tercer campo corrido y que `ReturnLength` no cuadre
     * con lo que el compilador reservo. */
    case DAVE_SystemRegistryQuotaInformation: {
        uint8_t q[16];
        memset(q, 0, sizeof(q));
        /* Lo que daVE PUEDE decir de verdad: cuantas claves caben y cuantas
         * hay.  La cuota de Windows se mide en bytes y daVE no tiene un
         * almacen de registro con presupuesto en bytes — tiene un numero de
         * ranuras.  Se informa esa magnitud, escalada por el tamaño maximo de
         * una clave, en vez de un numero redondo inventado: un valor que no
         * sale de ningun lado es indistinguible de un dato para quien lo lee,
         * y esta llamada existe justo para que alguien lo lea. */
        uint32_t allowed = (uint32_t)(DAVE_REG_MAX_KEYS * DAVE_REG_PATH_MAX);
        uint32_t used    = c->reg ? (uint32_t)(c->reg->n_live * DAVE_REG_PATH_MAX) : 0;
        memcpy(q + 0, &allowed, 4);
        memcpy(q + 4, &used, 4);
        return put_out_ex(c, args[1], args[2], q, sizeof(q), args[3], 0);
    }

    /* ── EL AJUSTE DEL RELOJ ──────────────────────────────────────────────
     *
     * winternl.h · SYSTEM_TIME_ADJUSTMENT_QUERY · ULONG, ULONG, BOOLEAN → 12
     * bytes con el relleno.
     *
     * `TimeIncrement` es cada cuanto avanza el reloj del sistema, y es un
     * tell: el valor de una maquina real es 156250 unidades de 100 ns (15,625
     * ms, el periodo del temporizador de NT).  daVE informa SU periodo, que
     * es el mismo dato que ya publica por otro lado. */
    case DAVE_SystemTimeAdjustmentInformation: {
        uint8_t t[12];
        memset(t, 0, sizeof(t));
        uint32_t inc = (uint32_t)(c->qpc_step ? c->qpc_step : 156250u);
        memcpy(t + 0, &inc, 4);          /* TimeAdjustment */
        memcpy(t + 4, &inc, 4);          /* TimeIncrement  */
        t[8] = 1;                        /* TimeAdjustmentDisabled = TRUE ·
                                          * daVE no sincroniza con nada */
        return put_out_ex(c, args[1], args[2], t, sizeof(t), args[3], 0);
    }

    /* ── LOS TIEMPOS POR PROCESADOR · LA sonda anti-sandbox del reloj ─────
     *
     * winternl.h:2914 · un arreglo, UNA ENTRADA POR PROCESADOR:
     *   IdleTime(8) KernelTime(8) UserTime(8) Reserved1[2](16) Reserved2(4)
     * = 48 bytes con el relleno final que impone la alineacion a ocho de los
     * LARGE_INTEGER.  Contar 44 corre todas las entradas menos la primera, y
     * el sintoma es «a partir del segundo nucleo los numeros son basura».
     *
     * POR QUE IMPORTA: una maquina de verdad lleva HORAS de IdleTime
     * acumulado.  Un sandbox recien arrancado lleva segundos, y la proporcion
     * entre ocioso y ocupado es de las comprobaciones mas baratas que existen
     * — no necesita ninguna API sospechosa, solo restar dos numeros.
     *
     * Los numeros salen del uptime que daVE YA publica en
     * `SystemTimeOfDayInformation`.  Que salgan de ahi y no de una constante
     * es la mitad del punto: dos registros del mismo hecho se separan, y una
     * muestra que compare las dos respuestas veria una maquina cuyo tiempo
     * encendida no cuadra con lo que sus nucleos estuvieron haciendo.  Eso es
     * un tell PEOR que un uptime corto, porque ninguna maquina real lo tiene.
     *
     * El reparto es la verdad de esta caja: daVE no planifica hilos de
     * usuario en varios nucleos, asi que casi todo el tiempo esta ocioso. */
    case DAVE_SystemProcessorPerformanceInformation: {
        uint32_t np = c->n_processors ? c->n_processors : 1;
        if (np > 64) np = 64;
        uint32_t need = np * 48u;
        uint8_t buf[64 * 48];
        memset(buf, 0, need);

        uint64_t up = c->uptime_100ns;
        /* Lo que la caja EJECUTO de verdad · una syscall es tiempo de kernel
         * y lo demas es de usuario.  No hay contador de ciclos aqui, asi que
         * se informa la magnitud que si se midio —las llamadas— escalada al
         * periodo del temporizador.  Es una cota inferior honesta, y esta
         * dicho; inventar un porcentaje seria poner un numero con pinta de
         * medicion donde no hubo ninguna. */
        uint64_t ncalls = 0;
        { const dave_nt_stats_t *st = dave_nt_stats();
          if (st) for (int k = 0; k < 4; ++k) ncalls += st->calls[k]; }
        uint64_t kern = ncalls * (c->qpc_step ? c->qpc_step : 156250u);
        if (kern > up) kern = up;
        uint64_t idle = up - kern;
        for (uint32_t i = 0; i < np; ++i) {
            uint8_t *e = buf + i * 48;
            /* El nucleo 0 es el que corre · los demas estan ociosos enteros,
             * que es literalmente cierto en esta caja. */
            uint64_t k = (i == 0) ? kern : 0;
            uint64_t d = (i == 0) ? idle : up;
            memcpy(e + 0,  &d, 8);       /* IdleTime   */
            memcpy(e + 8,  &k, 8);       /* KernelTime */
            /* UserTime queda en cero · daVE no lo mide, y un cero medido es
             * distinto de un numero repartido a ojo. */
        }
        return put_out_ex(c, args[1], args[2], buf, need, args[3], 0);
    }

    /* ── LA TOPOLOGIA DE PROCESADORES ─────────────────────────────────────
     *
     * winnt.h · SYSTEM_LOGICAL_PROCESSOR_INFORMATION · en x64 son 32 bytes:
     *   ProcessorMask(8) Relationship(4) [relleno 4] union(16)
     * La union lleva un `ULONGLONG Reserved[2]`, y ESO es lo que la alinea a
     * ocho y la hace medir 16 — contar la rama mas corta (un solo BYTE en
     * ProcessorCore) daria 16 bytes de estructura y todas las entradas
     * saldrian corridas a partir de la segunda.
     *
     * POR QUE IMPORTA: «menos de dos nucleos» es la comprobacion anti-sandbox
     * mas comun que existe, y esta es la llamada con la que se responde de
     * verdad — `GetLogicalProcessorInformation` no hace otra cosa.
     *
     * EL NUMERO SALE DE `c->n_processors`, EL MISMO QUE
     * `SystemBasicInformation`.  El oraculo lo comprueba de rebote: cuenta
     * los bits de las mascaras de tipo Core y los compara contra el
     * `dwNumberOfProcessors` que saco de la OTRA clase (info.c:1225).  Dos
     * registros del mismo hecho que se separan es el defecto que este arbol
     * lleva pagando; aqui el oraculo lo mide directamente. */
    case DAVE_SystemLogicalProcessorInformation: {
        uint32_t np = c->n_processors ? c->n_processors : 1;
        if (np > 32) np = 32;            /* la mascara es de ULONG_PTR */
        /* Un Core por procesador, mas UN Package y UN NumaNode que los
         * cubren a todos · es la topologia de una maquina de un socket, que
         * es lo que esta caja es. */
        uint32_t nent = np + 2;
        uint8_t buf[34 * 32];
        memset(buf, 0, nent * 32u);
        uint64_t all = (np >= 64) ? ~0ull : ((1ull << np) - 1ull);

        for (uint32_t i = 0; i < np; ++i) {
            uint8_t *e = buf + i * 32;
            uint64_t mask = 1ull << i;
            uint32_t rel = 0;            /* RelationProcessorCore */
            memcpy(e + 0, &mask, 8);
            memcpy(e + 8, &rel, 4);
            /* ProcessorCore.Flags = 0 · sin SMT.  Un 1 diria que el nucleo
             * comparte hilos, y eso cambia como un programa reparte trabajo. */
        }
        { uint8_t *e = buf + np * 32; uint32_t rel = 1;   /* RelationNumaNode */
          memcpy(e + 0, &all, 8); memcpy(e + 8, &rel, 4);
          /* NumaNode.NodeNumber = 0 */ }
        { uint8_t *e = buf + (np + 1) * 32; uint32_t rel = 3; /* …Package */
          memcpy(e + 0, &all, 8); memcpy(e + 8, &rel, 4); }

        return put_out_ex(c, args[1], args[2], buf, nent * 32u, args[3], 0);
    }

    /* ── pid → NOMBRE DE IMAGEN · y un protocolo de tres pasos ───────────
     *
     * winternl.h:3132 · SYSTEM_PROCESS_ID_INFORMATION:
     *   ULONG_PTR ProcessId; UNICODE_STRING ImageName;
     *
     * El buffer es de ENTRADA Y SALIDA, que es lo raro de esta clase: el
     * llamador pone el pid Y el `Buffer`/`MaximumLength` donde quiere el
     * nombre, y NT contesta en tres pasos distinguibles:
     *
     *   0 · `ImageName.Length` no es 0  → STATUS_INVALID_PARAMETER · es un
     *                                     campo de SALIDA y traerlo puesto
     *                                     significa que el llamador cree que
     *                                     ya hay un nombre ahi.  VA PRIMERO,
     *                                     antes incluso que el pid;
     *   1 · el pid no existe            → STATUS_INVALID_CID · y NO se toca
     *                                     `ImageName`, ni siquiera el
     *                                     MaximumLength que el llamador puso;
     *   2 · existe pero no hay sitio    → STATUS_INFO_LENGTH_MISMATCH ·
     *                                     `Length` queda en 0 y
     *                                     `MaximumLength` dice cuanto hace
     *                                     falta (el nombre MAS el terminador);
     *   3 · hay sitio y el Buffer es
     *       ilegible                    → STATUS_ACCESS_VIOLATION · pero
     *                                     `Length` YA sale puesto, porque el
     *                                     largo se supo antes de intentar
     *                                     escribir.
     *
     * Los tres son observables y el oraculo los mide uno por uno.  Fundirlos
     * en «fallo» le quita al programa la unica forma de saber si tiene que
     * agrandar el buffer o si el pid no estaba.
     *
     * Y `MaximumLength` es `Length + 2` · los dos bytes del NUL final.  El
     * uno-mas-uno de siempre, con la diferencia de que aqui el oraculo lo
     * comprueba en las dos direcciones. */
    case DAVE_SystemProcessIdInformation: {
        const uint32_t NEED = 24u;       /* 8 + UNICODE_STRING(16) en x64 */
        uint32_t blen = DAVE_ARG_U32(args[2]);
        if (args[3]) { uint32_t r = NEED;
                       if (c->mem.write(c->mem.user, args[3], &r, RETLEN_W) != 0)
                           return DAVE_STATUS_ACCESS_VIOLATION; }
        if (blen < NEED) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        if (!args[1]) return DAVE_STATUS_ACCESS_VIOLATION;

        uint64_t pid = 0;
        uint16_t nlen_in = 0, maxl = 0;
        uint64_t nbuf = 0;
        if (c->mem.read(c->mem.user, args[1], &pid, 8) != 0 ||
            c->mem.read(c->mem.user, args[1] + 8,  &nlen_in, 2) != 0 ||
            c->mem.read(c->mem.user, args[1] + 10, &maxl, 2) != 0 ||
            c->mem.read(c->mem.user, args[1] + 16, &nbuf, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        /* Paso 0 · `ImageName.Length` TIENE QUE VENIR EN CERO.
         *
         * Es un campo de SALIDA, y NT se niega si el llamador lo trae puesto:
         * STATUS_INVALID_PARAMETER, sin tocar nada.  Parece pedanteria y no
         * lo es — un `Length` distinto de cero significa que el llamador cree
         * que ahi ya hay un nombre, y escribirle encima le da un nombre
         * nuevo en una estructura que el da por leida.
         *
         * Y VA ANTES QUE LA COMPROBACION DEL PID.  El oraculo lo mide con un
         * pid inexistente Y un `Length` puesto (info.c:3988), y exige
         * INVALID_PARAMETER, no INVALID_CID: el orden de las comprobaciones es
         * observable, igual que en la escalera del OBJECT_ATTRIBUTES.
         *
         * Lo encontro una CORRIDA, no una lectura.  Sin esta comprobacion el
         * oraculo seguia adelante con una estructura que daVE le habia
         * reescrito y se moria treinta lineas despues, en un `wcscmp` sobre
         * un buffer que ya no era el suyo — el fault llegaba como un salto a
         * datos, que no se parece en nada a su causa. */
        if (nlen_in != 0) return DAVE_STATUS_INVALID_PARAMETER;

        /* Paso 1 · solo se conoce ESTE proceso.  Decir que si a cualquier pid
         * seria peor que decir que no: el programa creeria estar mirando otro
         * proceso y le atribuiria a EL lo que lea. */
        if (pid != (uint64_t)c->pid) return DAVE_STATUS_INVALID_CID;

        char path[160];
        image_path(c, 1, path, sizeof(path));
        uint16_t nlen = (uint16_t)(strlen(path) * 2);

        /* Paso 2 · no hay sitio · se dice CUANTO hace falta, con su NUL. */
        if (maxl < nlen + 2) {
            uint16_t z = 0, need = (uint16_t)(nlen + 2);
            if (c->mem.write(c->mem.user, args[1] + 8,  &z, 2) != 0 ||
                c->mem.write(c->mem.user, args[1] + 10, &need, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }

        /* El largo se publica ANTES de intentar escribir · si el buffer no se
         * deja, el llamador se queda igual sabiendo cuanto medía. */
        { uint16_t need = (uint16_t)(nlen + 2);
          if (c->mem.write(c->mem.user, args[1] + 8,  &nlen, 2) != 0 ||
              c->mem.write(c->mem.user, args[1] + 10, &need, 2) != 0)
              return DAVE_STATUS_ACCESS_VIOLATION; }

        /* Paso 3 · ahora si. */
        if (!nbuf) return DAVE_STATUS_ACCESS_VIOLATION;
        for (uint32_t i = 0; i * 2 < nlen; ++i) {
            uint16_t wc = (uint16_t)(uint8_t)path[i];
            if (c->mem.write(c->mem.user, nbuf + i * 2, &wc, 2) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
        }
        { uint16_t z = 0;
          if (c->mem.write(c->mem.user, nbuf + nlen, &z, 2) != 0)
              return DAVE_STATUS_ACCESS_VIOLATION; }
        return DAVE_STATUS_SUCCESS;
    }

    case DAVE_SystemHandleInformation: {
        /* LA TABLA DE HANDLES DEL SISTEMA.
         *
         * daVE puede contestarla de verdad —tiene la tabla— y ademas TIENE
         * que contestarla: era la que mataba la corrida del oraculo.  Al
         * devolver INVALID_INFO_CLASS sin poner ReturnLength, info.c se
         * quedaba con el 0xDEADBEEF que habia dejado de centinela, lo tomaba
         * por un tamaño y pedia 3,7 GiB.
         *
         * SYSTEM_HANDLE_ENTRY en x64 · winternl.h:2935.  24 bytes, y los 24
         * importan: el campo `ObjectPointer` es un puntero, asi que el
         * compilador mete 0 de relleno tras los 8 primeros bytes y otros 4
         * al final.  Contar 20 aqui haria que el test leyera cada entrada
         * corrida — y como la primera saldria bien, el sintoma seria «a
         * partir de la segunda los datos son basura».
         *
         *   +0  ULONG  OwnerPid
         *   +4  BYTE   ObjectType
         *   +5  BYTE   HandleFlags
         *   +6  USHORT HandleValue
         *   +8  PVOID  ObjectPointer
         *   +16 ULONG  AccessMask
         *   +20 relleno
         *
         * Y la cabecera: ULONG Count en +0, el vector en +8 · el mismo
         * relleno, por el mismo motivo. */
        enum { HDR = 8, ENT = 24 };
        uint32_t n = 0;
        for (int i = 0; i < DAVE_HANDLE_MAX; ++i)
            if (c->ht && c->ht->e[i].in_use) n++;

        uint64_t need = (uint64_t)HDR + (uint64_t)n * ENT;
        /* El LARGO PRIMERO · es la mitad util de la respuesta cuando no cabe,
         * y es exactamente lo que faltaba.  Un INFO_LENGTH_MISMATCH sin
         * ReturnLength no es un error: es un error que ademas miente, porque
         * el que llama usa lo que haya en la variable. */
        if (DAVE_ARG_U32(args[2]) < need) {
            if (args[3]) c->mem.write(c->mem.user, args[3], &need, RETLEN_W);
            return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        }

        if (c->mem.write(c->mem.user, args[1], &n, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        { uint32_t pad = 0;
          if (c->mem.write(c->mem.user, args[1] + 4, &pad, 4) != 0)
              return DAVE_STATUS_ACCESS_VIOLATION; }

        uint32_t k = 0;
        for (int i = 0; i < DAVE_HANDLE_MAX && k < n; ++i) {
            if (!c->ht->e[i].in_use) continue;
            const dave_handle_entry_t *e = &c->ht->e[i];
            uint8_t ent[ENT];
            memset(ent, 0, sizeof(ent));
            uint32_t pid = c->self_process_id;
            memcpy(ent + 0, &pid, 4);
            ent[4] = (uint8_t)e->type;
            /* Las banderas se dan tal cual las guarda la tabla · OBJ_INHERIT
             * y OBJ_PROTECT_CLOSE tienen aqui los mismos bits que en NT, y
             * traducirlos «por si acaso» es como se pierde el unico dato que
             * el test comprueba de esta estructura. */
            ent[5] = (uint8_t)e->attrs;
            { uint16_t hv = (uint16_t)dave_ht_index_to_handle(i);
              memcpy(ent + 6, &hv, 2); }
            /* ObjectPointer · la identidad del STO, no una direccion.  Es lo
             * que permite ver que dos handles apuntan al MISMO objeto, que es
             * la arista que el grafo de procedencia necesita.  Inventar un
             * puntero de kernel seria ademas regalar una direccion que no
             * existe. */
            { uint64_t op = e->obj_id;
              memcpy(ent + 8, &op, 8); }
            { uint32_t am = e->access;
              memcpy(ent + 16, &am, 4); }
            if (c->mem.write(c->mem.user, args[1] + HDR + (uint64_t)k * ENT,
                             ent, ENT) != 0)
                return DAVE_STATUS_ACCESS_VIOLATION;
            k++;
        }
        if (args[3] && c->mem.write(c->mem.user, args[3], &need, RETLEN_W) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }
    default:
        dave_nt_unmodeled(c, "NtQuerySystemInformation", DAVE_ARG_U32(args[0]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtQueryPerformanceCounter(*PerformanceCounter, *PerformanceFrequency) */
static uint32_t nt_qpc(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (!args[0]) return DAVE_STATUS_ACCESS_VIOLATION;

    /* El contador AVANZA en cada llamada.  Uno que no avanza es la huella mas
     * barata que existe: dos QPC seguidos con el mismo valor dicen «aqui el
     * tiempo no corre», y media familia de packers mide justo eso.
     * Cuanto avanza es decision de la politica de timing; que avance, no. */
    c->qpc += c->qpc_step ? c->qpc_step : 1000;

    /* Pasa por la cadena de deception ANTES de escribir el buffer · es lo
     * que permite que un funtor de timing sincronice `qpc` con
     * `uptime_100ns`, que es la coherencia que el Hito 5 pide.  Sin esto el
     * QPC avanza por su cuenta y el resto del reloj por la suya. */
    uint64_t qpc_val = c->qpc;
    uint32_t hook_st = dave_nt_apply_hook(c, DAVE_HOOK_TIMING,
                                          "NtQueryPerformanceCounter",
                                          DAVE_STATUS_SUCCESS, &qpc_val);
    if (hook_st != DAVE_STATUS_SUCCESS) return hook_st;

    if (c->mem.write(c->mem.user, args[0], &qpc_val, 8) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (args[1]) {
        uint64_t f = c->qpc_freq ? c->qpc_freq : 10000000ull;
        if (c->mem.write(c->mem.user, args[1], &f, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
    }
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryInformationThread(ThreadHandle, Class, Buffer, Length, *ReturnLength)
 *
 * THREAD_BASIC_INFORMATION no esta en winternl.h · solo se implementa lo que
 * se puede fundamentar, y el resto dice INVALID_INFO_CLASS en vez de
 * devolver ceros con pinta de dato. */
/* THREADINFOCLASS · winternl.h:2183.  Los indices se contaron sobre ESA
 * enumeracion y no de memoria: van seguidos y un error de uno no falla, hace
 * que se conteste otra pregunta. */
#define DAVE_ThreadBasicInformation        0
#define DAVE_ThreadAffinityMask            4
#define DAVE_ThreadQuerySetWin32StartAddr  9
#define DAVE_ThreadAmILastThread          12
#define DAVE_ThreadIdealProcessor         13
#define DAVE_ThreadIsTerminated           20

/* Como put_out, pero SIN escribir ReturnLength cuando el largo no cuadra.
 *
 * Lo dice el oraculo y es al reves de lo que hacen las clases de tamaño
 * variable: `info.c:3186` llama con `sizeof(data)-1` y despues comprueba que
 * `len` siguiera valiendo su centinela `0xdeadbeef`.  Tiene sentido — para
 * una clase de tamaño fijo no hay nada que negociar, el que llama ya sabia
 * cuanto medía — pero es una regla POR CLASE y no global, y se aplica solo
 * donde esta medida. */
static uint32_t put_fixed_quiet(dave_io_ctx_t *c, uint64_t buf, uint64_t buflen,
                                const void *src, uint64_t n, uint64_t retlen_ptr)
{
    if (DAVE_ARG_U32(buflen) != n) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
    if (c->mem.write(c->mem.user, buf, src, (size_t)n) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    if (retlen_ptr && c->mem.write(c->mem.user, retlen_ptr, &n, RETLEN_W) != 0)
        return DAVE_STATUS_ACCESS_VIOLATION;
    return DAVE_STATUS_SUCCESS;
}

/* NtQueryInformationThread(ThreadHandle, Class, Buffer, Length, *ReturnLength) */
static uint32_t nt_qit(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;

    /* El handle antes que la clase · igual que en los procesos (O15).  El 0
     * no es «este hilo»: NtCurrentThread() es (HANDLE)-2. */
    if (args[0] == 0) return DAVE_STATUS_INVALID_HANDLE;
    /* UN HANDLE A OTRO HILO YA ES CONTESTABLE.
     *
     * Esta rama devolvia NOT_IMPLEMENTED para cualquier handle que no fuera
     * el pseudo-handle -2, y tenia razon cuando daVE no tenia objetos de
     * hilo.  Ahora los tiene: `NtOpenThread` devuelve un handle a un objeto
     * con su tid, su pila y su direccion de arranque, asi que negarse a
     * describirlo es esconder algo que SI se sabe.
     *
     * Y esconderlo tiene consecuencia: el oraculo abre su propio hilo por
     * CLIENT_ID y pregunta por el (info.c:710); sin respuesta, la direccion
     * de TEB con la que compara la lista de procesos queda sin calcular y
     * arrastra otra asercion.
     *
     * Lo que sigue sin contestarse es un hilo de OTRO proceso, que es otra
     * cosa: ahi no hay objeto, y se cuenta. */
    dave_nt_obj_t *th = 0;
    if (args[0] != DAVE_CURRENT_THREAD) {
        const dave_handle_entry_t *e = dave_ht_lookup(c->ht, (dave_handle_t)args[0]);
        if (!e) return DAVE_STATUS_INVALID_HANDLE;
        if (e->type != DAVE_OBJ_THREAD) return DAVE_STATUS_OBJECT_TYPE_MISMATCH;
        th = c->objs ? dave_objs_by_id(c->objs, e->obj_id) : 0;
        if (!th) return DAVE_STATUS_INVALID_HANDLE;
        if (th->thr_owner_proc_id != c->self_process_id) {
            c->n_cross_process++;
            return DAVE_STATUS_NOT_IMPLEMENTED;
        }
    }

    switch (DAVE_ARG_U32(args[1])) {
    case DAVE_ThreadBasicInformation: {
        /* THREAD_BASIC_INFORMATION en x64 · 48 bytes:
         *   +0  NTSTATUS  ExitStatus      (+4 de relleno · lo que sigue es un
         *                                  puntero y se alinea a 8)
         *   +8  PVOID     TebBaseAddress
         *   +16 CLIENT_ID { UniqueProcess, UniqueThread }
         *   +32 ULONG_PTR AffinityMask
         *   +40 LONG      Priority
         *   +44 LONG      BasePriority   */
        uint8_t tbi[48];
        memset(tbi, 0, sizeof(tbi));
        /* El TEB del hilo PRINCIPAL lo sabe el contexto; el de los demas lo
         * sabe la caja y no el objeto, asi que se dice CERO en vez de
         * inventar una direccion plausible. */
        if (!th || th->thr_is_main) memcpy(tbi + 8, &c->teb_base, 8);
        /* UniqueProcess es el PID, no el id de objeto del proceso · el
         * primer intento puso `self_process_id` y el oraculo comparaba
         * contra `GetCurrentProcessId()`.  Dos numeros distintos con nombres
         * parecidos, otra vez. */
        { uint64_t p = c->pid;
          uint64_t t = th ? th->thr_tid : (uint64_t)c->tid;
          memcpy(tbi + 16, &p, 8); memcpy(tbi + 24, &t, 8); }
        if (th && th->thr_exited) {
            uint32_t es = th->thr_exit_status; memcpy(tbi + 0, &es, 4);
        }
        { uint64_t aff = dave_cpu_mask(c->n_processors); memcpy(tbi + 32, &aff, 8); }   /* los que la caja presenta */
        { int32_t pr = 8; memcpy(tbi + 40, &pr, 4); memcpy(tbi + 44, &pr, 4); }
        return put_fixed_quiet(c, args[2], args[3], tbi, sizeof(tbi), args[4]);
    }
    case DAVE_ThreadAffinityMask: {
        uint64_t aff = dave_cpu_mask(c->n_processors);
        return put_fixed_quiet(c, args[2], args[3], &aff, 8, args[4]);
    }
    case DAVE_ThreadQuerySetWin32StartAddr: {
        /* La direccion donde EMPEZO el hilo.  Para el principal es el punto
         * de entrada de la imagen, y el oraculo lo comprueba contra
         * `module + nt->OptionalHeader.AddressOfEntryPoint` — o sea que
         * inventar un valor plausible no alcanza: tiene que ser EL de esta
         * imagen.
         *
         * Y es un dato que el analisis quiere de verdad: un hilo cuya
         * direccion de inicio cae FUERA de cualquier modulo mapeado es la
         * firma de una inyeccion, y sin esta clase no se puede mirar. */
        uint64_t entry = c->image_entry;
        return put_fixed_quiet(c, args[2], args[3], &entry, 8, args[4]);
    }
    case DAVE_ThreadAmILastThread: {
        /* daVE despacha en un solo hilo · la verdad es que SI es el ultimo. */
        uint32_t last = 1;
        return put_fixed_quiet(c, args[2], args[3], &last, 4, args[4]);
    }
    case DAVE_ThreadIdealProcessor: {
        uint32_t idp = 0;
        return put_fixed_quiet(c, args[2], args[3], &idp, 4, args[4]);
    }
    case DAVE_ThreadIsTerminated: {
        /* Si estuviera terminado no estaria preguntando. */
        uint32_t term = 0;
        return put_fixed_quiet(c, args[2], args[3], &term, 4, args[4]);
    }
    default:
        dave_nt_unmodeled(c, "NtQueryInformationThread", DAVE_ARG_U32(args[1]));
        return DAVE_STATUS_INVALID_INFO_CLASS;
    }
}

/* NtSetInformationThread(ThreadHandle, Class, Buffer, Length)
 *
 * ThreadHideFromDebugger (17) es una tecnica anti-debug: el binario le pide al
 * kernel que deje de notificar al depurador.  daVE no tiene depurador que
 * ocultar, asi que la operacion es un exito trivial — pero se CUENTA, porque
 * pedirla es en si misma la señal. */
#define DAVE_ThreadHideFromDebugger 17   /* SIN VERIFICAR · no esta en winternl.h */
static uint32_t nt_sit(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    if (DAVE_ARG_U32(args[1]) == DAVE_ThreadHideFromDebugger) {
        c->n_hide_from_debugger++;
        if (c->prov) {
            dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
            ev.subj_pid = c->pid; ev.subj_tid = c->tid;
            ev.nt_id = id_of("NtSetInformationThread");
            ev.pred = DAVE_PRED_DECEIVED;
            ev.objkind = DAVE_OBJK_PROCESS;
            ev.object = c->self_process_id;
            ev.extra = DAVE_ThreadHideFromDebugger;
            ev.timestamp = c->prov->next_seq;
            dave_prov_emit(c->prov, &ev);
        }
        return DAVE_STATUS_SUCCESS;
    }
    if (DAVE_ARG_U32(args[1]) == 5 /* ThreadImpersonationToken */) {
        uint64_t tok = 0;
        if (DAVE_ARG_U32(args[3]) != 8) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        if (c->mem.read(c->mem.user, args[2], &tok, 8) != 0) return DAVE_STATUS_ACCESS_VIOLATION;
        return dave_token_set_thread(c, args[0], tok);
    }
    dave_nt_unmodeled(c, "NtSetInformationThread", DAVE_ARG_U32(args[1]));
    return DAVE_STATUS_INVALID_INFO_CLASS;
}

/* NtSetInformationProcess(ProcessHandle, Class, Buffer, Length) */
static uint32_t nt_sip(void *ctx, const uint64_t *args, uint64_t *out)
{
    (void)out;
    dave_io_ctx_t *c = ctx;
    if (!c || !args) return DAVE_STATUS_INVALID_PARAMETER;
    int who = dave_nt_process_self(c, args[0]);
    if (who < 0) return DAVE_STATUS_INVALID_HANDLE;
    if (who == 0) { c->n_cross_process++; return DAVE_STATUS_NOT_IMPLEMENTED; }

    if (DAVE_ARG_U32(args[1]) == DAVE_ProcessExecuteFlags) {
        if (DAVE_ARG_U32(args[3]) != 4) return DAVE_STATUS_INFO_LENGTH_MISMATCH;
        uint32_t f = 0;
        if (c->mem.read(c->mem.user, args[2], &f, 4) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;

        /* PERMANENT es permanente · una vez puesto, NT no deja cambiarlo.
         * Dejarlo cambiar seria regalar una vuelta atras que Windows no da, y
         * un binario que la encuentre sabe que no esta en Windows. */
        if (c->execute_flags & DAVE_MEM_EXECUTE_OPTION_PERMANENT)
            return DAVE_STATUS_ACCESS_DENIED;

        c->execute_flags = f;
        if (f & DAVE_MEM_EXECUTE_OPTION_ENABLE) {
            /* SE CUENTA · lo pide justo quien va a ejecutar desde una pagina
             * de datos, y es de las cosas mas informativas que un binario
             * hace antes de desempacarse. */
            c->n_dep_disabled++;
            if (c->prov) {
                dave_prov_event_t ev; memset(&ev, 0, sizeof(ev));
                ev.subj_pid = c->pid; ev.subj_tid = c->tid;
                ev.nt_id = id_of("NtSetInformationProcess");
                ev.pred = DAVE_PRED_MAP;   /* como NtProtectVirtualMemory · es un cambio de lo ejecutable */
                ev.objkind = DAVE_OBJK_PROCESS;
                ev.object = c->self_process_id;
                ev.extra = f;
                ev.timestamp = c->prov->next_seq;
                dave_prov_emit(c->prov, &ev);
            }
        }
        return DAVE_STATUS_SUCCESS;
    }
    if (DAVE_ARG_U32(args[1]) == DAVE_ProcessThreadStackAllocation) {
        /* ── RESERVAR UNA PILA SIN CREAR EL HILO ─────────────────────────
         *
         * `PROCESS_STACK_ALLOCATION_INFORMATION` son tres `SIZE_T`:
         * ReserveSize, ZeroBits y StackBase — y el tercero es de SALIDA.  La
         * variante EX le pone delante cuatro ULONG (el nodo NUMA preferido y
         * tres reservados), asi que mide 40 en vez de 24 y la estructura de
         * verdad empieza en +16.
         *
         * Es una RESERVA y nada mas: nada queda comprometido, y el oraculo lo
         * comprueba preguntandole a `NtQueryVirtualMemory` por el resultado y
         * exigiendo MEM_RESERVE con proteccion CERO (info.c:2901).  Una
         * region comprometida ahi le diria al programa que ya puede escribir
         * en su pila futura.
         *
         * LAS DOS LONGITUDES SE COMPRUEBAN EXACTAS · el oraculo prueba
         * `sizeof-1` y `sizeof+1` en las dos formas (info.c:2924-2935).  Un
         * `>=` dejaria pasar una estructura que no es ninguna de las dos. */
        uint32_t len = DAVE_ARG_U32(args[3]);
        uint64_t base_off;
        if (len == 24)      base_off = 0;
        else if (len == 40) base_off = 16;
        else return DAVE_STATUS_INFO_LENGTH_MISMATCH;

        uint64_t reserve = 0, zbits = 0;
        if (c->mem.read(c->mem.user, args[2] + base_off, &reserve, 8) != 0 ||
            c->mem.read(c->mem.user, args[2] + base_off + 8, &zbits, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        if (!reserve || !c->vm) return DAVE_STATUS_INVALID_PARAMETER;

        uint64_t base = 0, size = reserve;
        uint32_t st = dave_vm_alloc(c->vm, &base, &size, zbits,
                                    DAVE_MEM_RESERVE, DAVE_PAGE_READWRITE);
        if (st != DAVE_STATUS_SUCCESS) return st;
        if (c->mem.write(c->mem.user, args[2] + base_off + 16, &base, 8) != 0)
            return DAVE_STATUS_ACCESS_VIOLATION;
        return DAVE_STATUS_SUCCESS;
    }

    dave_nt_unmodeled(c, "NtSetInformationProcess", DAVE_ARG_U32(args[1]));
    return DAVE_STATUS_INVALID_INFO_CLASS;
}

/* NtQuerySystemInformationEx(Class, InputBuffer, InputBufferLength,
 *                            Buffer, Length, *ReturnLength) · la version con
 * buffer de entrada.  Ninguna de las clases que daVE atiende LO USA, asi que
 * relega a `nt_qsi` con los tres argumentos de salida — dos implementaciones
 * del mismo switch serian el defecto de siempre. */
static uint32_t nt_qsi_ex(void *ctx, const uint64_t *args, uint64_t *out)
{
    uint64_t a[4];
    a[0] = args[0];   /* Class            */
    a[1] = args[3];   /* Buffer           */
    a[2] = args[4];   /* Length           */
    a[3] = args[5];   /* *ReturnLength    */
    return nt_qsi(ctx, a, out);
}

/* NtGetCurrentProcessorNumber · daVE corre en UNA cpu.  En x64 real esto no es
 * un syscall (es un `mov` sobre el GS), pero daVE lo tiene en la tabla: la
 * respuesta honesta es 0, que coincide ademas con STATUS_SUCCESS. */
static uint32_t nt_get_processor_number(void *ctx, const uint64_t *args,
                                        uint64_t *out)
{
    (void)ctx; (void)args;
    if (out) *out = 0;
    return 0;
}

int dave_info_register(void)
{
    static const struct { const char *n; dave_nt_handler_t f; } m[] = {
        { "NtQueryInformationProcess", nt_qip },
        { "NtQuerySystemInformation",  nt_qsi },
        { "NtQuerySystemInformationEx", nt_qsi_ex },
        { "NtGetCurrentProcessorNumber", nt_get_processor_number },
        { "NtQueryPerformanceCounter", nt_qpc },
        { "NtQueryInformationThread",  nt_qit },
        { "NtSetInformationThread",    nt_sit },
        { "NtSetInformationProcess",   nt_sip },
    };
    int n = 0;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); ++i) {
        uint16_t id = id_of(m[i].n);
        if (id == DAVE_NT_ID_NONE) continue;
        if (dave_nt_register(id, m[i].f)) n++;
    }
    return n;
}
