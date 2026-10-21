/*
 * daVE · la tabla Nt* · el porque y el contrato estan en nt_table.h.
 *
 * El ID interno es el INDICE + 1 de esta tabla y no un numero de Windows · ver
 * la nota de nt_table.h sobre por que los numeros de syscall no se inventan.
 */
#include "nt_table.h"
#include "nt_syscalls.h"
#include <string.h>

#define E(nm, ac, st, hk)  { 0, nm, (ac), (st), (hk), 0 }
/* Las de WIN32K devuelven un VALOR y no un NTSTATUS · ver nt_table.h. */
#define EW(nm, ac, st, hk) { 0, nm, (ac), (st), (hk), 1 }

/* Las ~95 funciones que nombran los Hitos 2 y 4.  Estan TODAS declaradas desde
 * el dia uno aunque ninguna este implementada: una funcion ausente de la tabla
 * cae en "ID desconocido" y se pierde como ruido, mientras que una declarada
 * como STUB devuelve NOT_IMPLEMENTED, se loguea y aparece en la cobertura.
 *
 * Esa diferencia es el mapa del proyecto: `dave_nt_coverage()` contesta
 * "cuanto falta" sin que nadie lo cuente a mano. */
static dave_nt_entry_t g_tbl[] = {
    /* ── memoria virtual ──────────────────────────────────────────────── */
    E("NtAllocateVirtualMemory",   6, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtFreeVirtualMemory",       4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtProtectVirtualMemory",    5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryVirtualMemory",      6, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtReadVirtualMemory",       5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtWriteVirtualMemory",      5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtFlushVirtualMemory",      4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtLockVirtualMemory",       4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    /* Las pidio virtual.c · declaradas para que la llamada aparezca en la
     * cobertura en vez de perderse como «ID desconocido». */
    E("NtGetWriteWatch",           7, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtResetWriteWatch",         3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtUnlockVirtualMemory",     4, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── secciones ────────────────────────────────────────────────────── */
    E("NtCreateSection",           7, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenSection",             3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtMapViewOfSection",       10, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtUnmapViewOfSection",      2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtExtendSection",           2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQuerySection",            5, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── archivos ─────────────────────────────────────────────────────── */
    E("NtCreateFile",             11, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtOpenFile",                6, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtReadFile",                9, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtWriteFile",               9, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtDeviceIoControlFile",    10, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtFsControlFile",          10, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryInformationFile",    5, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtSetInformationFile",      5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryDirectoryFile",     11, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtFlushBuffersFile",        2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryVolumeInformationFile", 5, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtSetVolumeInformationFile",   5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtLockFile",               10, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtUnlockFile",              5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtDeleteFile",              1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryAttributesFile",     2, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtQueryFullAttributesFile", 2, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtCancelIoFile",            2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    /* Las tres que file.c nombra y no estaban · syscalls reales del build.
     * Van como STUB: declarar no es implementar, pero NO declarar cuesta el
     * archivo entero (hallazgo O9, quinta vez). */
    E("NtCancelIoFileEx",          3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryEaFile",             9, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtSetIoCompletionEx",       6, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── puertos de completado ────────────────────────────────────────────
     * Las pidio el oraculo: sync.c de Wine las usa para probar los waits
     * asociados a un IoCompletion.  Estan declaradas —no implementadas— para
     * que una llamada devuelva NOT_IMPLEMENTED y aparezca en la cobertura, en
     * vez de perderse como «ID desconocido». */
    E("NtCreateIoCompletion",      4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenIoCompletion",        3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtSetIoCompletion",         5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtRemoveIoCompletion",      5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtRemoveIoCompletionEx",    6, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryIoCompletion",       5, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── sincronizacion ───────────────────────────────────────────────── */
    E("NtCreateEvent",             5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenEvent",               3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtSetEvent",                2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtResetEvent",              2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtClearEvent",              1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtPulseEvent",              2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryEvent",              5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtCreateMutant",            4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenMutant",              3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtReleaseMutant",           2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryMutant",             5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtCreateSemaphore",         5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenSemaphore",           3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtReleaseSemaphore",        3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQuerySemaphore",          5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtCreateTimer",             4, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtOpenTimer",               3, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtSetTimer",                7, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtCancelTimer",             2, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtQueryTimer",              5, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtQueryTimerResolution",    3, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtSetTimerResolution",      3, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtCreateKeyedEvent",        4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtWaitForSingleObject",     3, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtWaitForMultipleObjects",  5, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtSignalAndWaitForSingleObject", 4, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtDelayExecution",          2, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtYieldExecution",          0, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── hilos ────────────────────────────────────────────────────────── */
    E("NtCreateThreadEx",         11, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtTerminateThread",         2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtSuspendThread",           2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtResumeThread",            2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtGetContextThread",        2, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtSetContextThread",        2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryInformationThread",  5, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtSetInformationThread",    4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenThread",              4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtAlertThread",             1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtTestAlert",               0, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueueApcThread",          5, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── excepciones · Hito 3 ─────────────────────────────────────────────
     * El porque esta en dave/nt/except.h.  Los argc salen del ntdll real y
     * los comprueba tools/dave-argc-check.py, igual que los demas. */
    /* ── VENTANAS · Hito 6 · la SEGUNDA tabla de NT ───────────────────────
     *
     * Son syscalls de WIN32K, no de ntdll: sus numeros llevan el bit 0x1000 y
     * salen de win32u.dll (tools/dave-extract-win32k.py).  Estan declaradas
     * aqui para que la cobertura las cuente y para que el despachador las
     * nombre, igual que las demas.
     *
     * Los argc NO estan verificados contra cabeceras publicas: win32k no
     * tiene prototipos publicados.  Se anotan como lo que son — NO
     * VERIFICADOS — y el que los toque tiene que mirar win32u. */
    EW("NtUserRegisterClassExWOW",  7, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserCreateWindowEx",     15, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserShowWindow",          2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserGetMessage",          4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserPeekMessage",         5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserDispatchMessage",     1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserBeginPaint",          2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserEndPaint",            2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserDestroyWindow",       1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    /* FindWindow · buscar la ventana de un DEPURADOR por su clase es una
     * tecnica de evasion corriente, asi que lleva el hook de PROCINFO: es
     * informacion sobre el entorno, igual que el numero de nucleos. */
    EW("NtUserFindWindowEx",        5, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    EW("NtUserGetProcessWindowStation", 0, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserGetThreadDesktop",        1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    /* Estacion de ventanas y escritorio · lo que pide om.c:3721-3786.
     * Las firmas salen de `external/wine-tests/include/ntuser.h` (phnt /
     * System Informer), la misma fuente que usa el resto de daVE para las
     * Nt* sin documentar.  Los argc de ahi estan comprobados; los de
     * NtUserCreateWindowStationEx no (los arg3-arg7 son opacos). */
    EW("NtUserCreateWindowStation",     7, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserOpenWindowStation",       2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserCloseWindowStation",      1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserCreateDesktopEx",         6, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserOpenDesktop",             3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserCloseDesktop",            1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    EW("NtUserOpenInputDesktop",        3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    /* Bonus · no la pide el test, pero esta en win32u y seria ruido no
     * modelarla.  argc=9 verificado contra ntuser.h. */
    EW("NtUserCreateWindowStationEx",   9, DAVE_NT_STUB, DAVE_HOOK_NONE),

    E("NtContinue",                2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtRaiseException",          3, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── procesos ─────────────────────────────────────────────────────── */
    E("NtCreateUserProcess",      11, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtTerminateProcess",        2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryInformationProcess", 5, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtSetInformationProcess",   4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenProcess",             4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtSuspendProcess",          1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtResumeProcess",           1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtFlushInstructionCache",   3, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── tokens · el mas chico que la suite pide, ver dave/nt/token.h ──── */
    E("NtOpenProcessToken",        3, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtOpenThreadToken",         4, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtQueryInformationToken",   5, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtDuplicateToken",          6, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtAdjustPrivilegesToken",   6, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),

    /* ── sistema ──────────────────────────────────────────────────────── */
    E("NtQuerySystemInformation",  4, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtQuerySystemInformationEx", 6, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtGetCurrentProcessorNumber", 0, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtPowerInformation",        5, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),

    /* ── objetos de depuracion ────────────────────────────────────────────
     *
     * Las pidio el oraculo (info.c las resuelve con GetProcAddress) y son
     * exactamente la superficie que una muestra mira para saber si la estan
     * depurando.  Declararlas hace dos cosas:
     *
     *   · el ntdll sintetizado las EXPORTA, asi que GetProcAddress devuelve
     *     algo · antes devolvia NULL y el test llamaba a la direccion 0, lo
     *     que mataba la corrida entera en la primera de ellas;
     *   · una llamada contesta NOT_IMPLEMENTED y aparece en la cobertura, en
     *     vez de perderse como «ID desconocido».
     *
     * Y quedan en la categoria PROCINFO: cuando el Hito 5 quiera mentir sobre
     * la depuracion, estas entran solas en la politica. */
    E("NtCreateDebugObject",       4, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtSetInformationDebugObject", 5, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtDebugActiveProcess",      2, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtRemoveProcessDebug",      2, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtWaitForDebugEvent",       4, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtQueryDebugFilterState",   2, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtSystemDebugControl",      6, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtSetSystemInformation",    3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryPerformanceCounter", 2, DAVE_NT_STUB, DAVE_HOOK_TIMING),

    /* K1 · LO QUE kernelbase PIDE AL ARRANCAR · los NLS (locale.nls, tablas de
     * ordenacion, mayusculas, paginas de codigo, normalizacion) y el idioma.
     * Son SYSINFO: el idioma y la configuracion regional son parte de la
     * identidad de la maquina, y una politica puede querer cambiarlos. */
    E("NtInitializeNlsFiles",      3, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtGetNlsSectionPtr",        5, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtQueryDefaultLocale",      2, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtQueryDefaultUILanguage",  1, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),
    E("NtQueryInstallUILanguage",  1, DAVE_NT_STUB, DAVE_HOOK_SYSINFO),

    /* LAS DOS QUE NO SON SYSCALLS EN x64.
     *
     * Estan exportadas por ntdll, pero su implementacion es un `jmp` a codigo
     * de USUARIO que lee KUSER_SHARED_DATA.  No hay transicion al kernel, asi
     * que un hook sobre estas entradas NO SE APLICA cuando el binario llama a
     * GetTickCount() o lee la pagina el mismo — que es lo que hace cualquier
     * packer.  Decodificado de ntdll 10.0.26100.9444, no supuesto:
     *
     *   NtGetTickCount     mov ecx,0x7FFE0320 · mov rcx,[rcx]
     *                      mov eax,[0x7FFE0004] · imul · shr 24 · ret
     *   NtQuerySystemTime  mov rax,[0x7FFE0014] · mov [rcx],rax · ret
     *
     * Se quedan en la tabla porque la ntdll que daVE provee SI puede rutearlas
     * por aca, y porque una entrada ausente se pierde como ruido.  Pero el
     * hook de verdad para la categoria TIMING es la pagina, y eso es un
     * requisito del Hito 5 · ver docs/dave-findings.md. */
    E("NtQuerySystemTime",         1, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtGetTickCount",            0, DAVE_NT_STUB, DAVE_HOOK_TIMING),

    /* ── objetos ──────────────────────────────────────────────────────── */
    E("NtClose",                   1, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtDuplicateObject",         7, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtQueryObject",             5, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    /* ── el resto del Object Manager que om.c nombra ──────────────────────
     *
     * Declararlas no es implementarlas: quedan como STUB y dicen
     * NOT_IMPLEMENTED.  Lo que cambia es que GetProcAddress las ENCUENTRA,
     * que es lo que hace Windows.  Por no encontrar UNA sola —
     * NtOpenKeyedEvent— om.c saltaba a la direccion 0 y perdia todo lo que
     * venia detras.  Es el hallazgo O9, y van ya cuatro veces.
     *
     * Todas son syscalls REALES del build 26100 · comprobadas. */
    E("NtCreateDirectoryObject",   3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenDirectoryObject",     3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    /* La ENUMERACION del directorio · es como un programa descubre que hay
     * en el espacio de nombres sin saber los nombres de antemano, y por eso
     * lleva gancho de HANDLES: una muestra que enumera \\BaseNamedObjects
     * esta buscando a los demas. */
    E("NtQueryDirectoryObject",    7, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    /* Las DOS mitades del bit OBJ_PERMANENT · un objeto permanente sobrevive
     * al cierre de su ultimo handle.  Es como se deja algo en el espacio de
     * nombres para el que venga despues, y por eso lleva gancho de HANDLES. */
    E("NtMakePermanentObject",     1, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtMakeTemporaryObject",     1, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtCreateSymbolicLinkObject",4, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenSymbolicLinkObject",  3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQuerySymbolicLinkObject", 3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenKeyedEvent",          3, DAVE_NT_STUB, DAVE_HOOK_NONE),

    /* ── LO QUE EL ORACULO RESUELVE POR NOMBRE Y daVE NO EXPORTABA ────────
     *
     * Las suites hacen `GetProcAddress(ntdll, "NtXxx")` y llaman SIN
     * comprobar el resultado.  Un nombre que el ntdll sintetizado no exporta
     * devuelve NULL, y la llamada salta a la DIRECCION 0.
     *
     * Eso no es «una funcion que falta»: es la corrida entera que se pierde.
     * `sync.c` se moria en `NtWaitForKeyedEvent` y `reg.c` en `NtOpenKeyEx`,
     * las dos con `rip=0x0`, y todo lo que main() llamaba despues no se
     * media.  Es el MISMO defecto que ya se pago con `NtOpenKeyedEvent` (la
     * entrada de arriba) — la tercera vez.
     *
     * Declaradas, cada una contesta STATUS_NOT_IMPLEMENTED y queda contada:
     * un hallazgo medido en su linea en vez de un salto a cero.  Los `argc`
     * salen de los prototipos de `external/wine-tests/include/winternl.h`.
     *
     * Y para que no vuelva a pasar en silencio, `dave_module_unit` (grupo 17)
     * comprueba que TODO nombre que las suites resuelven este exportado, con
     * la lista generada de las fuentes de Wine. */
    E("NtWaitForKeyedEvent",       4, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtReleaseKeyedEvent",       4, DAVE_NT_STUB, DAVE_HOOK_TIMING),
    E("NtAlertThreadByThreadId",   1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtWaitForAlertByThreadId",  2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenKeyEx",               4, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtNotifyChangeMultipleKeys",12, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtQueryLicenseValue",       5, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtAllocateVirtualMemoryEx", 7, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtMapViewOfSectionEx",      9, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtSetInformationVirtualMemory", 6, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtCompareObjects",          2, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtAllocateReserveObject",   3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtCreateJobObject",         3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtOpenJobObject",           3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtCreateMailslotFile",      8, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtCreateNamedPipeFile",    14, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtGetNextThread",           6, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtSetInformationObject",    4, DAVE_NT_STUB, DAVE_HOOK_HANDLES),

    /* ── registro · Hito 4 ────────────────────────────────────────────── */
    E("NtCreateKey",               7, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtOpenKey",                 3, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtQueryKey",                5, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtSetValueKey",             6, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtQueryValueKey",           6, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtDeleteKey",               1, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtRenameKey",               2, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtDeleteValueKey",          2, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtEnumerateKey",            6, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtEnumerateValueKey",       6, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtFlushKey",                1, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    /* Las dos que reg.c pide por GetProcAddress y daVE no declaraba.
     *
     * Declararlas no es implementarlas: quedan como STUB, y llamarlas dice
     * STATUS_NOT_IMPLEMENTED y lo cuenta.  Lo que cambia es que
     * `GetProcAddress` las ENCUENTRA, que es lo que hace Windows — y por no
     * encontrarlas, reg.c se saltaba el archivo ENTERO sin ejecutar una sola
     * asercion.  Es el hallazgo O9 otra vez, ahora del lado de la tabla.
     *
     * Los argc salen de ntdll real y estan comprobados por
     * tools/dave-argc-check.py, igual que los 121 de arriba. */
    E("NtNotifyChangeKey",        10, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtLoadKeyEx",               8, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    /* Los atomos GLOBALES y la hora del sistema · kernelbase los importa (GlobalAddAtom, SetSystemTime) y eran el stub
     * NOT_IMPLEMENTED.  Implementados en dave/nt/atom.c: la tabla es una sola para todas las cajas, como en Windows. */
    E("NtAddAtom",                 3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtFindAtom",                3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtDeleteAtom",              1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQueryInformationAtom",    5, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtSetSystemTime",           2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    /* las que kernelbase importa y no tenian fila (lote de syscalls de la etapa 4 · seguridad, jobs, archivos, registro, varias) */
    E("NtAccessCheck",              8, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtPrivilegeCheck",           3, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtAllocateLocallyUniqueId",  1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtQuerySecurityObject",      5, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtSetSecurityObject",        3, DAVE_NT_STUB, DAVE_HOOK_HANDLES),
    E("NtSetInformationToken",      4, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtFilterToken",              6, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtAdjustGroupsToken",        6, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtImpersonateAnonymousToken", 1, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtIsProcessInJob",           2, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtAssignProcessToJobObject", 2, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtQueryInformationJobObject", 5, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtSetInformationJobObject",  4, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtTerminateJobObject",       2, DAVE_NT_STUB, DAVE_HOOK_PROCINFO),
    E("NtCancelSynchronousIoFile",  3, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtNotifyChangeDirectoryFile", 9, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtReadFileScatter",          9, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtWriteFileGather",          9, DAVE_NT_STUB, DAVE_HOOK_FILESYS),
    E("NtFlushWriteBuffer",         0, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtUnmapViewOfSectionEx",     3, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtLoadKey",                  2, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtSaveKey",                  2, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtUnloadKey",                1, DAVE_NT_STUB, DAVE_HOOK_REGISTRY),
    E("NtSetThreadExecutionState",  2, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtSerializeBoot",            0, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtDrawText",                 1, DAVE_NT_STUB, DAVE_HOOK_NONE),
    E("NtIsUILanguageComitted",     0, DAVE_NT_STUB, DAVE_HOOK_NONE),
};

#define NTBL_N (sizeof(g_tbl) / sizeof(g_tbl[0]))

static dave_nt_stats_t g_stats;
static int g_ids_assigned;

/* Los IDs se asignan una vez, del indice · asi el orden de la tabla puede
 * cambiar sin romper nada que guarde IDs, mientras nadie REORDENE entradas ya
 * publicadas.  Cuando haya consumidores externos esto pasa a ser una columna
 * explicita; hoy seria ceremonia. */
static void assign_ids(void)
{
    if (g_ids_assigned) return;
    for (size_t i = 0; i < NTBL_N; ++i) g_tbl[i].id = (uint16_t)(i + 1);
    g_ids_assigned = 1;
}

const dave_nt_entry_t *dave_nt_table(size_t *n)
{
    assign_ids();
    if (n) *n = NTBL_N;
    return g_tbl;
}

const dave_nt_entry_t *dave_nt_by_id(uint16_t id)
{
    assign_ids();
    if (id == 0 || id > NTBL_N) return NULL;
    return &g_tbl[id - 1];
}

const dave_nt_entry_t *dave_nt_by_name(const char *name)
{
    assign_ids();
    if (!name) return NULL;
    for (size_t i = 0; i < NTBL_N; ++i)
        if (strcmp(g_tbl[i].name, name) == 0) return &g_tbl[i];
    return NULL;
}

static const char *g_last_unmodeled;

const char *dave_nt_last_unmodeled(void) { return g_last_unmodeled; }

void dave_nt_count_bad_frame(void) { g_stats.bad_frame++; }

uint16_t dave_nt_id_from_raw_syscall(uint32_t build, uint32_t sysno)
{
    /* Los numeros vienen de un ntdll REAL · ver nt_syscalls.h.  Los tres
     * desenlaces se cuentan por separado porque son tres hechos distintos y
     * fundirlos perderia justo el util. */
    if (!dave_syscalls_for_build(build)) {
        g_stats.unknown_build++;
        return DAVE_NT_ID_NONE;
    }
    const char *name = dave_nt_raw_syscall_name(build, sysno);
    if (!name) {
        /* El numero no existe en ESE build · o la muestra esta probando la
         * superficie, o trae numeros de otra version de Windows.  Las dos
         * cosas son señales, no ruido. */
        g_stats.unmapped_raw++;
        return DAVE_NT_ID_NONE;
    }
    const dave_nt_entry_t *e = dave_nt_by_name(name);
    if (!e) {
        /* Existe en Windows y daVE no la modela.  Se sabe QUE pidio, que es
         * una entrada de hoja de ruta y no un "fallo generico". */
        g_stats.unmodeled_raw++;
        g_last_unmodeled = name;
        return DAVE_NT_ID_NONE;
    }
    return e->id;
}

void dave_nt_stats_reset(void) { memset(&g_stats, 0, sizeof(g_stats)); }
const dave_nt_stats_t *dave_nt_stats(void) { return &g_stats; }

void dave_nt_coverage(size_t out[4])
{
    assign_ids();
    for (int i = 0; i < 4; ++i) out[i] = 0;
    for (size_t i = 0; i < NTBL_N; ++i) {
        int s = (int)g_tbl[i].status;
        if (s >= 0 && s < 4) out[s]++;
    }
}

/* ── despacho ───────────────────────────────────────────────────────────── */

static dave_nt_handler_t g_handlers[NTBL_N];
static dave_nt_hook_t    g_hook;      static void *g_policy;
static dave_nt_trace_t   g_trace;     static void *g_sink;

void dave_nt_set_hook(dave_nt_hook_t h, void *p)  { g_hook = h;  g_policy = p; }

uint32_t dave_nt_apply_hook(void *call_ctx, dave_hook_cat_t cat,
                            const char *name, uint32_t status, uint64_t *out)
{
    if (!g_hook) return status;
    /* Se TRAZA igual que una llamada · que una politica reescriba la pagina
     * compartida es un hecho tan auditable como que reescriba una respuesta,
     * y dejarlo fuera del rastro haria que el grafo muestre una maquina cuyo
     * reloj cambio sin que nadie lo tocara. */
    if (g_trace) g_trace(g_sink, 0, 0, name ? name : "(memoria)", NULL, 0);
    uint32_t st = g_hook(g_policy, call_ctx, cat, 0, status, NULL, out);
    if (g_trace) g_trace(g_sink, 1, 0, name ? name : "(memoria)", NULL, st);
    return st;
}
void dave_nt_set_trace(dave_nt_trace_t t, void *s){ g_trace = t; g_sink = s; }

/* El manejador registrado de un id (NULL si no hay) · para las Nt* que son variaciones de otra (scatter/gather sobre ReadFile/WriteFile,
 * UnmapViewOfSectionEx sobre UnmapViewOfSection): llamar al mismo manejador es una sola implementacion del mismo hecho. */
dave_nt_handler_t dave_nt_handler_of(uint16_t id)
{
    if (id == 0 || id > NTBL_N) return 0;
    return g_handlers[id - 1];
}

int dave_nt_register(uint16_t id, dave_nt_handler_t fn)
{
    assign_ids();
    if (id == 0 || id > NTBL_N) return 0;
    g_handlers[id - 1] = fn;
    /* El estado sigue a la implementacion · que la tabla diga IMPL sin handler
     * (o al reves) es exactamente la incoherencia que la cobertura existe para
     * no tener.  Se deriva, no se declara por separado. */
    g_tbl[id - 1].status = fn ? DAVE_NT_IMPL : DAVE_NT_STUB;
    return 1;
}

uint32_t dave_nt_dispatch(void *ctx, uint16_t id, const uint64_t *args,
                          uint64_t *out)
{
    assign_ids();
    const dave_nt_entry_t *e = dave_nt_by_id(id);
    if (!e) {
        g_stats.unknown_id++;
        /* Tambien se traza · una llamada a un ID que no existe es una señal,
         * no ruido: un binario probando la superficie es justo lo que el grafo
         * quiere ver. */
        if (g_trace) g_trace(g_sink, 0, id, "(desconocida)", args,
                             DAVE_NT_STATUS_INVALID_SYSCALL);
        return DAVE_NT_STATUS_INVALID_SYSCALL;
    }

    /* ENTRADA antes de ejecutar · ver la nota de nt_table.h. */
    if (g_trace) g_trace(g_sink, 0, e->id, e->name, args, 0);

    uint32_t st;
    dave_nt_handler_t fn = g_handlers[id - 1];
    if (!fn) {
        /* CERO STUBS SILENCIOSOS.  Se cuenta, se traza y se contesta
         * NOT_IMPLEMENTED.  Devolver exito seria peor que fallar: el binario
         * sigue, se corrompe mas adelante, y el analisis apunta al lugar
         * equivocado — que es lo que costo caro en lucAs con un newfstatat que
         * truncaba el camino y devolvia EXITO sobre otro archivo. */
        g_stats.not_implemented++;
        st = DAVE_NT_STATUS_NOT_IMPLEMENTED;
    } else {
        st = fn(ctx, args, out);
    }
    g_stats.calls[(int)e->status]++;

    /* El hook se aplica SIEMPRE, tambien sobre NOT_IMPLEMENTED · una politica
     * puede querer que cierta Nt* ausente se vea como presente-y-vacia en vez
     * de como ausente, y eso es una decision de deception, no del despacho. */
    if (g_hook) st = g_hook(g_policy, ctx, e->hook, e->id, st, args, out);

    if (g_trace) g_trace(g_sink, 1, e->id, e->name, args, st);
    return st;
}

uint32_t dave_nt_dispatch_raw(void *ctx, uint32_t build, uint32_t sysno,
                              const uint64_t *args, uint64_t *out)
{
    uint16_t id = dave_nt_id_from_raw_syscall(build, sysno);
    if (id == DAVE_NT_ID_NONE)
        return dave_nt_reject_raw(build, sysno, args);
    return dave_nt_dispatch(ctx, id, args, out);
}

uint32_t dave_nt_reject_raw(uint32_t build, uint32_t sysno,
                            const uint64_t *args)
{
    /* Los contadores ya subieron dentro de id_from_raw_syscall.  Se traza
     * igual —una syscall cruda es la firma de una muestra que evita los hooks
     * de userland, y perderla es perder el caso que mas importa— y la traza
     * DICE CUAL de los tres desenlaces fue.  "No se pudo" a secas obligaria a
     * adivinar si la muestra trae numeros de otra version o si pidio algo que
     * daVE todavia no modela.
     *
     * Esta aparte porque la usan DOS caminos de entrada (dispatch_raw y
     * dispatch_frame).  Copiarla en los dos seria el defecto de siempre: dos
     * registros del mismo hecho, y solo uno recibe los arreglos. */
    const char *why;
    if (!dave_syscalls_for_build(build))
        why = "(cruda · build sin tabla de numeros)";
    else if (!dave_nt_raw_syscall_name(build, sysno))
        why = "(cruda · el numero no existe en ese build)";
    else
        why = dave_nt_last_unmodeled();   /* existe en Windows · sin modelar */
    if (g_trace) g_trace(g_sink, 0, 0, why, args,
                         DAVE_NT_STATUS_INVALID_SYSCALL);
    return DAVE_NT_STATUS_INVALID_SYSCALL;
}
