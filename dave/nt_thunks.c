/* GENERADO POR tools/dave-gen-thunks.py · NO EDITAR A MANO.
 *
 * Fuente de los prototipos: external/wine-tests/include/winternl.h,
 * la MISMA cabecera contra la que compilan las suites de conformidad
 * que daVE usa de oraculo.  El porque de cada regla esta en el
 * generador y en dave/nt/frame.h.
 *
 * Cada fila es `{ nombre, mascara }` y el bit i de la mascara dice que
 * el parametro i es un HANDLE, o sea que se ensancha CON SIGNO.  El
 * nombre va pegado A PROPOSITO: la fila `n` tiene que corresponder al
 * id `n+1` de dave/nt_table.c, y si alguien reordena la tabla sin
 * regenerar esto, `dave_nt_thunks_check()` lo dice en voz alta en vez
 * de ensanchar mal en silencio.
 *
 * 214 entradas · 190 con prototipo · 24 sin el (WIN32K no vive en
 * winternl.h, asi que sus HANDLE no se pueden deducir de ahi).
 */
#include "nt_thunks.h"

const dave_nt_thunk_t DAVE_NT_THUNKS[] = {
    { "NtAllocateVirtualMemory",           0x0001u, 1 },
    { "NtFreeVirtualMemory",               0x0001u, 1 },
    { "NtProtectVirtualMemory",            0x0001u, 1 },
    { "NtQueryVirtualMemory",              0x0001u, 1 },
    { "NtReadVirtualMemory",               0x0001u, 1 },
    { "NtWriteVirtualMemory",              0x0001u, 1 },
    { "NtFlushVirtualMemory",              0x0001u, 1 },
    { "NtLockVirtualMemory",               0x0001u, 1 },
    { "NtGetWriteWatch",                   0x0001u, 1 },
    { "NtResetWriteWatch",                 0x0001u, 1 },
    { "NtUnlockVirtualMemory",             0x0001u, 1 },
    { "NtCreateSection",                   0x0040u, 1 },
    { "NtOpenSection",                     0x0000u, 1 },
    { "NtMapViewOfSection",                0x0003u, 1 },
    { "NtUnmapViewOfSection",              0x0001u, 1 },
    { "NtExtendSection",                   0x0001u, 1 },
    { "NtQuerySection",                    0x0001u, 1 },
    { "NtCreateFile",                      0x0000u, 1 },
    { "NtOpenFile",                        0x0000u, 1 },
    { "NtReadFile",                        0x0003u, 1 },
    { "NtWriteFile",                       0x0003u, 1 },
    { "NtDeviceIoControlFile",             0x0003u, 1 },
    { "NtFsControlFile",                   0x0003u, 1 },
    { "NtQueryInformationFile",            0x0001u, 1 },
    { "NtSetInformationFile",              0x0001u, 1 },
    { "NtQueryDirectoryFile",              0x0003u, 1 },
    { "NtFlushBuffersFile",                0x0001u, 1 },
    { "NtQueryVolumeInformationFile",      0x0001u, 1 },
    { "NtSetVolumeInformationFile",        0x0001u, 1 },
    { "NtLockFile",                        0x0003u, 1 },
    { "NtUnlockFile",                      0x0001u, 1 },
    { "NtDeleteFile",                      0x0000u, 1 },
    { "NtQueryAttributesFile",             0x0000u, 1 },
    { "NtQueryFullAttributesFile",         0x0000u, 1 },
    { "NtCancelIoFile",                    0x0001u, 1 },
    { "NtCancelIoFileEx",                  0x0001u, 1 },
    { "NtQueryEaFile",                     0x0001u, 1 },
    { "NtSetIoCompletionEx",               0x0003u, 1 },
    { "NtCreateIoCompletion",              0x0000u, 1 },
    { "NtOpenIoCompletion",                0x0000u, 1 },
    { "NtSetIoCompletion",                 0x0001u, 1 },
    { "NtRemoveIoCompletion",              0x0001u, 1 },
    { "NtRemoveIoCompletionEx",            0x0001u, 1 },
    { "NtQueryIoCompletion",               0x0001u, 1 },
    { "NtCreateEvent",                     0x0000u, 1 },
    { "NtOpenEvent",                       0x0000u, 1 },
    { "NtSetEvent",                        0x0001u, 1 },
    { "NtResetEvent",                      0x0001u, 1 },
    { "NtClearEvent",                      0x0001u, 1 },
    { "NtPulseEvent",                      0x0001u, 1 },
    { "NtQueryEvent",                      0x0001u, 1 },
    { "NtCreateMutant",                    0x0000u, 1 },
    { "NtOpenMutant",                      0x0000u, 1 },
    { "NtReleaseMutant",                   0x0001u, 1 },
    { "NtQueryMutant",                     0x0001u, 1 },
    { "NtCreateSemaphore",                 0x0000u, 1 },
    { "NtOpenSemaphore",                   0x0000u, 1 },
    { "NtReleaseSemaphore",                0x0001u, 1 },
    { "NtQuerySemaphore",                  0x0001u, 1 },
    { "NtCreateTimer",                     0x0000u, 1 },
    { "NtOpenTimer",                       0x0000u, 1 },
    { "NtSetTimer",                        0x0001u, 1 },
    { "NtCancelTimer",                     0x0001u, 1 },
    { "NtQueryTimer",                      0x0001u, 1 },
    { "NtQueryTimerResolution",            0x0000u, 1 },
    { "NtSetTimerResolution",              0x0000u, 1 },
    { "NtCreateKeyedEvent",                0x0000u, 1 },
    { "NtWaitForSingleObject",             0x0001u, 1 },
    { "NtWaitForMultipleObjects",          0x0000u, 1 },
    { "NtSignalAndWaitForSingleObject",    0x0003u, 1 },
    { "NtDelayExecution",                  0x0000u, 1 },
    { "NtYieldExecution",                  0x0000u, 1 },
    { "NtCreateThreadEx",                  0x0008u, 1 },
    { "NtTerminateThread",                 0x0001u, 1 },
    { "NtSuspendThread",                   0x0001u, 1 },
    { "NtResumeThread",                    0x0001u, 1 },
    { "NtGetContextThread",                0x0001u, 1 },
    { "NtSetContextThread",                0x0001u, 1 },
    { "NtQueryInformationThread",          0x0001u, 1 },
    { "NtSetInformationThread",            0x0001u, 1 },
    { "NtOpenThread",                      0x0000u, 1 },
    { "NtAlertThread",                     0x0000u, 1 },
    { "NtTestAlert",                       0x0000u, 1 },
    { "NtQueueApcThread",                  0x0001u, 1 },
    { "NtUserRegisterClassExWOW",          0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserCreateWindowEx",              0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserShowWindow",                  0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserGetMessage",                  0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserPeekMessage",                 0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserDispatchMessage",             0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserBeginPaint",                  0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserEndPaint",                    0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserDestroyWindow",               0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserFindWindowEx",                0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserGetProcessWindowStation",     0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserGetThreadDesktop",            0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserCreateWindowStation",         0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserOpenWindowStation",           0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserCloseWindowStation",          0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserCreateDesktopEx",             0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserOpenDesktop",                 0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserCloseDesktop",                0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserOpenInputDesktop",            0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtUserCreateWindowStationEx",       0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtContinue",                        0x0000u, 1 },
    { "NtRaiseException",                  0x0000u, 1 },
    { "NtCreateUserProcess",               0x0000u, 1 },
    { "NtTerminateProcess",                0x0001u, 1 },
    { "NtQueryInformationProcess",         0x0001u, 1 },
    { "NtSetInformationProcess",           0x0001u, 1 },
    { "NtOpenProcess",                     0x0000u, 1 },
    { "NtSuspendProcess",                  0x0001u, 1 },
    { "NtResumeProcess",                   0x0001u, 1 },
    { "NtFlushInstructionCache",           0x0001u, 1 },
    { "NtOpenProcessToken",                0x0001u, 1 },
    { "NtOpenThreadToken",                 0x0001u, 1 },
    { "NtQueryInformationToken",           0x0001u, 1 },
    { "NtDuplicateToken",                  0x0001u, 1 },
    { "NtAdjustPrivilegesToken",           0x0001u, 1 },
    { "NtQuerySystemInformation",          0x0000u, 1 },
    { "NtQuerySystemInformationEx",        0x0000u, 1 },
    { "NtGetCurrentProcessorNumber",       0x0000u, 1 },
    { "NtPowerInformation",                0x0000u, 1 },
    { "NtCreateDebugObject",               0x0000u, 1 },
    { "NtSetInformationDebugObject",       0x0001u, 1 },
    { "NtDebugActiveProcess",              0x0003u, 1 },
    { "NtRemoveProcessDebug",              0x0003u, 1 },
    { "NtWaitForDebugEvent",               0x0001u, 1 },
    { "NtQueryDebugFilterState",           0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtSystemDebugControl",              0x0000u, 1 },
    { "NtSetSystemInformation",            0x0000u, 1 },
    { "NtQueryPerformanceCounter",         0x0000u, 1 },
    { "NtInitializeNlsFiles",              0x0000u, 1 },
    { "NtGetNlsSectionPtr",                0x0000u, 1 },
    { "NtQueryDefaultLocale",              0x0000u, 1 },
    { "NtQueryDefaultUILanguage",          0x0000u, 1 },
    { "NtQueryInstallUILanguage",          0x0000u, 1 },
    { "NtQuerySystemTime",                 0x0000u, 1 },
    { "NtGetTickCount",                    0x0000u, 1 },
    { "NtClose",                           0x0001u, 1 },
    { "NtDuplicateObject",                 0x0007u, 1 },
    { "NtQueryObject",                     0x0001u, 1 },
    { "NtCreateDirectoryObject",           0x0000u, 1 },
    { "NtOpenDirectoryObject",             0x0000u, 1 },
    { "NtQueryDirectoryObject",            0x0001u, 1 },
    { "NtMakePermanentObject",             0x0001u, 1 },
    { "NtMakeTemporaryObject",             0x0001u, 1 },
    { "NtCreateSymbolicLinkObject",        0x0000u, 1 },
    { "NtOpenSymbolicLinkObject",          0x0000u, 1 },
    { "NtQuerySymbolicLinkObject",         0x0001u, 1 },
    { "NtOpenKeyedEvent",                  0x0000u, 1 },
    { "NtWaitForKeyedEvent",               0x0001u, 1 },
    { "NtReleaseKeyedEvent",               0x0001u, 1 },
    { "NtAlertThreadByThreadId",           0x0001u, 1 },
    { "NtWaitForAlertByThreadId",          0x0000u, 1 },
    { "NtOpenKeyEx",                       0x0000u, 1 },
    { "NtNotifyChangeMultipleKeys",        0x0009u, 1 },
    { "NtQueryLicenseValue",               0x0000u, 1 },
    { "NtAllocateVirtualMemoryEx",         0x0001u, 1 },
    { "NtMapViewOfSectionEx",              0x0003u, 1 },
    { "NtSetInformationVirtualMemory",     0x0001u, 1 },
    { "NtCompareObjects",                  0x0003u, 1 },
    { "NtAllocateReserveObject",           0x0000u, 1 },
    { "NtCreateJobObject",                 0x0000u, 1 },
    { "NtOpenJobObject",                   0x0000u, 1 },
    { "NtCreateMailslotFile",              0x0000u, 1 },
    { "NtCreateNamedPipeFile",             0x0000u, 1 },
    { "NtGetNextThread",                   0x0003u, 1 },
    { "NtSetInformationObject",            0x0001u, 1 },
    { "NtCreateKey",                       0x0000u, 1 },
    { "NtOpenKey",                         0x0000u, 1 },
    { "NtQueryKey",                        0x0001u, 1 },
    { "NtSetValueKey",                     0x0001u, 1 },
    { "NtQueryValueKey",                   0x0001u, 1 },
    { "NtDeleteKey",                       0x0001u, 1 },
    { "NtRenameKey",                       0x0001u, 1 },
    { "NtDeleteValueKey",                  0x0001u, 1 },
    { "NtEnumerateKey",                    0x0001u, 1 },
    { "NtEnumerateValueKey",               0x0001u, 1 },
    { "NtFlushKey",                        0x0001u, 1 },
    { "NtNotifyChangeKey",                 0x0003u, 1 },
    { "NtLoadKeyEx",                       0x0018u, 1 },
    { "NtAddAtom",                         0x0000u, 1 },
    { "NtFindAtom",                        0x0000u, 1 },
    { "NtDeleteAtom",                      0x0000u, 1 },
    { "NtQueryInformationAtom",            0x0000u, 1 },
    { "NtSetSystemTime",                   0x0000u, 1 },
    { "NtAccessCheck",                     0x0002u, 1 },
    { "NtPrivilegeCheck",                  0x0001u, 1 },
    { "NtAllocateLocallyUniqueId",         0x0000u, 1 },
    { "NtQuerySecurityObject",             0x0001u, 1 },
    { "NtSetSecurityObject",               0x0001u, 1 },
    { "NtSetInformationToken",             0x0001u, 1 },
    { "NtFilterToken",                     0x0001u, 1 },
    { "NtAdjustGroupsToken",               0x0001u, 1 },
    { "NtImpersonateAnonymousToken",       0x0001u, 1 },
    { "NtIsProcessInJob",                  0x0003u, 1 },
    { "NtAssignProcessToJobObject",        0x0003u, 1 },
    { "NtQueryInformationJobObject",       0x0001u, 1 },
    { "NtSetInformationJobObject",         0x0001u, 1 },
    { "NtTerminateJobObject",              0x0001u, 1 },
    { "NtCancelSynchronousIoFile",         0x0001u, 1 },
    { "NtNotifyChangeDirectoryFile",       0x0003u, 1 },
    { "NtReadFileScatter",                 0x0003u, 1 },
    { "NtWriteFileGather",                 0x0003u, 1 },
    { "NtFlushWriteBuffer",                0x0000u, 1 },
    { "NtUnmapViewOfSectionEx",            0x0001u, 1 },
    { "NtLoadKey",                         0x0000u, 1 },
    { "NtSaveKey",                         0x0003u, 1 },
    { "NtUnloadKey",                       0x0000u, 1 },
    { "NtSetThreadExecutionState",         0x0000u, 1 },
    { "NtSerializeBoot",                   0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtDrawText",                        0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
    { "NtIsUILanguageComitted",            0x0000u, 0 },   /* WIN32K · no esta en winternl.h */
};

const unsigned DAVE_NT_THUNKS_N =
    (unsigned)(sizeof(DAVE_NT_THUNKS) / sizeof(DAVE_NT_THUNKS[0]));

/* ── el acceso, y la comprobacion de que la tabla no se desalineo ──────────*/
#include "nt_table.h"
#include <string.h>

uint16_t dave_nt_thunk_hmask(uint16_t id, int *known)
{
    if (known) *known = 0;
    if (id == 0 || id > DAVE_NT_THUNKS_N) return 0;
    if (known) *known = DAVE_NT_THUNKS[id - 1].known;
    return DAVE_NT_THUNKS[id - 1].hmask;
}

unsigned dave_nt_thunks_check(void)
{
    for (unsigned i = 0; i < DAVE_NT_THUNKS_N; ++i) {
        const dave_nt_entry_t *e = dave_nt_by_id((uint16_t)(i + 1));
        if (!e || !e->name || !DAVE_NT_THUNKS[i].name ||
            strcmp(e->name, DAVE_NT_THUNKS[i].name) != 0)
            return i + 1;
    }
    { size_t n = 0; (void)dave_nt_table(&n);
      if (n != DAVE_NT_THUNKS_N) return (unsigned)DAVE_NT_THUNKS_N + 1; }
    return 0;
}
