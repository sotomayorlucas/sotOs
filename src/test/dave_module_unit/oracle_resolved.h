/* GENERADO POR tools/dave-gen-resolved.py . NO EDITAR A MANO.
 *
 * TODO nombre que las suites del oraculo resuelven con `GetProcAddress` sobre
 * ntdll.  Las suites llaman SIN comprobar el resultado, asi que un nombre que
 * el ntdll sintetizado no exporte devuelve NULL y la llamada salta a la
 * DIRECCION 0 - no es "una funcion que falta", es la corrida entera que se
 * pierde.
 *
 * Paso TRES veces antes de que existiera esta lista: `NtOpenKeyedEvent`
 * (om.c), `NtWaitForKeyedEvent` (sync.c) y `NtOpenKeyEx` (reg.c).  Las tres
 * con `rip=0x0`, que es un sintoma que no dice de donde viene.
 *
 * `dave_module_unit` comprueba que las 104 esten exportadas.  Que el nombre
 * exista NO quiere decir que la funcion este implementada: la mayoria resuelve
 * al stub que contesta STATUS_NOT_IMPLEMENTED, que es un hallazgo medido en su
 * linea en vez de un salto a cero.
 */
#ifndef DAVE_ORACLE_RESOLVED_H
#define DAVE_ORACLE_RESOLVED_H

static const char *const DAVE_ORACLE_RESOLVED[] = {
    "NtAlertThreadByThreadId",
    "NtAllocateReserveObject",
    "NtAllocateVirtualMemoryEx",
    "NtCancelIoFile",
    "NtCancelIoFileEx",
    "NtClose",
    "NtCompareObjects",
    "NtCreateDebugObject",
    "NtCreateDirectoryObject",
    "NtCreateEvent",
    "NtCreateFile",
    "NtCreateIoCompletion",
    "NtCreateJobObject",
    "NtCreateKey",
    "NtCreateKeyedEvent",
    "NtCreateMailslotFile",
    "NtCreateMutant",
    "NtCreateNamedPipeFile",
    "NtCreateSection",
    "NtCreateSemaphore",
    "NtCreateSymbolicLinkObject",
    "NtCreateTimer",
    "NtDeleteFile",
    "NtDeleteKey",
    "NtDuplicateObject",
    "NtDuplicateToken",
    "NtFlushBuffersFile",
    "NtFsControlFile",
    "NtGetNextThread",
    "NtMapViewOfSectionEx",
    "NtNotifyChangeMultipleKeys",
    "NtOpenDirectoryObject",
    "NtOpenEvent",
    "NtOpenFile",
    "NtOpenIoCompletion",
    "NtOpenJobObject",
    "NtOpenKey",
    "NtOpenKeyEx",
    "NtOpenKeyedEvent",
    "NtOpenMutant",
    "NtOpenProcess",
    "NtOpenProcessToken",
    "NtOpenSection",
    "NtOpenSemaphore",
    "NtOpenSymbolicLinkObject",
    "NtOpenThread",
    "NtOpenThreadToken",
    "NtOpenTimer",
    "NtPulseEvent",
    "NtQueryAttributesFile",
    "NtQueryDirectoryFile",
    "NtQueryEaFile",
    "NtQueryEvent",
    "NtQueryFullAttributesFile",
    "NtQueryInformationFile",
    "NtQueryInformationProcess",
    "NtQueryIoCompletion",
    "NtQueryLicenseValue",
    "NtQueryMutant",
    "NtQueryObject",
    "NtQuerySemaphore",
    "NtQuerySymbolicLinkObject",
    "NtQuerySystemTime",
    "NtQueryVolumeInformationFile",
    "NtReadFile",
    "NtReleaseKeyedEvent",
    "NtReleaseMutant",
    "NtReleaseSemaphore",
    "NtRemoveIoCompletion",
    "NtRemoveIoCompletionEx",
    "NtResetEvent",
    "NtSetEvent",
    "NtSetInformationFile",
    "NtSetInformationVirtualMemory",
    "NtSetIoCompletion",
    "NtSetIoCompletionEx",
    "NtWaitForAlertByThreadId",
    "NtWaitForKeyedEvent",
    "NtWriteFile",
    "RtlAcquireResourceExclusive",
    "RtlAcquireResourceShared",
    "RtlCreateUserStack",
    "RtlCreateUserThread",
    "RtlDeleteResource",
    "RtlDosPathNameToNtPathName_U",
    "RtlExtendedMagicDivide",
    "RtlFindExportedRoutineByName",
    "RtlFreeAnsiString",
    "RtlFreeUnicodeString",
    "RtlFreeUserStack",
    "RtlGetEnabledExtendedFeatures",
    "RtlGetNativeSystemInformation",
    "RtlInitUnicodeString",
    "RtlInitializeResource",
    "RtlInt64ToUnicodeString",
    "RtlIsEcCode",
    "RtlLargeIntegerToChar",
    "RtlNtStatusToDosError",
    "RtlReleaseResource",
    "RtlUnicodeStringToAnsiString",
    "RtlWaitOnAddress",
    "RtlWakeAddressAll",
    "RtlWakeAddressSingle",
    "RtlWow64EnableFsRedirectionEx",
};
#define DAVE_ORACLE_RESOLVED_N \
    (sizeof(DAVE_ORACLE_RESOLVED) / sizeof(DAVE_ORACLE_RESOLVED[0]))

#endif /* DAVE_ORACLE_RESOLVED_H */
