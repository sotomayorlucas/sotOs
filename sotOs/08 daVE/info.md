---
tipo: componente
area: dave
tags: [componente, dave, syscall]
estado: completo
---

# info · información del sistema

**`dave/nt/info.c`** implementa las consultas del sistema. Es el corazón del *recon* de una muestra: `NtQuerySystemInformation` / `NtQueryInformationProcess` son lo que un anti-análisis lee primero.

## Qué implementa

| Syscall | Handler |
|---|---|
| `NtQueryInformationProcess` | `nt_qip` |
| `NtQuerySystemInformation` | `nt_qsi` |
| `NtQuerySystemInformationEx` | `nt_qsi_ex` (relega a `nt_qsi`) |
| `NtGetCurrentProcessorNumber` | `nt_get_processor_number` (devuelve 0) |
| `NtQueryPerformanceCounter` | `nt_qpc` |
| `NtQueryInformationThread` | `nt_qit` |
| `NtSetInformationThread` / `NtSetInformationProcess` | `nt_sit` / `nt_sip` |

## `NtQuerySystemInformation` (4 args)

`nt_qsi(ctx, args)` hace un `switch` sobre `DAVE_ARG_U32(args[0])` (la clase):

- **`SystemBasicInformation`** — `SYSTEM_BASIC_INFORMATION` de 64 B: tamaño de página, granularidad, `NumberOfProcessors` en el offset 56, `lpMaximumApplicationAddress = 0x7FFFFFFEFFFF` (offset 40).
- **`SystemCpuInformation` / `SystemEmulationProcessorInformation`** — `SYSTEM_CPU_INFORMATION` de 12 B (Arquitectura, Nivel, Revisión, MaximumProcessors, FeatureBits).
- **`SystemProcessInformation`** — la lista de procesos (cada entrada con el pid, los threads, el nombre de imagen).
- **`SystemHandleInformation`** — la tabla de handles visible.
- **`SystemTimeOfDayInformation`** — el reloj.
- Clases no modeladas → `NOT_IMPLEMENTED` (se dice, no se calla).

## `NtQuerySystemInformationEx` (6 args)

```c
/* Class, InputBuffer, InputBufferLength, Buffer, Length, *ReturnLength */
static uint32_t nt_qsi_ex(void *ctx, const uint64_t *args, uint64_t *out) {
    uint64_t a[4];
    a[0] = args[0]; a[1] = args[3]; a[2] = args[4]; a[3] = args[5];
    return nt_qsi(ctx, a, out);
}
```

Ninguna clase que daVE atiende usa el buffer de entrada — relega a `nt_qsi` con los tres de salida (dos implementaciones del mismo switch serían el defecto de siempre).

## `NtGetCurrentProcessorNumber`

```c
static uint32_t nt_get_processor_number(void *ctx, const uint64_t *args, uint64_t *out) {
    (void)ctx; (void)args; if (out) *out = 0; return 0;
}
```

> En x64 real esto **no** es un syscall — es un `mov` sobre el GS. daVE lo tiene en la tabla: la respuesta honesta es 0 (una sola cpu), que coincide con `STATUS_SUCCESS`.

## `NtQueryInformationProcess`

`nt_qip` cubre `ProcessBasicInformation` (PEB), `ProcessDebugPort`/`ProcessDebugFlags` (anti-debug), `ProcessImageFileName` (vía `dave_nt_put_unicode_string`), `ProcessVmCounters` (`dave_vm_counters`: `virt`/`commit`/`priv`), etc.

## Los hallazgos recientes

- **`RtlGetEnabledExtendedFeatures`** (XState) — export nativo que devuelve 0 (sin XState). Antes era un stub `NOT_IMPLEMENTED` leído como `u64`, que el oráculo tomaba por un `feature_mask` inventado.
- **`MemoryImageInformation` de ntdll** — reporta el `SizeOfImage` real (`g_ntinfo.size`), no `DAVE_MODULE_MIN_SIZE`.

## Los handles de proceso

`n_cross_process` cuenta las operaciones sobre procesos **ajenos** (la inyección por `NtQueryInformationProcess`/`NtReadVirtualMemory` sobre otro proceso).

## API

| Firma | Contrato |
|---|---|
| `static uint32_t nt_qsi(ctx, args, out)` | `NtQuerySystemInformation` (switch por clase; no modelada → `NOT_IMPLEMENTED`) |
| `static uint32_t nt_qsi_ex(ctx, args, out)` | relega a `nt_qsi` (6 args → 4) |
| `static uint32_t nt_qip(ctx, args, out)` | `NtQueryInformationProcess` |
| `static uint32_t nt_get_processor_number(ctx, args, out)` | devuelve 0 (una cpu) |

## Formal

Ver [[11 Formal/Exportaciones PE|Exportaciones PE]] para el `RtlFindExportedRoutineByName` (el export nativo relacionado).

Ver [[daVE]], [[vmem]], [[nt-dispatch]], [[pe-loader]].
