---
tipo: componente
area: dave
tags: [componente, dave, pe]
estado: completo
---

# pe-loader · carga de PE (+ CLR .NET)

**`dave/pe/pe.c`** parsea y carga imágenes PE32+/PE32; **`dave/pe/clr.c`** el runtime .NET (CLR, Hito 8).

## pe.c — el loader PE

- Parse de **DOS header** (`e_lfanew` en `0x3C`), **PE signature** (`"PE\0\0"`), **COFF/File header**, **Optional header** (PE32+/PE32), **secciones**, **importaciones** (IAT), **relocaciones**.
- `sec_attrs & SEC_IMAGE` → la imagen entera se mapea con una sola protección (divergencia con filo: RWX, contada en `n_sec_image`).

## `module.c` — sintetiza ntdll.dll

`dave_module_build_ntdll(img, cap, base, build, out)` construye un `ntdll.dll` sintético con:

- El **directorio de exportaciones** (`IMAGE_EXPORT_DIRECTORY`) con las syscall stubs, las nativas (`DN_EXPORT`), los `NOT_IMPL_EXPORTS`, los aliases y `Wow64Transition`.
- Los nombres **ordenados alfabéticamente** — la búsqueda binaria de `RtlFindExportedRoutineByName` falla si no lo están.
- La **IAT** — toda importación se ata a algo (su función o el stub `NOT_IMPLEMENTED`); un cero en la IAT salta a la dirección 0.

## El blob nativo (`dave/nt/native/`)

Las funciones que no son syscalls (`RtlInitUnicodeString`, `NtGetTickCount`, `RtlFindExportedRoutineByName`, …) se compilan con mingw a un **blob plano** y se incrustan. `tools/dave-build-native.sh` regenera la tabla `DAVE_NATIVE_EXPORTS` (nombre → offset) desde la tabla de exportaciones del PE recién enlazado.

## clr.c — .NET (Hito 8)

El runtime CLR para `InstallUtil.exe` del Framework 4.0.30319: **decodificador de IL** + **evaluador**, resolución de tokens. El detalle está en `docs/dave-coreclr-*.md`.

## El porqué de la IAT

> Toda importación se ata a algo — a su función o al stub `NOT_IMPLEMENTED`. Lo que **no** puede quedar es un cero en la IAT: el binario saltaría a la dirección 0 y el fallo no diría nada.

## API

| Firma | Contrato |
|---|---|
| `int dave_module_build_ntdll(uint8_t *img, size_t cap, uint64_t base, uint32_t build, dave_module_info_t *out)` | sintetiza ntdll.dll; `out.size` = SizeOfImage |
| `void *RtlFindExportedRoutineByName(void *base, const char *name)` | búsqueda binaria de exportación (nativo) |
| `uint32_t dave_module_notimpl_rva(void)` | el RVA del stub `NOT_IMPLEMENTED` |

## Formal

Ver [[11 Formal/Exportaciones PE|Exportaciones PE]] para el invariante `I_export` (tabla ordenada) y la tripla de `RtlFindExportedRoutineByName`.

Ver [[daVE]], [[nt-dispatch]], [[oracle]], [[mach]].
