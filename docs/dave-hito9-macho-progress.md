# daVE · Hito 9 · Mach-O · progreso de implementación

Fecha: 2026-09-24.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| Segment names (LC_SEGMENT_64) | ✅ | `__TEXT`, `__DATA`, vmaddr, vmsize, fileoff, filesize, maxprot, initprot |
| Dylib names (LC_LOAD_DYLIB) | ✅ | `libSystem`, etc. |
| FAT binaries (fat_arch) | ✅ | Primera arquitectura: cputype, cpusubtype, offset, size |
| Tests | ✅ | `dave_macho_unit` 7 grupos OK |

## Qué se implementó

### Segment names (`dave_macho_parse`)

`LC_SEGMENT_64` ahora extrae el nombre del segmento (`__TEXT`, `__DATA`, …)
y sus campos de mapeo: `vmaddr`, `vmsize`, `fileoff`, `filesize`, `maxprot`,
`initprot`. Esto dice qué se mapea dónde — es lo que un cargador necesita.

**Layout de `LC_SEGMENT_64`** (mach-o/loader.h):
```
cmd(4) cmdsize(4) segname(16) vmaddr(8) vmsize(8) fileoff(8) filesize(8)
maxprot(4) initprot(4) nsects(4) flags(4)
```

### Dylib names (`dave_macho_parse`)

`LC_LOAD_DYLIB` ahora extrae el nombre de la biblioteca. Es el IOC más
directo de un binario Darwin: un binario que depende de `libSystem` es real;
uno que no, no.

**Layout de `LC_LOAD_DYLIB`**:
```
cmd(4) cmdsize(4) name_offset(4) timestamp(4) current_version(4)
compatibility_version(4) name_string...
```

`name_offset` es el offset desde el inicio del comando hasta la cadena.

### FAT binaries (`dave_macho_parse`)

El encabezado FAT ahora extrae la primera entrada `fat_arch`: `cputype`,
`cpusubtype`, `offset`, `size`. Es la arquitectura que dyld elegiría en
x86_64.

**Layout de `fat_arch`** (mach-o/fat.h, big-endian SIEMPRE):
```
cputype(4) cpusubtype(4) offset(4) size(4) align(4)
```

**Bug corregido durante la implementación**: `put32` escribe little-endian
pero el header FAT es big-endian. Se agregó `put32be` al test.

### Tests (`dave_macho_unit` — 7 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 5 | Segment names — `__TEXT` y `__DATA` presentes |
| 6 | Dylib names — `libSystem` presente |
| 7 | FAT binaries — cputype, offset, size en big-endian |

## Qué NO se hace (y está dicho)

**Carga y ejecución** — dyld, trampas de Mach (`mach_msg_trap` y compañía),
y el lado BSD de XNU. Lo que falta está dicho en `dave_macho_verdict()`.

## Archivos modificados

```
dave/mach/macho.h                           |  +35  (segs[], dylibs[], fat_* fields)
dave/mach/macho.c                           |  +65  (segment names, dylib names, FAT arch)
src/test/dave_macho_unit/dave_macho_unit.c  |  +55  (grupos 5, 6, 7, put32be)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-macho` | ✅ 7 grupos OK |
| `just test-dave-pe` | ✅ 24 grupos OK |
| `just test-dave-clr` | ✅ 7 grupos OK |
| `just test-dave-win` | ✅ 10 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
