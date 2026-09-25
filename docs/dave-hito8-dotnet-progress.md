# daVE · Hito 8 · .NET · progreso de implementación

Fecha: 2026-09-24.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| Lector de header COR20 | ✅ | `dave_clr_parse` — 72 bytes, flags, entry token |
| Lector de metadatos (BSJB) | ✅ | Versión runtime, streams (`#~`, `#Strings`, `#US`, `#Blob`, `#GUID`) |
| Tablas del `#~` (TypeDef, MethodDef, AssemblyRef) | ✅ | `dave_clr_parse_tables` — nombres resueltos contra `#Strings` |
| CoreCLR (JIT, GC, Win32 framework) | ❌ | *"el hito que sigue"* — separado de Hito 8 |

**HITO 8 CERRADO** (lectura de metadatos). CoreCLR es el hito siguiente.

## Qué se implementó

### Lector de header COR20 (`dave_clr_parse`)

Lee los 72 bytes del `IMAGE_COR20_HEADER`:
- `cb` (tamaño, debe ser 72 — el único campo que puede rechazar antes de creer al resto)
- `runtime_major/minor` (versión del FORMATO, no del runtime)
- `meta_rva/meta_size` (puntero al bloque de metadatos)
- `flags` (ILONLY, NATIVE_ENTRYPOINT, IL_LIBRARY, STRONGNAMESIGNED, etc.)
- `entry_token` (tabla + fila del punto de entrada)
- `resources`, `strongname`, `vtfixups`

Luego lee el header de metadatos (BSJB):
- `version` (cadena `"v4.0.30319"` — la versión REAL del runtime)
- Streams: nombre, offset, tamaño

### Tablas del `#~` (`dave_clr_parse_tables`) — NUEVO

Parsea el flujo `#~` y extrae:

| Tabla | Qué dice | Columnas leídas |
|---|---|---|
| **TypeDef** (0x02) | Tipos que DEFINE el ensamblado | `TypeName`, `TypeNamespace` |
| **MethodDef** (0x06) | Métodos que DEFINE el ensamblado | `Name` |
| **AssemblyRef** (0x23) | Bibliotecas que REFERENCIA | `Name`, `Culture` |

También cuenta las filas de TODAS las tablas presentes (`table_rows[]`).

**Formato del `#~`** (ECMA-335 II.24.2.6):
```
+0  reserved(4)  +4  major(1)  +5  minor(1)
+6  heap_sizes(1) +7  reserved(1)
+8  valid(8)     +16 sorted(8)
+24 rows[N]      — un uint32 por cada tabla presente
+24+4*N  Tables[] — filas de tamano fijo
```

**Tamaños de fila** calculados para las 44 tablas del ECMA-335 II.22, incluyendo:
- Índices a `#Strings`/`#GUID`/`#Blob`: 2 o 4 bytes según `heap_sizes`
- Índices a tablas: 2 o 4 bytes según si alguna tabla tiene ≥ 65536 filas
- Índices codificados: 2 o 4 bytes según las filas máximas de las tablas referenciadas

### Layout de AssemblyRef (corregido durante la implementación)

```
Major(2)+Minor(2)+Build(2)+Rev(2) + Flags(4) + PublicKeyOrToken(blob) +
Name(str) + Culture(str) + HashValue(blob)
```
El `Name` está en offset `12 + blob_sz`, NO en 16. Este fue el bug que causó
que los nombres no se resolvieran inicialmente.

### Tests (`dave_clr_unit` — 4 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 1 | InstallUtil.exe PE32+ — versión runtime, flags, token, streams |
| 2 | InstallUtil.exe PE32 — directorio COM en otro offset |
| 3 | Cabeceras fabricadas — `cb` ≠ 72 se rechaza |
| 4 | Tablas del `#~` — TypeDef, MethodDef, AssemblyRef con nombres |

## Qué NO se hace (y está dicho)

**CoreCLR** — JIT, GC, y la superficie de Win32 del framework. Es el hito
siguiente, no este. Lo que este hito cambia es que daVE deje de decir
«no puedo» y empiece a decir «esto es, y esto falta».

## Archivos modificados

```
dave/pe/clr.h                               |  +73  (dave_clr_tables_t, dave_clr_parse_tables)
dave/pe/clr.c                               | +280  (parse de tablas #~, 44 tamaños de fila)
src/test/dave_clr_unit/dave_clr_unit.c      |  +35  (grupo 4)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-clr` | ✅ 4 grupos OK |
| `just test-dave-pe` | ✅ 24 grupos OK |
| `just test-dave-policy` | ✅ 13 grupos OK |
| `just test-dave-win` | ✅ 9 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
