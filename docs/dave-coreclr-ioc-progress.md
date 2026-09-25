# daVE · CoreCLR (parcial) · extracción de IOC .NET · progreso

Fecha: 2026-09-24.

## Alcance

**NO es CoreCLR completo** (JIT + GC + framework Win32) — eso sigue como el
hitO siguiente. Lo que se implementa aquí es la **extracción de IOC** del
ensamblado: las tres cosas que un analista de malware busca primero.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| `#US` strings (cadenas de usuario) | ✅ | El IOC más rico del ensamblado |
| MemberRef (APIs llamadas) | ✅ | `CreateFile`, `RegOpenKey`, etc. |
| Method bodies (RVA, code_size, max_stack) | ✅ | Header tiny/fat parseado |
| Tests | ✅ | `dave_clr_unit` 7 grupos OK |

## Qué se implementó

### `#US` strings (`dave_clr_parse_tables`)

El flujo `#US` es una secuencia de cadenas UTF-16 con prefijo de longitud
comprimida (ECMA-335 II.23.2):

```
compressed_length (1/2/4 bytes) + datos UTF-16 + byte final (0x00 o 0x01)
```

**Longitud comprimida** (ECMA-335 II.23.2):
- `0xxxxxxx` → 1 byte
- `10xxxxxx xxxxxxxx` → 2 bytes
- `110xxxxx ...` → 4 bytes

**Bug corregido durante la implementación**: el formato de 4 bytes es
`110xxxxx`, no `111xxxxx`. El primer byte de `#US` es siempre la cadena
vacía (compressed_length = 0), y el parser original hacía `break` en ella.

**Por qué importa**: `#US` contiene URLs, rutas de archivo, claves de
registro, nombres de mutex, cadenas de ofuscación. Un ensamblado con 200
cadenas de usuario y 5 tipos es un stub con un payload; uno con 5 cadenas y
50 tipos es una aplicación.

### MemberRef (APIs llamadas)

Tabla 0x0A del `#~`. Fila: `Class(coded MemberRefParent) + Name(str) +
Signature(blob)`.

Los nombres de los MemberRef dicen qué hace el binario: `CreateFile`,
`RegOpenKey`, `VirtualAlloc`, `get_`/`set_`, `ToString`, `Invoke`.

### Method bodies

Se lee el RVA de cada MethodDef y se parsea el header del cuerpo IL:

**Tiny header** (2 bits = 0x2):
- `byte 0`: bits 7-2 = code_size (max 63), bits 1-0 = 0x2
- `max_stack` = 8 (fijo)

**Fat header** (2 bits = 0x3):
- `byte 0-1`: flags, `byte 2`: header size en dwords*4
- `byte 2-3`: max_stack
- `byte 4-7`: code_size

### Estructura extendida (`dave_clr_tables_t`)

```c
uint32_t n_us_strings;
struct { char str[256]; } us_strings[128];

uint32_t n_memberrefs;
struct { char name[128]; } memberrefs[128];

/* MethodDef ahora incluye: */
uint32_t rva;        /* donde esta el cuerpo IL */
uint32_t code_size;  /* tamano del IL en bytes */
uint16_t max_stack;  /* profundidad maxima de la pila */
```

### Tests (`dave_clr_unit` — 7 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 5 | `#US` strings — al menos una cadena no-vacía |
| 6 | MemberRef — al menos una API conocida |
| 7 | Method bodies — al menos un método con cuerpo IL |

## Qué NO se hace (y está dicho)

**CoreCLR completo** — JIT, GC, y la superficie de Win32 del framework.
Esto extrae el IOC del ensamblado; no lo ejecuta. La diferencia es la misma
que en maCH y .NET: *reconocer, decir qué es, no ejecutar lo que no se puede
modelar*.

## Archivos modificados

```
dave/pe/clr.h                               |  +31  (us_strings, memberrefs, method body info)
dave/pe/clr.c                               | +120  (parse #US, MemberRef, method bodies)
src/test/dave_clr_unit/dave_clr_unit.c      |  +40  (grupos 5, 6, 7)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-clr` | ✅ 7 grupos OK |
| `just test-dave-pe` | ✅ 24 grupos OK |
| `just test-dave-win` | ✅ 10 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
| `just test-dave-policy` | ✅ 13 grupos OK |
