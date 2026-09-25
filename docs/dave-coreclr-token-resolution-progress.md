# daVE · CoreCLR · Token Resolution · progreso

Fecha: 2026-09-24.

## Alcance

Resolución de tokens IL a nombres legibles. La diferencia entre ver
`0x0A000005` y ver `CreateFile`.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| Resolver ldstr → string real de #US | ✅ | `dave_clr_resolve_token` |
| Resolver call/callvirt → MemberRef/MethodDef | ✅ | Byte alto = tabla, 3 bajos = fila |
| Resolver newobj/box → TypeRef/TypeDef | ✅ | |
| Tokens inválidos → -1 | ✅ | No se inventan nombres |
| Tests | ✅ | `dave_clr_unit` 10 grupos OK |

## Qué se implementó

### `dave_clr_resolve_token(token, tabs, out, cap)`

Un token IL de 4 bytes tiene:
- **Byte alto** = tabla (0x00–0x70)
- **3 bytes bajos** = fila (1-based)

| Tabla | ID | Qué resuelve |
|---|---|---|
| `Module` | 0x00 | Nombre del módulo |
| `TypeRef` | 0x01 | Nombre del tipo externo |
| `TypeDef` | 0x02 | Nombre del tipo propio |
| `Field` | 0x04 | Nombre del campo |
| `MethodDef` | 0x06 | Nombre del método propio |
| `MemberRef` | 0x0A | Nombre del método externo |
| `TypeSpec` | 0x1B | Tipo genérico |
| `AssemblyRef` | 0x23 | Nombre de la biblioteca |
| `UserString` | 0x70 | Cadena de #US |

**Comportamiento con tokens inválidos**: devuelve `-1` y no escribe nada.
Un nombre inventado es peor que un token sin resolver.

### Integración con el decoder/evaluator

Los tokens que el decoder extrae (`operand_token`) se pueden resolver con
`dave_clr_resolve_token` para obtener el nombre real. Esto es el IOC más
directo de un ensamblado .NET:

- `ldstr` + token → la cadena que carga el método (URL, ruta, clave)
- `call` + token → el método que llama (CreateFile, RegOpenKey, etc.)
- `newobj` + token → el tipo que instancia
- `box`/`castclass` + token → el tipo con el que trabaja

### Tests (`dave_clr_unit` — 10 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 10 | Resolución de MethodDef, MemberRef, TypeDef, UserString; token inválido → -1 |

## Archivos modificados

```
dave/pe/clr.h                               |  +25  (DAVE_CLR_TOKEN_*, dave_clr_resolve_token)
dave/pe/clr.c                               |  +70  (dave_clr_resolve_token)
src/test/dave_clr_unit/dave_clr_unit.c      |  +35  (grupo 10)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-clr` | ✅ 10 grupos OK |
| `just test-dave-macho` | ✅ 7 grupos OK |
| `just test-dave-pe` | ✅ 24 grupos OK |
| `just test-dave-win` | ✅ 10 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
