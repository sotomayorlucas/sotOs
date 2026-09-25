# daVE · CoreCLR · IL Decoder · progreso

Fecha: 2026-09-24.

## Alcance

**NO es CoreCLR completo** (JIT + GC + framework Win32) — eso sigue como el
hito siguiente. Lo que se implementa aquí es el **decodificador de IL**: dice
qué instrucciones hay en cada método y qué tokens referencia, sin ejecutar.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| Tabla de opcodes IL (ECMA-335 III) | ✅ | 256 opcodes de 1 byte + 32 de 2 byte |
| Decodificador de instrucciones | ✅ | Opcode + operando (token, branch, entero, switch) |
| Extracción de tokens | ✅ | `call`, `callvirt`, `ldstr`, `newobj`, `ldfld`, etc. |
| Tests con InstallUtil.exe real | ✅ | `dave_clr_unit` 8 grupos OK |

## Qué se implementó

### Tabla de opcodes (`clr.c`)

ECMA-335 III define ~220 opcodes IL. Se implementan los más comunes:

**De 1 byte** (0x00–0xFF):
- `nop`, `break`, `ldarg.*`, `ldloc.*`, `stloc.*`, `ldc.*`
- `br.*`, `brtrue.*`, `brfalse.*`, `beq.*`, `bge.*`, `bgt.*`, etc.
- `call`, `callvirt`, `newobj`, `ret`, `jmp`
- `ldstr`, `ldfld`, `stfld`, `ldsfld`, `stsfld`
- `box`, `newarr`, `ldlen`, `ldelem.*`, `stelem.*`
- `add`, `sub`, `mul`, `div`, `rem`, `and`, `or`, `xor`, `not`, `neg`
- `throw`, `rethrow`, `leave`, `endfinally`, `switch`

**De 2 byte** (0xFE xx):
- `arglist`, `ceq`, `cgt`, `clt`, `ldftn`, `ldvirtftn`
- `initobj`, `constrained.`, `cpblk`, `initblk`
- `sizeof`, `refanytype`, `readonly.`

### Decodificador (`dave_il_decode`)

Parsea el IL byte a byte:
1. Lee el opcode (1 o 2 bytes)
2. Determina el tipo de operando (token, branch, entero, switch)
3. Lee el operando
4. Llena `dave_il_instr_t` con offset, opcode, nombre, operando

**Tipos de operando**:
- `DAVE_IL_OP_NONE` — sin operando
- `DAVE_IL_OP_I8` — entero de 1 byte (`ldc.i4.s`, `ldarg.s`)
- `DAVE_IL_OP_U16` — entero de 2 bytes (`ldarg`, `ldloc`)
- `DAVE_IL_OP_TOKEN` — token de metadatos de 4 bytes (`call`, `ldstr`)
- `DAVE_IL_OP_I32` — entero de 4 bytes (`ldc.i4`)
- `DAVE_IL_OP_I64` — entero de 8 bytes (`ldc.i8`)
- `DAVE_IL_OP_BR1` — branch de 1 byte (`br.s`, `brtrue.s`)
- `DAVE_IL_OP_BR4` — branch de 4 bytes (`br`, `brtrue`)
- `DAVE_IL_OP_SWITCH` — tabla de offsets (`switch`)

### Estructura de instrucción

```c
typedef struct {
    uint32_t offset;       /* offset desde el inicio del IL */
    uint8_t  opcode;       /* opcode de 1 byte, o 0xFE para los de 2 */
    uint8_t  opcode2;      /* segundo byte del opcode */
    uint8_t  operand_size; /* tamano del operando en bytes */
    int32_t  operand_i32;  /* operando entero con signo */
    uint32_t operand_token;/* token de metadatos */
    const char *name;      /* "ldstr", "call", "ret"… */
} dave_il_instr_t;
```

### Tests (`dave_clr_unit` — 8 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 8 | IL decoder — al menos una instrucción con nombre conocido y un token |

## Qué NO se hace (y está dicho)

**Ejecutar IL** — JIT, GC, y la superficie de Win32 del framework. El decoder
dice QUÉ hace un método; no lo ejecuta. La diferencia es la misma que en
maCH y .NET: *reconocer, decir qué es, no ejecutar lo que no se puede
modelar*.

## Archivos modificados

```
dave/pe/clr.h                               |  +55  (dave_il_instr_t, dave_il_decode, dave_il_operand_kind_t)
dave/pe/clr.c                               | +220  (tabla de opcodes, decoder)
src/test/dave_clr_unit/dave_clr_unit.c      |  +45  (grupo 8)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-clr` | ✅ 8 grupos OK |
| `just test-dave-macho` | ✅ 7 grupos OK |
| `just test-dave-pe` | ✅ 24 grupos OK |
| `just test-dave-win` | ✅ 10 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
