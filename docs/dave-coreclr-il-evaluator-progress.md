# daVE · CoreCLR · IL Evaluator · progreso

Fecha: 2026-09-24.

## Alcance

**NO es CoreCLR completo** (JIT + GC + framework Win32) — eso sigue como el
hito siguiente. Lo que se implementa aquí es el **evaluator de IL**: una
máquina de pila que ejecuta instrucciones aritméticas y de control de flujo.

## Estado general

| Sub-tarea | Estado | Notas |
|---|---|---|
| Stack VM (push, pop, call, ret) | ✅ | Pila de 64 slots de 64 bits |
| Aritmética (add, sub, mul, div, rem, neg, not) | ✅ | Con detección de división por cero |
| Control de flujo (br, brtrue, brfalse, beq, ret) | ✅ | Branches de 1 y 4 bytes |
| Memoria local (ldloc, stloc, ldarg, starg) | ✅ | 32 locales, 16 argumentos |
| Tests con IL sintético | ✅ | `dave_clr_unit` 9 grupos OK |

## Qué se implementó

### La máquina de pila (`dave_il_eval_t`)

```c
typedef struct {
    int64_t  stack[64];     /* pila de operandos LIFO */
    int      sp;
    int64_t  locals[32];    /* variables locales */
    int64_t  args[16];      /* argumentos del método */
    int      n_args;
    int64_t  result;        /* valor de retorno de `ret` */
    int      returned;
    uint32_t ip, steps, max_steps;
} dave_il_eval_t;
```

### Instrucciones implementadas

| Categoría | Opcodes | Qué hace |
|---|---|---|
| **Constantes** | `ldc.i4.*`, `ldc.i4.s`, `ldc.i8`, `ldnull` | Empuja un valor |
| **Argumentos** | `ldarg.*`, `ldarg.s` | Empuja un argumento |
| **Locales** | `ldloc.*`, `ldloc.s`, `stloc.*`, `stloc.s` | Lee/escribe local |
| **Aritmética** | `add`, `sub`, `mul`, `div`, `rem`, `neg`, `not`, `shl`, `shr` | Operaciones de pila |
| **Bitwise** | `and`, `or`, `xor` | Operaciones bit a bit |
| **Pila** | `dup`, `pop` | Manipula la pila |
| **Control** | `ret`, `br.s`, `br`, `brtrue.s`, `brfalse.s`, `beq.s`, `bge.s`, etc. | Flujo |
| **Saltadas** | `call`, `callvirt`, `newobj`, `ldstr`, `ldfld`, `box`, etc. | Empujan 0 |

### Qué NO hace (y está dicho)

- **JIT** — no compila IL a código nativo
- **GC** — no recolecta basura
- **Tipos** — no hay sistema de tipos, solo enteros de 64 bits
- **Objetos** — `call`, `newobj`, `box` se saltan con valor sintético
- **Excepciones** — `throw`, `rethrow` no se ejecutan
- **Punto flotante** — solo enteros de 64 bits

La diferencia es la misma que en maCH y .NET: *reconocer, decir qué es, no
ejecutar lo que no se puede modelar*.

### Tests (`dave_clr_unit` — 9 grupos OK)

| Grupo | Qué ataca |
|---|---|
| 9 | Aritmética (add, sub, mul), control (br.s), locales (ldloc/stloc), argumentos (ldarg), división por cero |

## Archivos modificados

```
dave/pe/clr.h                               |  +50  (dave_il_eval_t, dave_il_eval_init, dave_il_eval_run)
dave/pe/clr.c                               | +180  (evaluator: push, pop, aritmética, control flow, locals)
src/test/dave_clr_unit/dave_clr_unit.c      |  +65  (grupo 9)
```

## Tests corridos

| Test | Resultado |
|---|---|
| `just test-dave-clr` | ✅ 9 grupos OK |
| `just test-dave-macho` | ✅ 7 grupos OK |
| `just test-dave-pe` | ✅ 24 grupos OK |
| `just test-dave-win` | ✅ 10 grupos OK |
| `just test-dave-om` | ✅ 26 grupos OK |
