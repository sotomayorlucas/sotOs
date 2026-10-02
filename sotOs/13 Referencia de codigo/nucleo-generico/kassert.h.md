---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/kassert.h
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/kassert.h

**Propósito del archivo:** aserciones del anillo 0. `KASSERT` nunca se compila fuera: en producción una aserción fallida es un panic, no un nop. En el build hosted (tests, fuzzing, CBMC) `panic` se enruta a `abort()` (cada harness define su propio `panic`: `test_arena.c`, `test_harness.c`, `cbmc_step.c`, `cbmc_delete.c`; en el kernel, `arch/x86_64/panic.c`).

## Estructuras y constantes
Ninguna.

## Funciones

### `panic`
`void panic(const char *, ...) __attribute__((noreturn, format(printf, 1, 2)))`  ·  `kassert.h:11`

**Qué hace:** sólo declaración; no retorna. Contrato ACSL `assigns \nothing; ensures \false;`, que le dice a Frama-C que el camino que la llama es inalcanzable. La implementación depende del build (ver arriba).
**Parámetros:** formato printf y argumentos.
**La usan:** `KASSERT`.

### `KASSERT`
`#define KASSERT(e) do { if (__builtin_expect(!(e), 0)) panic("kassert failed: %s (%s:%d)", #e, __FILE__, __LINE__); } while (0)`  ·  `kassert.h:13`

**Qué hace:** evalúa `e`; si es falsa (`__builtin_expect` marca la rama como improbable) llama `panic` con el texto de la expresión, el archivo y la línea.
**Parámetros:** `e` — expresión booleana (se evalúa una vez).
**Estado que toca:** ninguno si `e` es verdadera; si no, no retorna.
**Notas:** al ser macro, `e` no debe tener efectos que importen si se asumiera compilada fuera; acá nunca se compila fuera.
**La usan:** `k_init`, `k_revoke`, `arena_retype`, `arena_enter`, `arena_kill`, `arena_ack`, `arena_reap`, `arena_reuse`, `bootalloc_init`, `boot_alloc`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
