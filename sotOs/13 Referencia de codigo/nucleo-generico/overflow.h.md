---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/overflow.h
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/overflow.h

**Propósito del archivo:** aritmética chequeada para todo tamaño u offset derivado de datos no confiables. Cada helper devuelve 0 si fue bien y -1 si hubo overflow, y escribe `*r` sólo en éxito. Son `static inline`, corren en anillo 0 y en el host. Bajo `__FRAMAC__` `ck_add` tiene otra implementación (con contrato ACSL) para que el prover la acepte. Los usan [[arena.c]], [[kern.c]], [[bootalloc.c]], `arch/x86_64/uspace.c` (`uas_*`, rango de usuario), `arch/x86_64/root.c` (carga ELF) y `arch/x86_64/objs.c` (`SOT_OBJ_DEVFRAME`).

## Estructuras y constantes
Ninguna.

## Funciones

### `ck_add`
`static inline int ck_add(uint64_t a, uint64_t b, uint64_t *r)`  ·  `overflow.h:32` (variante Frama-C: `overflow.h:23`)

**Qué hace:** suma sin signo. Normal: `__builtin_add_overflow(a, b, &t)`; si desborda -1, si no `*r = t`. Frama-C: `a > UINT64_MAX - b` → -1, si no `*r = a + b`.
**Parámetros:** `a`, `b` — sumandos; `r` — salida (no `NULL`).
**Devuelve:** 0 o -1. En -1 `*r` no se toca.
**Estado que toca:** `*r`. **La usan:** `arena_init`, `arena_retype`, `k_arena_create`, `k_obj_next`, `boot_alloc`, `ck_align_up`, y fuera del núcleo genérico `uspace.c:178`, `root.c` (carga ELF) y `objs.c:1361` (`SOT_OBJ_DEVFRAME`).

### `ck_mul`
`static inline int ck_mul(uint64_t a, uint64_t b, uint64_t *r)`  ·  `overflow.h:44`

**Qué hace:** producto sin signo con `__builtin_mul_overflow`; -1 si desborda, si no `*r = a * b`.
**Devuelve:** 0 o -1; `*r` sólo se escribe en éxito. **Estado que toca:** `*r`.
**La usan:** `k_arena_create`, `k_retype` (npages × `PAGE`).

### `ck_align_up`
`static inline int ck_align_up(uint64_t a, uint64_t al, uint64_t *r)`  ·  `overflow.h:71`

**Qué hace:** redondea `a` hacia arriba al múltiplo de `al`. Devuelve -1 si `al == 0` o no es potencia de dos, o si `a + al - 1` desborda (`ck_add`). Si no: `t = a + al - 1; *r = t - t % al`. Usa división y resto en lugar de `t & ~(al-1)`; para potencias de dos son lo mismo (verificado en `test_arena.c`), y el prover razona esta forma sin teoría de bit-vectors. Los `/*@ assert */` dejan la prueba paso a paso.
**Parámetros:** `a` — valor; `al` — alineación (potencia de dos); `r` — salida.
**Devuelve:** 0 o -1. En éxito `*r >= a`, `*r` múltiplo de `al`, `*r - a < al`.
**Estado que toca:** `*r`. **Usa:** `ck_add`.
**La usan:** `arena_retype`, `boot_alloc` y `root.c:71` (redondeo del fin de un segmento ELF).
**Notas:** el camino «hot» no usa esta división; la cuenta sólo ocurre en retype y arranque.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
