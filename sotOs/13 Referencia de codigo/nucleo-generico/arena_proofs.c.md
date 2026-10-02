---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/arena_proofs.c
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/arena_proofs.c

**Propósito del archivo:** teoremas sobre [[arena.c]] escritos como funciones C con contratos ACSL que Frama-C/WP debe verificar. No se enlaza en el kernel; los corre `tools/prove_l2.sh`. Cada función COMPONE las operaciones reales de arena, así que lo probado es una propiedad del código que corre y no de un modelo. Sólo existe en el entorno de pruebas formales.

## Estructuras y constantes
Predicado ACSL `names_arena(c, i)`: `c->c_ref / 2^48 == i` (la cap nombra la arena `i`). Usa `arena_inv`, `cap_ok`, `arena_tab` de [[arena.h]].

## Funciones

### `names_arena`
`/*@ predicate names_arena(struct cap *c, integer i) */`  ·  `arena_proofs.c:8`

**Qué hace:** predicado lógico (no es código ejecutable): verdadero si el campo arena de `c_ref` vale `i`. Se lo lista acá porque `doc_coverage.py` lo detecta; no hay función C.
**Usa:** — · **La usan:** los contratos de los teoremas 1 y 2.

### `theorem_kill_invalidates`
`void theorem_kill_invalidates(struct cap *c, unsigned i)`  ·  `arena_proofs.c:23`

**Qué hace:** TEOREMA 1 (I5, kill). Ejecuta `arena_kill(&arena_tab[i])`. Pre: `i < ARENA_MAX`, arena `i` viva con `arena_inv`, `c` válida y separada de la tabla, `c` nombra la arena `i` y su época es la actual (una cap «perfectamente buena»). Post: `!cap_ok(c)`. Sólo escribe `a_epoch`, `a_state`, `a_acks` de esa arena.
**Estado que toca:** `arena_tab[i]`. **Usa:** `arena_kill`.
**Notas:** `cap_ok` exige `A_LIVE` y época igual; tras `arena_kill` falla por las dos vías (estado `A_DYING` y época movida), salvo en una arena retirada (`EPOCH_MAX`), donde sólo el estado la invalida.

### `theorem_no_resurrection`
`void theorem_no_resurrection(struct cap *c, unsigned i)`  ·  `arena_proofs.c:43`

**Qué hace:** TEOREMA 2 (sin resurrección). Ejecuta `arena_kill`, luego `arena_reap`; si éste devuelve 0, `arena_reuse`. Mismas precondiciones que el teorema 1. Post: `!cap_ok(c)` sea cual sea el desenlace del reap y del reuse (reap con acks faltantes, reuse en arena retirada, o ciclo completo con nueva vida).
**Estado que toca:** época, estado, acks, marca y `a_cpus` de la arena `i`.
**Usa:** `arena_kill`, `arena_reap`, `arena_reuse`.
**Notas:** es la propiedad que violó la primera versión de `arena_init` al reiniciar la época.

### `theorem_no_overlap`
`int theorem_no_overlap(struct arena *a, uint64_t s1, uint64_t s2, uint64_t al, uint64_t *o1, uint64_t *o2)`  ·  `arena_proofs.c:60`

**Qué hace:** TEOREMA 3. Llama `arena_retype(a, s1, al, o1)` y luego `arena_retype(a, s2, al, o2)`; devuelve -1 en cuanto uno falla, 0 si ambos tienen éxito. Post (con 0): `*o1 + s1 <= *o2` y `*o2 + s2 <= a_end`, es decir rangos disjuntos y el segundo después del primero; I1 se conserva.
**Parámetros:** `a`, `o1`, `o2` separados entre sí; `s1`, `s2` — tamaños; `al` — alineación.
**Devuelve:** 0 o -1. **Estado que toca:** `a_mark`, `*o1`, `*o2`. **Usa:** `arena_retype`.
**Notas:** detecta un retype que no avance la marca (`retype_overlap` del spec) o que ignore `a_end` (`retype_past_end`).

### `theorem_no_reap_without_acks`
`void theorem_no_reap_without_acks(struct arena *a)`  ·  `arena_proofs.c:78`

**Qué hace:** TEOREMA 4. Llama `arena_reap(a)` ignorando el resultado. Pre: arena `A_DYING` con `arena_inv`. Post: si `a_state == A_FREE`, entonces `\old(a_acks) == a_cpus` (reap sólo con todos los acks, I6).
**Estado que toca:** `a_mark`, `a_state`. **Usa:** `arena_reap`.
**Notas:** reformula el contrato de `arena_reap` tal como lo ve un llamador; detectaría `reap_ignores_acks`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
