---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/core/cbmc_delete.c
tags: [referencia, codigo, nucleo-verificacion]
estado: completo
---

# core/cbmc_delete.c

**Propósito del archivo:** harness dirigido de CBMC (L1) para `k_delete`. El paso inductivo de [[cbmc_step.c]] no alcanza el defecto de "reparentar mal" porque hace falta un padre, una víctima y un hijo (tres capacidades) y el paso simbólico con `MAX_CAPS=4` no terminó en 25 minutos. Aquí el estado NO es simbólico: se construye una cadena A > B > C con las operaciones reales y lo único no determinista es CUÁL de las tres se borra. Es acotado en la forma (cadena de tres, un slot libre), no una prueba inductiva. Junto con `cbmc_step` `OP=12` (listas bien formadas con 2 capacidades) cubre el reparentado que rompe el mutante `MUT_DELETE_ORPHANS`. Lo corre [[tools-check_cbmc_delete.sh]].

## Estructuras y constantes
Ninguna propia. `nondet_u8` está declarada sin cuerpo (entrada no determinista de CBMC). Los tamaños vienen de la línea de comandos de [[tools-check_cbmc_delete.sh]]: `ARENA_MAX=2`, `MEM_PAGES=2`, `MAX_CAPS=4`, `MAX_SLEEP=1`, `MAX_RUNQ=1`, `MAX_MBOX=1`, `MAX_CPU=2`.

## Funciones

### `panic`
`void panic(const char *fmt, ...)`  ·  `cbmc_delete.c:21`

**Qué hace:** igual que en [[cbmc_step.c]]: afirma `0` ("panic: a KASSERT failed") y luego `assume(0)`. Cualquier `KASSERT` alcanzable en `k_init/k_arena_create/k_retype/k_derive/k_delete/k_revoke` hace fallar la verificación.
**Parámetros:** ignorados. **Devuelve:** no retorna. **Estado que toca:** ninguno.
**La usan:** los `KASSERT` de `kern.c`.

### `main`
`int main(void)`  ·  `cbmc_delete.c:29`

**Qué hace:** escenario: `pick = nondet_u8() % 3`; `k_init(1)`; `aid = k_arena_create(1)`; `a = k_retype(aid, 1, 1)` (un frame, raíz con derechos 7); `b = k_derive(a, 0xFF)`; `c = k_derive(b, 0xFF)`. Cada paso se protege con `__CPROVER_assume` (`aid >= 0`; `a`, `b`, `c` `> 0`), que descarta los caminos donde falle y se afirma que `kc_parent` de B es A y de C es B ("setup: a chain A > B > C"). Luego según `pick`:
- `0` borra A (la raíz): afirma que A desapareció y B, C siguen vivas; B pasó a raíz (`kc_parent == 0`); C sigue siendo hija de B; y `k_revoke(b)` deja a B viva y elimina a C ("revoke B still reaches C").
- `1` borra B (la del medio): B desaparece, A y C viven; C pasó a ser hija de A; `k_revoke(a)` conserva A y elimina C.
- `2` (resto) borra C (hoja): C desaparece, A y B viven y B sigue siendo hija de A.
**Parámetros:** ninguno.
**Devuelve:** 0.
**Estado que toca:** todo `kst`/`arena_tab` (los inicializa `k_init`).
**Precondiciones e invariantes:** ejercita el reparentado de `k_delete` (los hijos pasan al padre de la víctima, raíz si no tiene) y que esa reubicación mantiene alcanzables a los descendientes para un `k_revoke` posterior (invariante cdt).
**Usa:** `k_init`, `k_arena_create`, `k_retype`, `k_derive`, `k_delete`, `k_revoke`, `k_cap` · **La usan:** CBMC vía [[tools-check_cbmc_delete.sh]].
**Mutante detectado:** `MUT_DELETE_ORPHANS` (`kern.c`: `p = NULL` en `k_delete`; los hijos quedan raíces en vez de colgar del padre). Con `pick == 1` la aserción "C becomes A's child" falla (C queda con `kc_parent == 0`) y el `k_revoke(a)` posterior no alcanzaría a C. [[tools-check_cbmc_delete.sh]] exige que ese mutante dé "VERIFICATION FAILED".

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
