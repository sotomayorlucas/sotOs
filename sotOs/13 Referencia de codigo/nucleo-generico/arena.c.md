---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/arena.c
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/arena.c

**Propósito del archivo:** implementa el ciclo de vida de una arena: `arena_init` (vida inicial), `arena_retype` (bump allocator con alineación), `arena_enter` (registra CPU), `arena_kill` (sube época, sin esperar), `arena_ack`, `arena_reap` (sólo con todos los acks) y `arena_reuse` (nueva vida sin reiniciar la época), más `cap_valid` (I5). Compilable en el host (sin libc más allá de lo que ponga el test). Cada función lleva un contrato ACSL que Frama-C/WP prueba (ver [[arena_proofs.c]]). Lo usa [[kern.c]]. Declaraciones en [[arena.h]].

## Estructuras y constantes
Ver [[arena.h]] (`struct arena`, `enum arena_state`, `EPOCH_MAX`, `ARENA_MAX`). Definición de la tabla global `struct arena arena_tab[ARENA_MAX]` (`arena.c:19`). Si `__FRAMAC__` está definido, `A_LOAD`/`A_OR` son accesos simples (WP razona sobre código secuencial); si no, son atómicos con ordenación acquire/release.

## Funciones

### `A_LOAD`
`#define A_LOAD(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)`  ·  `arena.c:15` (bajo `__FRAMAC__`: `(*(p))`, `arena.c:12`)

**Qué hace:** lectura de `*p`; atómica con acquire en el kernel, lectura simple bajo Frama-C.
**Parámetros:** `p` — puntero a entero. **Devuelve:** el valor. **Estado que toca:** ninguno (lee).
**La usan:** `arena_reap` (lee `a_acks`, que otras CPUs modifican sin BKL).

### `A_OR`
`#define A_OR(p, v) ((void)__atomic_or_fetch((p), (v), __ATOMIC_RELEASE))`  ·  `arena.c:16` (bajo `__FRAMAC__`: `(*(p) |= (v))`, `arena.c:13`)

**Qué hace:** OR atómico con release de `v` sobre `*p`; el resultado se descarta.
**Parámetros:** `p` — puntero al campo; `v` — bits a poner. **Estado que toca:** `*p`.
**La usan:** `arena_ack`.

### `arena_init`
`int arena_init(struct arena *a, uint64_t base, uint64_t size)`  ·  `arena.c:38`

**Qué hace:** devuelve -1 si `size == 0` o `base + size` desborda (`ck_add`); si no fija `a_base = a_mark = base`, `a_end = base + size`, `a_cpus = a_acks = 0`, `a_epoch = 1`, `a_state = A_LIVE`, y devuelve 0.
**Parámetros:** `a` — slot virgen (contrato: `a_epoch == 0`); `base` — inicio, bytes; `size` — largo, bytes, ≠ 0.
**Devuelve:** 0 o -1. Con -1 no modifica `*a`.
**Estado que toca:** sólo `*a`.
**Precondiciones e invariantes:** establece I1 (`a_base == a_mark <= a_end`). No debe correr sobre una arena que ya vivió: su época volvería a 1 y reviviría caps viejas de época 1 (por eso `k_arena_create` usa `arena_reuse` para reciclar).
**Usa:** `ck_add` · **La usan:** `k_arena_create`, `test_arena.c`.

### `arena_retype`
`int arena_retype(struct arena *a, uint64_t size, uint64_t align, uint64_t *off)`  ·  `arena.c:67`

**Qué hace:** `KASSERT(a_base <= a_mark <= a_end)`; -1 si la arena no está `A_LIVE` o `size == 0`; alinea `a_mark` hacia arriba a `align` con `ck_align_up` y suma `size` con `ck_add` (cualquier overflow o `align` que no sea potencia de dos → -1); -1 si el fin supera `a_end`. Si todo va bien: `a_mark = fin`, `*off = inicio alineado`, devuelve 0.
**Parámetros:** `a` — arena; `size` — bytes a reservar; `align` — potencia de dos; `off` — salida del offset (propiedad del llamador, separado de `a`).
**Devuelve:** 0 o -1. En error `a_mark` y `*off` quedan intactos.
**Estado que toca:** `a_mark`, `*off`.
**Invariantes:** I1 se conserva en todo desenlace; I2/Teorema 3: el rango entregado queda dentro de `[viejo a_mark, a_end)` y la marca avanza estrictamente, así que nada se entrega dos veces. No cambia época, estado ni `a_cpus`.
**Usa:** `ck_align_up`, `ck_add`, `KASSERT` · **La usan:** `k_retype`, `test_arena.c`, [[arena_proofs.c]].

### `arena_enter`
`void arena_enter(struct arena *a, unsigned cpu)`  ·  `arena.c:91`

**Qué hace:** `KASSERT(cpu < 64)`; si la arena está `A_LIVE` hace `a_cpus |= 1ULL << cpu` (no atómico: corre bajo BKL). En otros estados no hace nada.
**Parámetros:** `cpu` — número de CPU 0..63.
**Estado que toca:** `a_cpus`.
**Invariantes:** `a_cpus` sólo crece mientras viva; se congela al matar, y es el conjunto que `arena_reap` compara con `a_acks`.
**La usan:** `k_enter_kernel`.

### `arena_kill`
`void arena_kill(struct arena *a)`  ·  `arena.c:110`

**Qué hace:** `KASSERT(a_state == A_LIVE)`; si `a_epoch != EPOCH_MAX` hace `a_epoch++` (en `EPOCH_MAX` la arena queda retirada, ver `arena_reuse`); `a_state = A_DYING`; `a_acks = 0`. No espera nada.
**Estado que toca:** `a_epoch`, `a_state`, `a_acks`. Corre bajo BKL; el llamador publica en los buzones por CPU.
**Invariantes:** I5 (toda cap con la época vieja deja de resolver a la vez), I6 (kill no espera). La época nunca retrocede.
**La usan:** `k_arena_kill`, [[arena_proofs.c]] (Teoremas 1 y 2).

### `arena_ack`
`void arena_ack(struct arena *a, unsigned cpu)`  ·  `arena.c:125`

**Qué hace:** `KASSERT(cpu < 64)`; `A_OR(&a->a_acks, 1ULL << cpu)`.
**Estado que toca:** `a_acks` (un OR atómico; sin BKL).
**Invariantes:** I6: la ruta del handler de IPI no toma BKL ni reserva memoria. Es idempotente.
**La usan:** `k_ipi_handler`.

### `arena_reap`
`int arena_reap(struct arena *a)`  ·  `arena.c:138`

**Qué hace:** `KASSERT(a_state == A_DYING)`; si `A_LOAD(&a_acks) != a_cpus` devuelve -1 sin cambiar nada. Si coinciden: `a_mark = a_base` (la memoria no se borra: zero-on-retype), `a_state = A_FREE`, devuelve 0.
**Devuelve:** 0 = liberada; -1 = faltan acks, reintentar.
**Estado que toca:** `a_mark`, `a_state`.
**Invariantes:** I6/Teorema 4: no hay reap sin que el conjunto de acks iguale al congelado. Época y `a_cpus` no cambian.
**La usan:** `k_arena_reap`, [[arena_proofs.c]].

### `arena_reuse`
`int arena_reuse(struct arena *a)`  ·  `arena.c:166`

**Qué hace:** `KASSERT(a_state == A_FREE)`; si `a_epoch == EPOCH_MAX` devuelve -1 (retirada); si no: `a_mark = a_base`, `a_cpus = a_acks = 0`, `a_state = A_LIVE`, devuelve 0. NO toca la época.
**Devuelve:** 0 o -1.
**Estado que toca:** `a_mark`, `a_cpus`, `a_acks`, `a_state`.
**Invariantes:** I5: una cap de la vida anterior tiene época más vieja y sigue fallando `cap_valid`. Por eso la época no se reinicia (hacerlo en `arena_init` resucitaría caps de época 1).
**La usan:** `k_arena_create`, [[arena_proofs.c]] (Teorema 2).

### `cap_valid`
`int cap_valid(const struct cap *c)`  ·  `arena.c:184`

**Qué hace:** `id = CAP_ARENA(c)`; si `id >= ARENA_MAX` devuelve 0; si no `arena_tab[id].a_state == A_LIVE && arena_tab[id].a_epoch == c->c_epoch`.
**Devuelve:** 1 si la cap resuelve, 0 si no. Equivale exactamente a `cap_ok` (I5).
**Estado que toca:** ninguno (lee `arena_tab`). **La usan:** `test_arena.c`.
**Notas:** no mira `a_base/a_end` ni el offset de la cap.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
