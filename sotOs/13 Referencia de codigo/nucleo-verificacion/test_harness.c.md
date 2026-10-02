---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/core/test_harness.c
tags: [referencia, codigo, nucleo-verificacion]
estado: completo
---

# core/test_harness.c

**Propósito del archivo:** programa hosted que maneja `core/kern.c` desde un protocolo de texto para que [[spec-difftest.py]] ejecute la MISMA secuencia de operaciones en la especificación Python ([[spec-arena_spec.py]]) y aquí, y compare el estado canónico tras cada paso. Entrada por `stdin`: `init N` y luego una operación por línea (`arena_create n`, `retype aid tipo n`, `derive cid derechos`, `revoke cid`, `delete cid`, `touch cid`, `sleep_on tcb ep`, `wake_all aid`, `enter_kernel cpu aid`, `schedule`, `arena_kill aid`, `ipi_handler cpu`, `arena_reap aid`). Salida: una línea por operación con `resultado | estado canónico`. Se compila con `kern.c` y `arena.c` (con ASan/UBSan y opcionalmente `-DMUT_*`) desde `difftest.build`. No es TCB.

## Estructuras y constantes
- `tname[T_MAX]`: nombres de `enum obj_type` (`none`, `frame`, `cnode`, `tcb`, `endpoint`, `portal`, `notification`, `vspace`), índice = valor del enum.
- `sname[3]`: `LIVE`, `DYING`, `FREE` (índice = `enum arena_state`).
- `MAX_CANON` = 200000; `real_of[MAX_CANON]` (`uint64_t`): traducción de numeración canónica (1, 2, 3, ... en orden de creación, como la spec) a id real de capacidad del kernel (que lleva índice de slot y secuencia); `ncanon`: cuántas ids canónicas se asignaron. Se reinicia con cada `init`.
- `KASSERT_H(c)`: macro de un aserto del harness (ver su sección).

## Funciones

### `panic`
`void panic(const char *fmt, ...)`  ·  `test_harness.c:16`

**Qué hace:** imprime el mensaje en `stderr` con salto de línea y `abort()`. Un `KASSERT` roto en `kern.c`/`arena.c` mata el harness; `difftest.compare` lo ve como código de salida distinto de 0 y lo informa como divergencia.
**Parámetros:** `fmt` + variádicos. **Devuelve:** no retorna. **Estado que toca:** `stderr`.

### `KASSERT_H`
`#define KASSERT_H(c)`  ·  `test_harness.c:27`

**Qué hace:** si `c` es falsa imprime `harness: too many capabilities` en `stderr` y `abort()`. El mensaje es fijo, aunque la macro se usa solo en `made`.
**La usa:** `made`.

### `canon_of`
`static uint64_t canon_of(uint64_t real)`  ·  `test_harness.c:37`

**Qué hace:** búsqueda lineal de `real` en `real_of[1..ncanon]`; devuelve el índice canónico o 0 si no está (0 = "sin padre / desconocido").
**Parámetros:** `real` — id real de capacidad.
**Devuelve:** índice canónico `1..ncanon`, o 0.
**Estado que toca:** lee `real_of`, `ncanon`.
**Usa:** — · **La usa:** `dump` (columna de padre). Notas: O(ncanon) por llamada, aceptable para el volumen de pruebas.

### `real_id`
`static uint64_t real_id(uint64_t canon)`  ·  `test_harness.c:46`

**Qué hace:** traduce id canónico a id real; fuera de `1..ncanon` devuelve 0 (id inválido: el kernel responderá como a una capacidad inexistente).
**Parámetros:** `canon` — número de capacidad según la spec.
**Devuelve:** `real_of[canon]` o 0.
**Estado que toca:** lee `real_of`, `ncanon`.
**La usa:** `main` (revoke, delete, touch, derive, sleep_on).

### `made`
`static int64_t made(int64_t real)`  ·  `test_harness.c:52`

**Qué hace:** registra una capacidad recién creada. Si `real < 0` (la operación falló) lo devuelve tal cual; si no, comprueba `ncanon + 1 < MAX_CANON` (`KASSERT_H`), guarda `real_of[++ncanon] = real` y devuelve el nuevo índice canónico.
**Parámetros:** `real` — retorno de `k_retype`/`k_derive`.
**Devuelve:** el índice canónico (>= 1) o el valor negativo original.
**Estado que toca:** escribe `real_of`, `ncanon`.
**La usan:** `main` (retype, derive). Nota: la spec numera 1, 2, 3, ... en orden de creación; así la salida es comparable línea a línea.

### `type_of`
`static unsigned type_of(const char *s)`  ·  `test_harness.c:63`

**Qué hace:** convierte el nombre de tipo en el valor `enum obj_type` buscando en `tname[1..T_MAX-1]` con `strcmp`; si no coincide devuelve `T_NONE` (y `k_retype` lo rechazará con -1).
**Parámetros:** `s` — nombre.
**Devuelve:** `1..T_MAX-1` o `T_NONE`. **Estado que toca:** ninguno.
**La usa:** `main` (retype).

### `put_handle`
`static void put_handle(const struct handle *h)`  ·  `test_harness.c:72`

**Qué hace:** imprime un handle en formato canónico: `-` si `h_arena == 0`, si no `arena.offset.epoca` en decimal (`%u.%llu.%llu`). Igual a `_h` de `arena_spec.py`.
**Parámetros:** `h` — handle a imprimir. **Estado que toca:** `stdout`.
**La usan:** `dump`, `main` (`schedule`).

### `cmp_handle`
`static int cmp_handle(const void *pa, const void *pb)`  ·  `test_harness.c:81`

**Qué hace:** comparador para `qsort` de `struct handle`: orden por `h_arena`, luego `h_off`, luego `h_epoch` (devuelve -1/0/1 en el último nivel). Es la misma clave que usa la spec para ordenar los durmientes.
**La usa:** `dump` (ordena `ks_sleep[id]`).

### `cmp_obj`
`static int cmp_obj(const void *pa, const void *pb)`  ·  `test_harness.c:93`

**Qué hace:** comparador para `qsort` de `struct kobj` por `k_off` (-1/0/1). La spec ordena por offset.
**La usa:** `dump`.

### `dump`
`static void dump(void)`  ·  `test_harness.c:101`

**Qué hace:** imprime el estado canónico de una línea, byte a byte igual al `render` de [[spec-arena_spec.py]]. Por cada arena `1..ks_narena`: `a<id>:<base>:<mark>:<end>:<epoca>:<estado>:<cpus>:<acks>:<páginas>:<objetos>:<durmientes>`, con separador de espacio entre arenas; las páginas son los caracteres `ks_page` de `[a_base/PAGE, a_end/PAGE)`; los objetos salen de `k_obj_first/k_obj_next`, ordenados por offset, como `off.tipo.tamaño.fresh.blocked_on`; los durmientes (`ks_sleep[id]`) se copian y se ordenan con `cmp_handle`. Luego ` | ` y las capacidades en orden canónico (`c<k>:<handle>:<derechos>:<padre canónico o 0>`), saltando las que `k_cap` ya no encuentra (revocadas o borradas); ` | ` y los buzones por CPU (`m<c>:id,id,...`); ` | ` y la cola de ejecución `ks_runq` (handles separados por coma); salto de línea.
**Estado que toca:** lee `kst`, `arena_tab`, `real_of`; escribe `stdout`; usa arreglos locales de pila `objs[MEM_PAGES]` y `slp[MAX_SLEEP]`.
**Usa:** `k_obj_first`, `k_obj_next`, `k_cap`, `put_handle`, `cmp_obj`, `cmp_handle`, `canon_of`, `qsort`, `memcpy` · **La usa:** `main` tras cada operación.
**Notas:** el estado se compara completo (no solo invariantes), así detecta cualquier divergencia observable: mutantes como `MUT_RETYPE_NO_ZERO` (páginas), `MUT_KILL_NO_EPOCH` (época), `MUT_REAP_NO_ACK`/`MUT_REAP_KEEP_CAPS` (estado/capacidades), `MUT_REVOKE_SKIP` y `MUT_DELETE_ORPHANS` (padres).

### `main`
`int main(void)`  ·  `test_harness.c:163`

**Qué hace:** pone `stdout` en búfer completo de 64 KiB y lee `stdin` línea a línea (búfer de 256 bytes). `init N` → `k_init(N)` y `ncanon = 0` (sin imprimir línea: por eso la salida tiene una línea por operación, no por `init`). Para otras líneas lee el nombre de la operación y la despacha; imprime el resultado seguido de ` | ` y luego llama `dump()`:
- `arena_create n` → `k_arena_create(n)`; resultado `-` si < 0, si no el id.
- `retype aid tipo n` → `made(k_retype(aid, type_of(tipo), n))`; `-` si falló, si no el id canónico.
- `derive c r` → `made(k_derive(real_id(c), r))`.
- `revoke c`, `delete c`, `touch c` → llaman con `real_id(c)`; resultado `.`.
- `sleep_on t e` → `k_sleep_on(real_id(t), real_id(e))`; `.`.
- `wake_all aid`, `enter_kernel cpu aid`, `arena_kill aid`, `ipi_handler cpu`, `arena_reap aid` → resultado `.`.
- `schedule` → `k_schedule(&h)`; imprime el handle devuelto o `-`.
Una línea vacía o sin token se ignora; una operación desconocida o con argumentos mal formados imprime `bad op:` por `stderr` y sale con 2.
**Devuelve:** 0 al agotar la entrada; 2 por operación inválida.
**Estado que toca:** `kst`, `arena_tab` (por las operaciones), `real_of`, `ncanon`.
**Usa:** `k_init`, todas las `k_*`, `made`, `real_id`, `type_of`, `put_handle`, `dump` · **La usa:** `difftest.compare` (subproceso).
**Notas:** los argumentos se leen como `unsigned long` y se convierten (`uint32_t`/`unsigned`): un valor mayor del rango se trunca silenciosamente (verificado: `difftest.gen` sólo produce valores pequeños: tamaños 1..8, tipo por nombre, derechos 0..7, CPU `< ncpu`, ids canónicas y de arena chicas). `(void)c;` evita una variable sin usar. `sscanf("init %lu")` se prueba primero en cada línea.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
