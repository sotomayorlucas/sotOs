---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/core/cbmc_step.c
tags: [referencia, codigo, nucleo-verificacion]
estado: completo
---

# core/cbmc_step.c

**Propósito del archivo:** harness de CBMC para el paso inductivo (nivel L1) sobre `core/kern.c` (hoja de ruta F2). No corre en el kernel ni en el host: lo compila CBMC junto con `kern.c` y `arena.c` (ver [[tools-run_cbmc_step.sh]], [[tools-check_cbmc.sh]]). Para cada operación `OP` arranca de un estado simbólico que cumple el invariante de buena formación `wf()`, ejecuta la operación una vez con argumentos totalmente simbólicos (válidos e inválidos) y exige que `wf()` siga valiendo. Junto con `OP == 99` (`k_init` establece `wf`) es una inducción sobre la secuencia de operaciones: acotada solo en el tamaño de las tablas (`-DARENA_MAX`, `-DMEM_PAGES`, `-DMAX_CAPS`, ...), no en el número de pasos. Cubre los invariantes I1, I2, I4, I5, I6, Z y el árbol de derivación (cdt) más los refuerzos necesarios para que sea inductivo (ver `docs/tcb-budget.md` para L0/L1/L2).

## Estructuras y constantes
- `OP` (macro de línea de comandos, `-DOP=n`): selecciona la operación bajo prueba. 0 `k_arena_create`, 1 `k_retype`, 2 `k_derive`, 3 `k_revoke`, 4 `k_touch`, 5 `k_sleep_on`, 6 `k_wake_all`, 7 `k_enter_kernel`, 8 `k_schedule`, 9 `k_arena_kill`, 10 `k_ipi_handler`, 11 `k_arena_reap`, 12 `k_delete`, 99 `k_init`. Coincide con el arreglo `NAMES` de [[tools-run_cbmc_step.sh]].
- `PART` (`-DPART=n`, por defecto 0): grupo de propiedades que se **afirma** en el estado posterior; 0 = todos. La precondición (`assume`) siempre asume el invariante completo.
- `G_ARENA`=1, `G_OBJ`=2, `G_QUEUE`=3, `G_CAP`=4: los cuatro grupos (aritmética de arenas, recorrido de objetos y cabeceras, colas/buzones, capacidades y listas). Se separan para que cada llamada SAT sea pequeña y puedan correr en paralelo.
- `cur_grp` (`static int`, `cbmc_step.c:58`): grupo vigente; `wf` lo cambia a medida que avanza y `REQ` lo usa.
- `start[MEM_PAGES]` (`static char`): marca de las páginas donde empieza un objeto recorrido por `wf` (se pone a 0 al inicio de cada `wf`).
- `seen[MAX_CAPS]` (`static char`): marca de los slots visitados al recorrer la lista libre de capacidades (detecta ciclos).
- `nondet_u8/u32/u64`: declaradas sin cuerpo; CBMC las trata como entradas no deterministas.

## Funciones

### `panic`
`void panic(const char *fmt, ...)`  ·  `cbmc_step.c:26`

**Qué hace:** sustituye al `panic` del kernel (que `KASSERT` invoca). Ignora el mensaje, emite `__CPROVER_assert(0, "panic: a KASSERT failed")` (esa aserción falla siempre que se alcance) y luego `__CPROVER_assume(0)` para cortar el camino. Efecto: cualquier `KASSERT` que pueda fallar dentro de `kern.c`/`arena.c`, desde un estado `wf` y con argumentos simbólicos, se convierte en un fallo de verificación.
**Parámetros:** `fmt` y los variádicos — ignorados.
**Devuelve:** no retorna en la semántica de CBMC (`assume(0)`).
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** ninguna; es la hipótesis "los KASSERT del núcleo nunca disparan" hecha obligación de prueba.
**Usa:** `__CPROVER_assert`, `__CPROVER_assume` · **La usan:** los `KASSERT` de `kern.c`/`arena.c` vía `kassert.h`.
**Notas:** misma firma que el `panic` de [[test_arena.c]] y [[test_harness.c]], que en cambio imprimen y abortan.

### `REQG`
`#define REQG(grp, cond, msg)`  ·  `cbmc_step.c:43`

**Qué hace:** macro de una condición del invariante, con dos modos según la variable local `assume` (debe existir en el ámbito: es el parámetro de `wf`). Si `assume != 0` → `__CPROVER_assume(cond)` (restringe el estado inicial). Si no, y solo si `PART == 0 || PART == grp`, → `__CPROVER_assert(cond, msg)` (obligación de prueba sobre el estado final). Con otro `PART` no hace nada (la propiedad se verifica en otra corrida).
**Parámetros:** `grp` — uno de `G_*`; `cond` — la condición; `msg` — texto de la aserción.
**Estado que toca:** ninguno propio.
**Usa:** primitivas `__CPROVER_*` · **La usan:** `REQ` y las llamadas explícitas en `wf`.

### `REQ`
`#define REQ(cond, msg)`  ·  `cbmc_step.c:50`

**Qué hace:** `REQG(cur_grp, cond, msg)`: igual que `REQG` pero con el grupo vigente en `cur_grp`. Es la forma que usa casi todo `wf`.
**Usa:** `REQG`, `cur_grp` · **La usan:** `wf`.

### `add_ok`
`static int add_ok(uint64_t x, uint64_t y, uint64_t *r)`  ·  `cbmc_step.c:53`

**Qué hace:** suma `x + y` con `__builtin_add_overflow` y escribe el resultado en `*r`. Devuelve 1 si no hubo desbordamiento, 0 si lo hubo (en ese caso `*r` recibe el valor envuelto: el builtin siempre escribe).
**Parámetros:** `x`, `y` — sumandos; `r` — salida, del llamador.
**Devuelve:** 1 = sin desbordar; 0 = desbordó.
**Estado que toca:** ninguno.
**Usa:** `__builtin_add_overflow` · **La usan:** `wf` (fin de objeto `k_off + k_size`).
**Notas:** se usa dentro de `REQ`, o sea que "el fin del objeto no desborda" es parte del invariante.

### `wf`
`static void wf(int assume)`  ·  `cbmc_step.c:63`

**Qué hace:** expresa el invariante de buena formación de todo el estado (`kst` + `arena_tab`). Con `assume != 0` lo asume (estado simbólico inicial); con `assume == 0` lo afirma (estado final). Recorre, por grupo:

*G_ARENA (por arena `1..ks_narena`):* `ks_ncpu` en `1..MAX_CPU`; `ks_narena < ARENA_MAX`; `ks_nextfree <= MEM_PAGES`; `ks_nrunq <= MAX_RUNQ`; cada `ks_page[p]` es `'D'` o `'Z'`. Por arena: `a_state <= A_FREE`; `a_base`, `a_end`, `a_mark` alineados a `PAGE`; `a_base < a_end <= ks_nextfree*PAGE`; **I1** `a_base <= a_mark <= a_end`; `a_epoch >= 1`; `a_cpus < 2^ncpu`; `a_acks ⊆ a_cpus`; `ks_nsleep[id] <= MAX_SLEEP` y `ks_acap[id] <= MAX_CAPS`; si LIVE, `a_acks == 0`; si FREE: sin durmientes ni cadena de capacidades, `a_mark == a_base` y **I6** `a_acks == a_cpus`; las arenas son disjuntas dos a dos (la memoria no tipada no se comparte).

*G_OBJ:* las objetos de la arena son una partición de `[a_base, a_mark)`: a partir de `pos = a_base`, en cada paso `ks_pobj[pos/PAGE]` debe ser un objeto con `k_type` en `(T_NONE, T_MAX)` (**I2** cabecera), `k_off == pos`, `k_size > 0` y múltiplo de `PAGE`, `k_off + k_size` sin desbordar y `<= a_mark` (**I2**), `k_fresh <= 1`; si `k_fresh`, todas sus páginas están en `'Z'` (**Z**); si `k_blocked.h_arena != 0`, el objeto es un `T_TCB` y la arena nombrada existe. Marca `start[página]=1`. Termina con `pos >= a_mark` (cobertura exacta, sin huecos ni solapes). Después, fuera del bucle por arena: toda página con `k_type != T_NONE` está en `start` (no hay cabeceras fuera de los objetos recorridos). El recorrido está acotado por `MEM_PAGES` pasos y rompe si no avanza.

*G_QUEUE:* cada entrada de `ks_sleep[id]` tiene `h_arena == id` (**I4**) y `h_epoch <= a_epoch`; cada handle de `ks_runq` nombra una arena existente con `h_epoch <= a_epoch`; por CPU, `ks_nmbox[c] <= MAX_MBOX` y cada arena en el buzón existe, está `A_DYING`, la CPU `c` está en `a_cpus` y todavía no está en `a_acks` (el buzón solo guarda avisos pendientes de `k_arena_kill`).

*G_CAP:* `ks_capfree <= MAX_CAPS` y `ks_nextcid >= 1`. Recorre la lista libre (acotada por `MAX_CAPS`): cada eslabón en rango, con `kc_id == 0`, sin ciclos (`seen`), termina en 0, y todo slot con `kc_id == 0` está en ella (ningún slot se fuga). Por cada capacidad viva: `CAP_IDX(kc_id) == i`; secuencia `kc_id >> CAP_BITS` en `[1, ks_nextcid)`; `kc_rights <= 7`; nombra una arena existente (**I3**: handle, no puntero); `h_off` alineado; `1 <= h_epoch <= a_epoch`; si la arena no es LIVE y su época no es `EPOCH_MAX`, `h_epoch < a_epoch` (**I5**); la arena no es FREE (cero fugas); si la arena es LIVE y la época coincide, el objeto existe en `ks_pobj` con `k_off == h_off`. Cadena de arena: la capacidad aparece en `ks_acap[arena]`, todos los eslabones son capacidades vivas de esa arena con `kc_aprev` correcto (doble enlace), y la cadena termina. Si `kc_parent != 0`: el padre es vivo (`k_cap` no NULL, "cdt sin huérfanos"), `kc_parent < kc_id`, derechos ⊆ derechos del padre, mismo handle exacto que el padre, y la capacidad está en la lista de hijos del padre. Su propia lista de hijos: cada hijo vivo nombra a esta capacidad como padre, `kc_prev` correcto, termina. Solo cuando `assume == 0` y el grupo es 0/4: si la arena no es LIVE, `k_lookup(kc_id) == NULL` (**I5** enunciado sobre la búsqueda). Por último, para cada arena, su cadena desde la cabeza (cubre cadenas que ninguna capacidad viva alcanza).
**Parámetros:** `assume` — distinto de 0: restringir; 0: afirmar.
**Devuelve:** nada.
**Estado que toca:** lee `kst` y `arena_tab`; escribe `cur_grp`, `start` y `seen`. Llama a `k_cap`/`k_lookup` (lecturas).
**Precondiciones e invariantes:** cuando se llama con `assume=1` el solver recibe el invariante completo; con `0`, `PART` filtra qué se afirma.
**Usa:** `REQ`, `REQG`, `add_ok`, `memset`, `k_cap`, `k_lookup` · **La usan:** `main`.
**Notas:** las ramas `if (x > MAX) break;` tras un `REQ` evitan indexar fuera de rango en el camino donde la propiedad ya falló. El "refuerzo" respecto a la especificación (contadores, disjunción, buzón solo para DYING) está documentado en el propio `REQ` de cada línea.

### `main`
`int main(void)`  ·  `cbmc_step.c:295`

**Qué hace:** punto de entrada de CBMC. Declara `aid` (u32), `a`, `b`, `n`, `r` (u64) no deterministas. Si `OP == 99`: `k_init(...)` con ncpu 1 ó 2 (`nondet_u32() % (MAX_CPU+1) ? 1 : 2`) y `wf(0)`: la base de la inducción. Si no: `__CPROVER_havoc_object(&kst)` y `(arena_tab)` (estado arbitrario), `wf(1)` (asume el invariante) y ejecuta una sola operación según `OP`, y `wf(0)`. Argumentos: `k_arena_create(n)`, `k_retype(aid, r, n)`, `k_derive(a, r)`, `k_revoke(a)`, `k_touch(a)`, `k_sleep_on(a, b)`, `k_wake_all(aid)`, `k_enter_kernel(r, aid)`, `k_schedule(&h)`, `k_arena_kill(aid)`, `k_ipi_handler(r)`, `k_arena_reap(aid)`, `k_delete(a)`.

Postcondiciones adicionales (no son invariantes de estado) solo si `PART` es 0 o `G_CAP`:
- `OP == 3` (revoke): para todo slot `i`, `a == 0` o el slot está libre o `kc_parent != a`: tras `k_revoke(a)` nada deriva de `a`. Como `wf` obliga a que cada padre esté vivo y sea más viejo que su hijo, si no queda ningún hijo directo no puede quedar descendiente.
- `OP == 12` (delete): antes captura `kc_parent`/`kc_id` de todos los slots, la víctima (`k_cap(a)`) y su padre. Después afirma: `k_cap(a) == NULL` ("delete removes the capability"); ninguna otra capacidad viva cambió de id; los hijos de la víctima pasan a tener como `kc_parent` al padre de la víctima (0 si era raíz); el resto conserva su padre.
**Parámetros:** ninguno.
**Devuelve:** 0.
**Estado que toca:** todo `kst`/`arena_tab` (por las operaciones) y los arreglos locales `before_parent`/`before_id` de `OP == 12`.
**Precondiciones e invariantes:** el resultado de CBMC es "VERIFICATION SUCCESSFUL" solo si ninguna aserción de `wf(0)` ni de postcondición ni ningún `panic` es alcanzable.
**Usa:** `wf`, `k_*` de `kern.c`, `__CPROVER_havoc_object` · **La usan:** CBMC; la lanza [[tools-run_cbmc_step.sh]].
**Notas / mutantes:** los defectos `MUT_*` viven en `kern.c`, no aquí. [[tools-check_cbmc.sh]] exige que `MUT_KILL_NO_EPOCH` (OP 9), `MUT_REAP_NO_ACK` (11), `MUT_RETYPE_NO_ZERO` (1), `MUT_REVOKE_SKIP` (3) y `MUT_REAP_KEEP_CAPS` (11) sean rechazados. `MUT_DELETE_ORPHANS` no lo ve este harness (necesita tres capacidades y el paso simbólico con `MAX_CAPS=4` no terminó en 25 minutos): lo cubre [[cbmc_delete.c]]. La línea final `(void)h; (void)b; ...` silencia variables no usadas según el `OP`.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
