---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/kern.c
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/kern.c

**Propósito del archivo:** implementa el modelo «hosted» de capacidades y arenas que CBMC verifica: creación de arenas, retype de objetos, derivación y revocación de capacidades, dormidos/cola de ejecución, y el ciclo kill/ack/reap. Está fijado por `spec/arena_spec.py`; el fuzzer diferencial (`spec/difftest.py`) compara ambas. Usa [[arena.c]] para la parte de arenas (invariantes I1, I2, I5, I6). Todo es O(1) u O(tamaño del resultado): los ids llevan su índice, el árbol de derivación es una lista hijo/hermano, cada arena encadena sus caps y los objetos se hallan por número de página. Sin asignación ni recursión. Los llamadores sincronizan externamente (en el kernel real, BKL; el modelo es secuencial). Ver [[kern.h]] para las estructuras.

Mutantes (`#ifdef MUT_*`): defectos intencionales para comprobar que los tests los detectan: `MUT_RETYPE_NO_ZERO`, `MUT_REVOKE_SKIP`, `MUT_DELETE_ORPHANS`, `MUT_KILL_NO_EPOCH`, `MUT_REAP_NO_ACK`, `MUT_REAP_KEEP_CAPS`.

## Estructuras y constantes
Ver [[kern.h]] (`struct kcap`, `struct kobj`, `struct handle`, `struct kstate`). Convención de enlaces: `kc_child`, `kc_next`, `kc_prev`, `kc_anext`, `kc_aprev` y `ks_capfree`/`ks_acap` guardan «índice de slot + 1», con 0 = ninguno. `kc_parent` guarda un id completo, no un índice. Variable global definida acá: `struct kstate kst` (`kern.c:17`).

## Funciones

### `k_init`
`void k_init(unsigned ncpu)`  ·  `kern.c:20`

**Qué hace:** `KASSERT(ncpu >= 1 && ncpu <= MAX_CPU)`; pone en cero `kst` y `arena_tab`; llena `ks_page` con `'D'`; arma la lista libre de caps en orden de índice (`kc_next` del slot `i` = `i+2`, el último 0); `ks_capfree = 1`; `ks_nextcid = 1` (así ningún id es 0); `ks_ncpu = ncpu`.
**Parámetros:** `ncpu` — CPUs del modelo, 1..`MAX_CPU` (si no, panic por KASSERT).
**Devuelve:** nada.
**Estado que toca:** `kst` completo, `arena_tab` completo.
**Precondiciones e invariantes:** deja `ks_narena = 0` (los ids de arena valen 1..`ks_narena`), toda memoria sucia (Z no aplica hasta un retype).
**Usa:** `memset` · **La usan:** `test_harness.c`, `cbmc_step.c`, `cbmc_delete.c`, `arch/x86_64/smp_stress.c`.

### `k_cap`
`struct kcap *k_cap(uint64_t cid)`  ·  `kern.c:34`

**Qué hace:** devuelve el slot `&ks_cap[CAP_IDX(cid)]` si su `kc_id == cid`, si no `NULL`. `cid == 0` da `NULL`. No comprueba I5 (época/arena viva).
**Parámetros:** `cid` — id de capacidad.
**Devuelve:** puntero al slot vivo o `NULL`.
**Estado que toca:** ninguno (lectura de `ks_cap`).
**Notas:** un slot libre tiene `kc_id == 0`, que nunca iguala un `cid != 0`; un slot reutilizado tiene otra `seq`, por lo que ids viejos dan `NULL`.
**Usa:** `CAP_IDX` · **La usan:** casi todo `kern.c`, `arch/x86_64/objs.c`, tests.

### `obj_at`
`static struct kobj *obj_at(uint32_t aid, uint64_t off)`  ·  `kern.c:45`

**Qué hace:** si `off` es múltiplo de `PAGE` y `off/PAGE < MEM_PAGES`, toma `ks_pobj[off/PAGE]` y lo devuelve sólo si `k_type != T_NONE` y `k_off == off`; si no, `NULL`. El parámetro `aid` se ignora (`(void)aid`).
**Devuelve:** el `struct kobj` que empieza en esa página, o `NULL`.
**Estado que toca:** ninguno (lectura de `ks_pobj`).
**Usa:** — · **La usan:** `k_obj_first`, `k_obj_next`, `k_lookup`, `k_wake_all`.
**Notas:** no verifica que el offset pertenezca a la arena `aid`.

### `k_obj_first`
`struct kobj *k_obj_first(uint32_t aid)`  ·  `kern.c:57`

**Qué hace:** si `aid` es 0 o > `ks_narena`, `NULL`. Si `a_mark > a_base` devuelve `obj_at(aid, a_base)` (el primer objeto está en la base: retype es bump allocator), si no `NULL`.
**Parámetros:** `aid` — arena. **Devuelve:** primer objeto o `NULL` si no tiene.
**Estado que toca:** ninguno. **Invariantes:** se apoya en I2 (objetos contiguos y en orden dentro de `[a_base, a_mark)`).
**La usan:** `test_harness.c`, `arch/x86_64/objs.c`.

### `k_obj_next`
`struct kobj *k_obj_next(uint32_t aid, const struct kobj *o)`  ·  `kern.c:68`

**Qué hace:** `NULL` si `aid` inválido o `o == NULL`. Calcula `next = o->k_off + o->k_size` con `ck_add` (overflow → `NULL`); si `next >= a_mark` devuelve `NULL`; si no `obj_at(aid, next)`.
**Devuelve:** el objeto siguiente en la arena o `NULL` al llegar a la marca de agua.
**Estado que toca:** ninguno. **Usa:** `ck_add`, `obj_at`.
**La usan:** `test_harness.c`, `arch/x86_64/objs.c`.

### `cap_index`
`static unsigned cap_index(const struct kcap *c)`  ·  `kern.c:82`

**Qué hace:** índice de slot de `c` por resta de punteros respecto de `kst.ks_cap`.
**Devuelve:** `0..MAX_CAPS-1`. **Estado que toca:** ninguno. **La usan:** `cap_link`, `cap_free`, `k_delete`.

### `cap_alloc`
`static struct kcap *cap_alloc(void)`  ·  `kern.c:88`

**Qué hace:** si `ks_capfree == 0` devuelve `NULL`; si no saca el slot cabeza de la lista libre (`ks_capfree = c->kc_next`), pone `kc_next = 0` y lo devuelve. No asigna id (eso lo hace `cap_link`).
**Estado que toca:** `ks_capfree`, `kc_next` del slot.
**Notas:** `k_retype` y `k_derive` comprueban `ks_capfree != 0` antes de operar, así que no ven `NULL`.
**La usan:** `k_retype`, `k_derive`.

### `cap_link`
`static void cap_link(struct kcap *c, const struct handle *h, uint8_t rights, struct kcap *parent)`  ·  `kern.c:102`

**Qué hace:** asigna `kc_id = (ks_nextcid++ << CAP_BITS) | idx`; copia `h` y `rights`; `kc_child = 0`; antepone `c` a la cadena de la arena `h->h_arena` (`ks_acap[...]`, actualizando `kc_aprev` de la cabeza vieja); inicia `kc_parent/kc_prev/kc_next = 0`; si `parent != NULL`: `kc_parent = parent->kc_id`, antepone `c` a la lista de hijos de `parent` (ajusta `kc_prev` del antiguo primer hijo y `parent->kc_child`).
**Estado que toca:** `ks_nextcid`, `ks_acap[h_arena]`, campos del slot, `kc_aprev` de la antigua cabeza, `parent->kc_child` y `kc_prev` del antiguo primer hijo.
**Precondiciones:** `c` viene de `cap_alloc`; `h->h_arena` es un id válido. Garantiza que `c` esté en la cadena de su arena y (si tiene padre) en la lista de hijos.
**La usan:** `k_retype` (sin padre), `k_derive` (con padre).

### `cap_detach`
`static void cap_detach(struct kcap *c)`  ·  `kern.c:129`

**Qué hace:** si `kc_parent != 0`: busca el padre con `k_cap`; desengancha `c` de la lista de hermanos (si `kc_prev != 0` actualiza el `kc_next` del anterior, si no y el padre existe hace `p->kc_child = c->kc_next`; si `kc_next != 0` actualiza el `kc_prev` del siguiente). Luego siempre `kc_parent = 0`, `kc_prev = kc_next = 0`. No toca los hijos de `c` ni la cadena de la arena.
**Estado que toca:** hermanos y padre; campos de árbol de `c`.
**La usan:** `k_revoke`, `k_delete`.
**Notas:** si el padre ya no resuelve (`NULL`) y `c` era cabeza, no actualiza ningún `kc_child`.

### `cap_free`
`static void cap_free(struct kcap *c)`  ·  `kern.c:147`

**Qué hace:** saca `c` de la cadena de su arena (si `kc_aprev != 0` ajusta el `kc_anext` del anterior, si no `ks_acap[kc_h.h_arena] = kc_anext`; ajusta `kc_aprev` del siguiente), pone `kc_id = 0`, `kc_parent = kc_child = 0`, `kc_anext = kc_aprev = kc_prev = 0`, y empuja el slot a la lista libre (`kc_next = ks_capfree; ks_capfree = idx+1`).
**Precondiciones:** el llamador ya resolvió el árbol (no hay hijos ni hermanos que apunten). No limpia `kc_h` ni `kc_rights`.
**Estado que toca:** `ks_acap`, `ks_capfree`, slot y vecinos de cadena.
**La usan:** `k_revoke`, `k_delete`, `k_arena_reap`.

### `k_lookup`
`struct kobj *k_lookup(uint64_t cid)`  ·  `kern.c:166`

**Qué hace:** resuelve `cid` a su objeto aplicando I5: `k_cap(cid)` no `NULL`, arena en 1..`ks_narena`, `a_state == A_LIVE`, `kc_h.h_epoch == a_epoch`, y finalmente `obj_at(h_arena, h_off)`.
**Devuelve:** el `struct kobj` o `NULL` si falla cualquier condición.
**Estado que toca:** ninguno. **Invariantes:** I5 (cap válida ⇔ época igual y arena viva) más existencia del objeto.
**La usan:** `k_derive`, `k_touch`, `k_sleep_on`, `arch/x86_64/objs.c`, tests.

### `k_arena_create`
`int64_t k_arena_create(uint64_t npages)`  ·  `kern.c:180`

**Qué hace:** (1) `npages == 0` o `> MEM_PAGES` → -1; `ck_mul(npages, PAGE)` desborda → -1. (2) Recorre arenas 1..`ks_narena`: la primera con `a_state == A_FREE`, mismo tamaño (`a_end - a_base == size`) y `arena_reuse(a) == 0` se reutiliza: pone `ks_nsleep[id] = 0` y devuelve `id` (la memoria queda sucia; Z se restablece por retype; la época se conserva, I5). Una arena retirada (`EPOCH_MAX`) hace que `arena_reuse` dé -1 y se sigue buscando. (3) Si no hay reutilizable: -1 si `ks_narena + 1 >= ARENA_MAX` o `ks_nextfree + npages > MEM_PAGES`. (4) `base = ks_nextfree * PAGE`; `ck_add` o `arena_init` fallan → -1; si va bien: `ks_nextfree += npages`, `ks_nsleep` y `ks_acap` de la nueva arena a 0, devuelve `++ks_narena`.
**Parámetros:** `npages` — tamaño en páginas, 1..`MEM_PAGES`.
**Devuelve:** id de arena (≥1) o -1.
**Estado que toca:** `arena_tab`, `ks_narena`, `ks_nextfree`, `ks_nsleep`, `ks_acap`.
**Invariantes:** I1 (vía `arena_init`/`arena_reuse`); los ids máximos son `ARENA_MAX-1`.
**Usa:** `ck_mul`, `ck_add`, `arena_reuse`, `arena_init` · **La usan:** `test_harness.c`, `smp_stress.c`, `cbmc_step.c`, `cbmc_delete.c`, `arch/x86_64/objs.c` (`SOT_OBJ_ARENA`, `ut_retype`, `arena_reset`).
**Notas:** el chequeo de capacidad sólo aplica a arenas NUEVAS; reutilizar no consume memoria fresca. La reutilización no toca `ks_acap` (el reap la dejó vacía).

### `k_retype`
`int64_t k_retype(uint32_t aid, unsigned type, uint64_t npages)`  ·  `kern.c:209`

**Qué hace:** valida `aid` (1..`ks_narena`), `type` (`!= T_NONE` y `< T_MAX`), `npages != 0` → si no, -1. Exige arena `A_LIVE` y `ck_mul(npages, PAGE)` sin overflow. Exige `ks_nextcid < (INT64_MAX >> CAP_BITS) - 1` (el id cabe en `int64_t`) y `ks_capfree != 0`. Llama `arena_retype(a, size, PAGE, &off)`: si falla → -1. Marca `'Z'` las páginas `off/PAGE .. (off+size)/PAGE-1` (Z), rellena `ks_pobj[off/PAGE]` (`k_type`, `k_fresh = 1`, `k_off`, `k_size`, `k_blocked` en cero), crea el handle `{aid, off, a_epoch}`, toma un slot (`cap_alloc`) y lo enlaza sin padre con derechos 7 (`cap_link`).
**Parámetros:** `aid` — arena viva; `type` — `enum obj_type`; `npages` — tamaño del objeto.
**Devuelve:** id de la capacidad raíz nueva (≥ 1) o -1.
**Estado que toca:** `ks_page`, `ks_pobj`, `ks_nextcid`, lista libre, cadena de la arena, `a_mark`.
**Invariantes:** I1/I2 (por `arena_retype`: sin solapamiento, dentro de `[a_mark, a_end)`), Z (páginas limpias y `k_fresh=1`). Todos los chequeos de recursos van antes de `arena_retype`, así un fallo no consume marca de agua.
**Usa:** `ck_mul`, `arena_retype`, `cap_alloc`, `cap_link`, `memset` · **La usan:** `test_harness.c`, `smp_stress.c`, `cbmc_step.c`, `cbmc_delete.c`, `arch/x86_64/objs.c` (`do_retype`).
**Notas:** mutante `MUT_RETYPE_NO_ZERO` omite el `'Z'` (defecto intencional contra Z).

### `k_derive`
`int64_t k_derive(uint64_t cid, unsigned rights)`  ·  `kern.c:247`

**Qué hace:** devuelve -1 si `cid` no existe (`k_cap`), si no resuelve por I5 (`k_lookup == NULL`), si se agotan los ids (`ks_nextcid >= (INT64_MAX >> CAP_BITS) - 1`) o no hay slots (`ks_capfree == 0`). Si no: copia el handle del padre, calcula `r = (uint8_t)(kc_rights & rights)` (los derechos sólo pueden restringirse), toma un slot y lo enlaza como hijo del padre.
**Parámetros:** `cid` — capacidad padre; `rights` — máscara pedida (se intersecta).
**Devuelve:** id de la nueva cap o -1.
**Estado que toca:** `ks_nextcid`, lista libre, cadena de la arena, lista de hijos del padre.
**Invariantes:** la hija nunca tiene más derechos que la madre; comparte handle (misma arena/época).
**Usa:** `k_cap`, `k_lookup`, `cap_alloc`, `cap_link` · **La usan:** `test_harness.c`, `cbmc_step.c`, `cbmc_delete.c`, `arch/x86_64/objs.c`.

### `k_revoke`
`void k_revoke(uint64_t cid)`  ·  `kern.c:267`

**Qué hace:** si `cid` no existe, no hace nada (no exige I5: funciona sobre caps de arenas muertas). Borra todas las caps derivadas transitivamente de `cid`; `cid` queda. Recorrido post-orden sin pila: desde `n = c` desciende por `kc_child` hasta una hoja; si `n == c` termina; si no toma el padre (`KASSERT(parent != NULL)`), `cap_detach(n)`, `cap_free(n)` y sigue desde el padre. Acotado a `2 * MAX_CAPS + 2` pasos (como máximo dos visitas por cap borrada).
**Parámetros:** `cid` — raíz del subárbol a vaciar.
**Estado que toca:** árbol de derivación, cadenas de arena, lista libre.
**Invariantes:** al volver `c->kc_child == 0`; no quedan descendientes (I5/cdt: revocar alcanza todo derivado).
**Usa:** `k_cap`, `cap_detach`, `cap_free` · **La usan:** `test_harness.c`, `cbmc_step.c`, `cbmc_delete.c`, `arch/x86_64/objs.c`.
**Notas:** mutante `MUT_REVOKE_SKIP`: si el primer hijo tiene id impar lo saca de la lista de hijos conservando su `kc_parent`, así revoke no lo ve y queda huérfano vivo (defecto intencional).

### `k_delete`
`void k_delete(uint64_t cid)`  ·  `kern.c:304`

**Qué hace:** si `cid` no existe, nada. Toma `p = k_cap(c->kc_parent)`. Mientras `c` tenga hijos (máx. `MAX_CAPS` iteraciones): toma el primer hijo, `cap_detach(ch)` (lo saca de la lista de `c`, parent=0) y, si `p != NULL`, lo antepone a la lista de hijos de `p` con `kc_parent = p->kc_id`; si `p == NULL` el hijo queda raíz. Luego `cap_detach(c)` y `cap_free(c)`.
**Parámetros:** `cid` — la capacidad a borrar (UNA sola).
**Estado que toca:** árbol de derivación, cadena de arena, lista libre.
**Invariantes:** los hijos no se pierden: pasan al padre, así un `k_revoke` posterior de un ancestro aún los alcanza. El orden relativo de los hijos se invierte (se anteponen uno a uno).
**Usa:** `k_cap`, `cap_detach`, `cap_free`, `cap_index` · **La usan:** `test_harness.c`, `cbmc_step.c`, `cbmc_delete.c`, `arch/x86_64/objs.c`.
**Notas:** mutante `MUT_DELETE_ORPHANS` fuerza `p = NULL`: los hijos quedan raíces y un revoke del ancestro no los alcanza (defecto intencional).

### `k_touch`
`void k_touch(uint64_t cid)`  ·  `kern.c:332`

**Qué hace:** resuelve `cid` con `k_lookup`; si es `NULL` no hace nada. Si no: `k_fresh = 0` y marca `'D'` todas las páginas `k_off/PAGE .. (k_off+k_size)/PAGE-1` en `ks_page`. Modela una escritura al objeto.
**Estado que toca:** `ks_pobj[...].k_fresh`, `ks_page`. **Invariantes:** Z (sólo un objeto no fresco tiene páginas sucias).
**La usan:** `test_harness.c`, `cbmc_step.c`, `arch/x86_64/objs.c`.

### `k_sleep_on`
`void k_sleep_on(uint64_t thread_cid, uint64_t ep_cid)`  ·  `kern.c:344`

**Qué hace:** resuelve ambas caps con `k_lookup`; vuelve sin efecto si alguna es `NULL`, si el objeto del hilo no es `T_TCB` o el otro no es `T_ENDPOINT`, o si el hilo ya está bloqueado (`k_blocked.h_arena != 0`). `home` = arena del hilo (`tc->kc_h.h_arena`). Si `ks_nsleep[home] >= MAX_SLEEP`, vuelve sin efecto (y sin marcar bloqueado). Si no: `t->k_blocked = ec->kc_h` (handle del endpoint) y agrega el handle del hilo a `ks_sleep[home]`.
**Parámetros:** `thread_cid` — cap de un TCB; `ep_cid` — cap de un endpoint.
**Devuelve:** nada (los fallos son silenciosos).
**Estado que toca:** `k_blocked` del TCB, `ks_sleep[home]`, `ks_nsleep[home]`.
**Invariantes:** I4: el hilo se encola en SU PROPIA arena, nunca en la del endpoint (así ninguna lista cruza arenas). No comprueba derechos.
**La usan:** `test_harness.c`, `cbmc_step.c`.

### `k_wake_all`
`void k_wake_all(uint32_t aid)`  ·  `kern.c:361`

**Qué hace:** si `aid` es 0 o > `ks_narena`, nada. Recorre `ks_sleep[aid][0..ks_nsleep[aid])`; para cada handle: se salta si su arena es 0 o inválida; se salta («entrada vieja, nunca se reanuda») si esa arena no está `A_LIVE` o su `a_epoch != h_epoch`; se salta si `obj_at` da `NULL` o la cola de ejecución está llena (`ks_nrunq >= MAX_RUNQ`); si no, limpia `k_blocked` del objeto y agrega el handle al final de `ks_runq`. Al final `ks_nsleep[aid] = 0` (las entradas saltadas se pierden).
**Parámetros:** `aid` — arena cuya cola de dormidos se vacía.
**Estado que toca:** `ks_runq`, `ks_nrunq`, `k_blocked` de los TCB, `ks_nsleep[aid]`.
**Invariantes:** I4/I5: una entrada de una vida anterior no se reanuda.
**La usan:** `test_harness.c`, `cbmc_step.c`.

### `k_enter_kernel`
`void k_enter_kernel(unsigned cpu, uint32_t aid)`  ·  `kern.c:384`

**Qué hace:** si `aid` inválido o `cpu >= ks_ncpu`, nada; si no `arena_enter(&arena_tab[aid], cpu)`, que registra la CPU en `a_cpus` sólo si la arena está `A_LIVE`.
**Estado que toca:** `a_cpus` de la arena. **Invariantes:** `a_cpus` es el conjunto de CPUs que deberán dar ack antes de un reap (I6).
**Usa:** `arena_enter` · **La usan:** `smp_stress.c`, `test_harness.c`, `cbmc_step.c`, `arch/x86_64/objs.c`.

### `k_schedule`
`int k_schedule(struct handle *out)`  ·  `kern.c:392`

**Qué hace:** mientras haya entradas en `ks_runq`: saca la primera (`memmove` desplaza el resto, `ks_nrunq--`); si su arena existe, está `A_LIVE` y la época coincide, escribe el handle en `*out` y devuelve 1; si no la descarta. Si se agota la cola devuelve 0 sin tocar `*out`.
**Parámetros:** `out` — destino del handle elegido (propiedad del llamador).
**Devuelve:** 1 = hilo elegido, 0 = ninguno.
**Estado que toca:** `ks_runq`, `ks_nrunq`.
**Invariantes:** I5: nunca entrega un hilo de una arena muerta o de otra vida (el spec tiene el mutante `sched_no_epoch`).
**Usa:** `memmove` · **La usan:** `test_harness.c`, `cbmc_step.c`.

### `k_arena_kill`
`void k_arena_kill(uint32_t aid)`  ·  `kern.c:410`

**Qué hace:** si `aid` inválido o la arena no está `A_LIVE`, nada. Llama `arena_kill(a)` (sube la época, estado `A_DYING`, `a_acks = 0`). Luego, para cada CPU `c < ks_ncpu` cuyo bit esté en `a_cpus`, y si su buzón tiene lugar (`ks_nmbox[c] < MAX_MBOX`), publica `aid` en `ks_mbox[c]`. Nunca espera (I6).
**Estado que toca:** `arena_tab[aid]`, `ks_mbox`, `ks_nmbox`.
**Invariantes:** I5 (todas las caps de la arena mueren de golpe), I6 (kill no espera acks). Si un buzón está lleno la publicación se pierde en silencio; entonces esa CPU no dará ack y `k_arena_reap` seguirá devolviendo reintento (deducido del código, no probado en tests).
**Usa:** `arena_kill` · **La usan:** `test_harness.c`, `smp_stress.c`, `cbmc_step.c`, `arch/x86_64/objs.c` (`do_kill`).
**Notas:** mutante `MUT_KILL_NO_EPOCH` pone `A_DYING` y `a_acks = 0` sin subir la época (defecto contra I5: al reutilizar la arena revivirían las caps viejas).

### `k_ipi_handler`
`void k_ipi_handler(unsigned cpu)`  ·  `kern.c:429`

**Qué hace:** si `cpu >= ks_ncpu`, nada. Para cada arena id en el buzón de `cpu` llama `arena_ack(&arena_tab[id], cpu)`; luego `ks_nmbox[cpu] = 0`.
**Estado que toca:** `a_acks` de las arenas en el buzón, `ks_nmbox[cpu]`.
**Invariantes:** I6: no toma BKL ni reserva memoria; el ack es un OR atómico.
**Usa:** `arena_ack` · **La usan:** `test_harness.c`, `cbmc_step.c`, `arch/x86_64/objs.c`.

### `k_arena_reap`
`void k_arena_reap(uint32_t aid)`  ·  `kern.c:439`

**Qué hace:** si `aid` inválido o la arena no está `A_DYING`, nada. Guarda `first = a_base/PAGE` y `last = a_mark/PAGE` (antes del reap, que resetea la marca). Llama `arena_reap(a)`; si devuelve 0 (todos los acks): `ks_nsleep[aid] = 0`, pone a cero `ks_pobj[first..last-1]` y libera todas las caps de la cadena `ks_acap[aid]` (cada una con `kc_parent/kc_prev/kc_next/kc_child = 0` y `cap_free`; máx. `MAX_CAPS` iteraciones). Si devuelve -1 (faltan acks) no cambia nada: se reintenta luego.
**Parámetros:** `aid` — arena en estado `A_DYING`.
**Estado que toca:** `arena_tab[aid]` (estado, marca), `ks_nsleep`, `ks_pobj`, slots de caps y lista libre.
**Invariantes:** I6 (no hay reap sin todos los acks); las caps al arena muerta son inalcanzables (época movida) y se devuelven a la lista libre para que un bucle crear/matar no llene la tabla. Un árbol de derivación vive entero en una arena, así que no queda enlace colgando. No limpia `ks_page` (la memoria queda sucia; Z se restablece al retype).
**Usa:** `arena_reap`, `cap_free`, `memset` · **La usan:** `test_harness.c`, `smp_stress.c`, `cbmc_step.c`, `arch/x86_64/objs.c`.
**Notas:** `MUT_REAP_NO_ACK` fuerza `a_acks = a_cpus` antes del reap (defecto contra I6). `MUT_REAP_KEEP_CAPS` omite la liberación de caps (fuga detectada por el test de estrés SMP).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
