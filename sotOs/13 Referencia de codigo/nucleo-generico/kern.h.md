---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/kern.h
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/kern.h

**Propósito del archivo:** declara el modelo de objetos «hosted» del núcleo (F2): objetos dentro de arenas, capacidades con árbol de derivación, colas de dormidos, cola de ejecución y buzones de shootdown por CPU. Cada operación refleja una a una `spec/arena_spec.py`; el fuzzer diferencial corre ambas y compara el estado. Sin asignación dinámica ni recursión: todas las tablas son de tamaño fijo. Las implementaciones están en [[kern.c]]; la capa de arenas en [[arena.h]]. Corre en anillo 0 y también en el host de pruebas (tests, CBMC).

## Estructuras y constantes
- `PAGE` (`4096ULL`): tamaño de página; todo objeto ocupa un múltiplo de `PAGE` y empieza en un offset múltiplo de `PAGE`.
- `MEM_PAGES` (64 por omisión, sobreescribible): páginas de memoria «untyped» totales del modelo; dimensiona `ks_pobj` y `ks_page`.
- `MAX_CAPS` (2048): capacidades vivas en todo el núcleo. Debe ser potencia de dos ≥ 2 (`_Static_assert`).
- `MAX_SLEEP` (256): sleepers por arena. `MAX_RUNQ` (1024): tamaño de la cola de ejecución. `MAX_MBOX` (256): entradas de buzón por CPU. `MAX_CPU` (8).
- `enum obj_type`: `T_NONE=0`, `T_FRAME=1`, `T_CNODE`, `T_TCB`, `T_ENDPOINT`, `T_PORTAL`, `T_NOTIFICATION`, `T_VSPACE`, `T_MAX` (centinela, no es un tipo válido).
- `struct handle` (I3: nombra por valor, nunca por puntero): `h_arena` (id de arena, 0 = ninguna), `h_off` (offset en bytes dentro del espacio untyped), `h_epoch` (época de la arena cuando se creó el handle).
- `struct kobj`: una entrada por página, describe el objeto que EMPIEZA en esa página. `k_type` (`T_NONE` = ningún objeto empieza ahí), `k_fresh` (1 = no escrito desde el retype; invariante Z), `k_off` (offset de inicio, bytes), `k_size` (bytes, múltiplo de `PAGE`), `k_blocked` (para un TCB: handle del endpoint en el que duerme; `h_arena==0` si no duerme).
- `CAP_BITS` = `__builtin_ctz(MAX_CAPS)` (11 con 2048). Un id de capacidad es `(seq << CAP_BITS) | índice`, con `seq >= 1`: el lookup es un acceso a arreglo y el id del siguiente ocupante de un slot liberado difiere, por lo que un id viejo nunca resuelve. 64 bits para que el contador no dé la vuelta.
- `struct kcap`: `kc_id` (0 = slot libre; entonces `kc_next` encadena la lista libre), `kc_h` (handle al objeto), `kc_rights` (máscara de 8 bits), `kc_parent` (id de la cap de la que deriva, 0 = ninguna), `kc_child` (primer hijo, codificado índice+1, 0 = ninguno), `kc_next`/`kc_prev` (hermanos; en un slot libre `kc_next` es la lista libre), `kc_anext`/`kc_aprev` (cadena de todas las caps hacia una arena).
- `struct kstate` (global `kst`): `ks_pobj[MEM_PAGES]` (objeto por página), `ks_sleep[ARENA_MAX][MAX_SLEEP]` y `ks_nsleep[ARENA_MAX]` (dormidos por arena), `ks_cap[MAX_CAPS]`, `ks_capfree` (cabeza de la lista libre, índice+1), `ks_acap[ARENA_MAX]` (cabeza de la cadena de caps por arena), `ks_nextcid` (caps creadas en total; parte `seq` del próximo id), `ks_narena` (arenas creadas; ids 1..`ks_narena`), `ks_nextfree` (marca de agua untyped, en páginas), `ks_page[MEM_PAGES]` (`'D'` sucia / `'Z'` limpia), `ks_mbox[MAX_CPU][MAX_MBOX]` y `ks_nmbox[MAX_CPU]` (buzones de shootdown: ids de arena), `ks_runq[MAX_RUNQ]` y `ks_nrunq`, `ks_ncpu`.

## Funciones

### `CAP_IDX`
`#define CAP_IDX(cid) ((unsigned)((cid) & (MAX_CAPS - 1)))`  ·  `kern.h:61`

**Qué hace:** extrae el índice de slot de un id de capacidad (los `CAP_BITS` bits bajos), usando que `MAX_CAPS` es potencia de dos.
**Parámetros:** `cid` — id de capacidad de 64 bits.
**Devuelve:** índice `0..MAX_CAPS-1` (`unsigned`). No valida que el slot esté ocupado.
**Estado que toca:** ninguno.
**La usan:** `k_cap` en [[kern.c]].
**Notas:** el índice no es el id completo: la parte alta (`seq`) es la que hace fallar a un id viejo.

### Declaraciones (sin cuerpo en este archivo)
Los prototipos `k_init`, `k_arena_create`, `k_retype`, `k_derive`, `k_revoke`, `k_delete`, `k_touch`, `k_sleep_on`, `k_wake_all`, `k_enter_kernel`, `k_schedule`, `k_arena_kill`, `k_ipi_handler`, `k_arena_reap`, `k_lookup`, `k_cap`, `k_obj_first` y `k_obj_next` están documentados con su cuerpo en [[kern.c]]. `extern struct kstate kst;` es el único estado global (definido en `kern.c:17`).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
