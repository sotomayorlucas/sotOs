---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/mem.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/mem.h

**Propósito del archivo:** frames y mapeos para libsot (anillo 3). Se apoya en [[include-sot-slots.h]], [[include-sot-vareserve.h]] y en dos familias de llamadas al kernel: `SOT_OBJ_RETYPE2` y `SOT_OBJ_MAP/UNMAP/DELETE`. `SOT_OBJ_FN` es la entrada al kernel (por defecto `sot_obj` de [[libsot-sot.h]]); los tests de host la reemplazan por un modelo para ejercitar los caminos de fallo sin kernel.

## Estructuras y constantes

- `SOT_OBJ_FN` — macro: si no está definida, se incluye `libsot/sot.h` y vale `sot_obj`. Firma esperada: `int64_t F(op, a, b, c, d)`; negativo = error.
- `sot_mem_t`:
  - `slots` (`sot_slots_t`) — slots libres de **nuestro propio** CNode.
  - `va` (`sot_vareserve_t`) — rangos de direcciones entregados. Describe **un** espacio de direcciones: hay que tener un `sot_mem_t` por espacio destino (ver `sot_map_new_in`).
  - `ut` — slot del untyped (o arena) del que se fabrican los frames/objetos.

## Funciones

### `sot_frame_new`
`static inline int sot_frame_new(sot_mem_t *m, uint64_t *slot)`  ·  `mem.h:24`

**Qué hace:** reserva un slot de `m->slots`, arma un `struct sot_retype` (`src = m->ut`, `type = SOT_T_FRAME`, `pages = 1`, `dst_cnode = SOT_CNODE_SELF`, `dst_idx = slot`) y llama `SOT_OBJ_RETYPE2`. Si el kernel devuelve `< 0`, devuelve el slot al asignador.
**Parámetros:** `m` · `slot` — recibe el slot del frame (solo en éxito).
**Devuelve:** 0 y `*slot`; -1 si no hay slots o el retype falla («nada se filtra»).
**Estado que toca:** `m->slots`; el kernel crea un frame puesto a cero (una página) en el CNode propio.
**Precondiciones e invariantes:** `m->ut` válido y con presupuesto.
**Usa:** `sot_slots_alloc`, `sot_slots_free`, `SOT_OBJ_RETYPE2` · **La usan:** `sot_map_new_in`, `sot_elf_load`, `sot_space_new_page`.

### `sot_frame_drop`
`static inline void sot_frame_drop(sot_mem_t *m, uint64_t slot)`  ·  `mem.h:46`

**Qué hace:** `SOT_OBJ_DELETE` del slot (resultado ignorado) y luego `sot_slots_free`.
**Parámetros:** `slot` — slot de nuestro CNode con la capacidad.
**Devuelve:** nada.
**Estado que toca:** el slot del CNode; `m->slots`.
**Precondiciones e invariantes:** si el frame sigue mapeado, el llamador debe haberlo desmapeado antes (esta función solo borra la capacidad). Sirve también para capacidades derivadas (`COPY`) y para cualquier objeto (se usa en `sot_proc_destroy` con tcb/vspace/cnode).
**Usa:** `SOT_OBJ_DELETE`, `sot_slots_free` · **La usan:** casi todas las rutinas de deshacer de libsot.

### `sot_map_new_in`
`static inline int sot_map_new_in(sot_mem_t *m, uint64_t vs, uint64_t va, uint64_t pages, uint64_t rights, uint64_t *slots_out)`  ·  `mem.h:56`

**Qué hace:** `pages` páginas nuevas en `va` del espacio `vs`, todo o nada. Rechaza `pages == 0` o si `sot_vareserve_at(&m->va, va, pages*4096)` falla. Por cada página: `sot_frame_new` en `slots_out[i]` y `SOT_OBJ_MAP(frame, va + i*4096, rights, vs)`. Ante cualquier fallo (en `frame_new`, o en el MAP —en cuyo caso borra primero ese frame—), el camino `undo` recorre hacia atrás las páginas ya hechas: `SOT_OBJ_UNMAP(va+i*4096, vs)` y `sot_frame_drop`; al final libera la reserva de `va`.
**Parámetros:** `vs` — slot de VSpace, o `SOT_CNODE_SELF` (espacio propio) · `va` — alineado a página (lo valida `sot_vareserve_at`) · `rights` — `SOT_R/W/X` · `slots_out` — arreglo de al menos `pages` entradas, recibe los slots de los frames.
**Devuelve:** 0 o -1.
**Estado que toca:** `m->va`, `m->slots`, el espacio destino (mapeos), el untyped.
**Precondiciones e invariantes:** `m->va` debe describir el espacio `vs` (un `sot_mem_t` por espacio). Los frames quedan dueños de `slots_out`.
**Usa:** `sot_vareserve_at`, `sot_frame_new`, `SOT_OBJ_MAP`, `SOT_OBJ_UNMAP`, `sot_frame_drop`, `sot_vareserve_free` · **La usan:** `sot_map_new`, `sot_proc_map_new`.

### `sot_map_new`
`static inline int sot_map_new(sot_mem_t *m, uint64_t va, uint64_t pages, uint64_t rights, uint64_t *slots_out)`  ·  `mem.h:81`

**Qué hace:** `sot_map_new_in` con `vs = SOT_CNODE_SELF` (el espacio propio).
**Parámetros/Devuelve:** como `sot_map_new_in`.
**Usa:** `sot_map_new_in` · **La usan:** código de usuario que mapea memoria propia.

### `sot_unmap_free_in`
`static inline void sot_unmap_free_in(sot_mem_t *m, uint64_t vs, uint64_t va, uint64_t pages, const uint64_t *slots)`  ·  `mem.h:88`

**Qué hace:** deshace un `sot_map_new_in` exitoso: por cada página `SOT_OBJ_UNMAP(va+i*4096, vs)` y `sot_frame_drop(slots[i])`; luego `sot_vareserve_free(&m->va, va)`.
**Parámetros:** los mismos que se usaron al mapear; `slots` — el arreglo devuelto en `slots_out`.
**Devuelve:** nada (los resultados del kernel se ignoran).
**Estado que toca:** espacio `vs`, `m->slots`, `m->va`.
**Usa:** `SOT_OBJ_UNMAP`, `sot_frame_drop`, `sot_vareserve_free` · **La usan:** `sot_unmap_free`.

### `sot_unmap_free`
`static inline void sot_unmap_free(sot_mem_t *m, uint64_t va, uint64_t pages, const uint64_t *slots)`  ·  `mem.h:98`

**Qué hace:** `sot_unmap_free_in` con `SOT_CNODE_SELF`.
**Usa:** `sot_unmap_free_in`.

### `sot_devframe_new`
`static inline int sot_devframe_new(sot_mem_t *m, uint64_t devmem, uint64_t paddr, uint64_t *slot)`  ·  `mem.h:106`

**Qué hace:** reserva un slot y llama `SOT_OBJ_DEVFRAME(devmem, paddr, 1, slot)`: un frame de memoria de dispositivo de una página. Si el kernel falla (`< 0`) devuelve el slot.
**Parámetros:** `devmem` — slot de la capacidad DevMem (p. ej. `SOT_ROOT_DEVMEM_SLOT`) · `paddr` — dirección física alineada a página, que no sea RAM · `slot` — salida.
**Devuelve:** 0 y `*slot`, o -1 («nada se filtra»).
**Estado que toca:** `m->slots`; el CNode propio.
**Precondiciones e invariantes:** luego se mapea con `SOT_OBJ_MAP` como cualquier frame.
**Usa:** `sot_slots_alloc`, `SOT_OBJ_DEVFRAME`, `sot_slots_free`.

### `sot_obj_new`
`static inline int sot_obj_new(sot_mem_t *m, uint64_t type, uint64_t pages, uint64_t *slot)`  ·  `mem.h:122`

**Qué hace:** igual que `sot_frame_new` pero con tipo y tamaño arbitrarios: `SOT_OBJ_RETYPE2` con `src = m->ut`, `type`, `pages`, destino un slot nuevo del CNode propio.
**Parámetros:** `type` — `SOT_T_*` · `pages` — tamaño del objeto en páginas.
**Devuelve:** 0 y `*slot`, o -1 (con el slot devuelto al asignador).
**Estado que toca:** `m->slots`, el presupuesto del untyped.
**Usa:** `sot_slots_alloc`, `SOT_OBJ_RETYPE2`, `sot_slots_free`.
**Notas:** `sot_proc__obj` de [[include-sot-proc.h]] es una copia idéntica.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
