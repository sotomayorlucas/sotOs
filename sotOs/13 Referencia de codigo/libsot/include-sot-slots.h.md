---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/slots.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/slots.h

**Propósito del archivo:** asignador de slots de CNode para libsot. Lógica pura, sin syscalls: un rango «bump» más una lista libre LIFO guardada en un arreglo que aporta el llamador, así que corre antes de que exista un heap (root task) y se prueba en el host. Lo usan [[include-sot-mem.h]] y todo lo que construye sobre `sot_mem_t`.

## Estructuras y constantes

`sot_slots_t`:
- `first` — primer slot del rango.
- `next` — primer slot nunca entregado (el «bump»); invariante `first <= next <= end`.
- `end` — uno más allá del último slot del rango.
- `freelist` — arreglo de slots reciclados; memoria del llamador.
- `nfree` — cuántos hay en `freelist`; `cap` — capacidad de `freelist`.

## Funciones

### `sot_slots_init`
`static inline void sot_slots_init(sot_slots_t *s, uint64_t first, uint64_t end, uint64_t *freelist, size_t cap)`  ·  `slots.h:19`

**Qué hace:** deja el asignador con rango `[first, end)`, `next = first`, `nfree = 0`, y guarda `freelist`/`cap`. No toca el arreglo.
**Parámetros:** `s` — estructura a inicializar · `first`, `end` — rango de slots · `freelist` — almacenamiento de `cap` entradas (dueño: el llamador) · `cap` — capacidad.
**Devuelve:** nada.
**Estado que toca:** `*s`.
**Precondiciones e invariantes:** `first <= end` (no se verifica).
**Usa:** nada · **La usan:** código que arma un `sot_mem_t` (root, orch, tests host).

### `sot_slots_alloc`
`static inline int sot_slots_alloc(sot_slots_t *s, uint64_t *out)`  ·  `slots.h:31`

**Qué hace:** si la lista libre no está vacía, saca el último slot puesto (LIFO) y lo devuelve; si no, si `next < end` entrega `next` y lo incrementa; si no, falla.
**Parámetros:** `s` — asignador · `out` — recibe el slot (solo en éxito).
**Devuelve:** 0 en éxito; -1 si el rango y la lista libre están agotados.
**Estado que toca:** `s->nfree` o `s->next`; `*out`.
**Precondiciones e invariantes:** `s` inicializado. Los slots reciclados se prefieren a los nuevos.
**Usa:** nada · **La usan:** `sot_frame_new`, `sot_obj_new`, `sot_devframe_new`, `sot_proc_map_frames`, `sot_proc__obj`, `sot_peek_frame_r`, `sot_spawn_launch`.

### `sot_slots_free`
`static inline int sot_slots_free(sot_slots_t *s, uint64_t slot)`  ·  `slots.h:46`

**Qué hace:** devuelve `slot` a la lista libre. Rechaza (-1) un slot fuera del rango (`< first`), uno nunca entregado (`>= next`), `>= end`, o con la lista libre llena (`nfree >= cap`).
**Parámetros:** `s` — asignador · `slot` — slot a devolver.
**Devuelve:** 0 o -1 (casos arriba).
**Estado que toca:** `s->freelist[s->nfree++]`.
**Precondiciones e invariantes:** el llamador ya hizo `SOT_OBJ_DELETE` del contenido si correspondía. **No detecta doble liberación**: liberar dos veces el mismo slot lo deja dos veces en la lista (el comentario dice que lo garantiza el llamador y que el test de host fija el contrato).
**Usa:** nada · **La usan:** `sot_frame_drop` y los caminos de error de todas las funciones que reservan slots.
**Notas:** los llamadores ignoran el resultado con `(void)`; una lista libre llena filtra el slot en silencio.

### `sot_slots_live`
`static inline uint64_t sot_slots_live(const sot_slots_t *s)`  ·  `slots.h:55`

**Qué hace:** devuelve `(next - first) - nfree`: slots entregados y no devueltos.
**Parámetros:** `s` — asignador.
**Devuelve:** cantidad de slots vivos.
**Estado que toca:** ninguno (lee).
**Precondiciones e invariantes:** válido si no hubo dobles liberaciones (si las hubo, puede subdimensionar o dar un valor negativo envuelto).
**Usa:** nada · **La usan:** `root/root_main.c:934,943` (comprobar que no hay fuga de slots) y las pruebas de host `tests/host/libsot/*`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
