---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/vareserve.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/vareserve.h

**Propósito del archivo:** reservas de direcciones virtuales para libsot: una tabla ordenada de rangos `[start, end)` disjuntos, en almacenamiento del llamador (sin heap, sin syscalls). Es solo contabilidad en espacio de usuario; el kernel no se entera. La usan [[include-sot-mem.h]], [[include-sot-proc.h]], [[include-sot-space.h]], [[include-sot-load.h]], [[include-sot-guest.h]].

## Estructuras y constantes

- `SOT_VA_PAGE` = 4096 — tamaño de página; todo se alinea a esto.
- `sot_va_range_t` — `start`, `end` (rango semiabierto, bytes) y `rights` (lo que el reservador pretende mapear ahí: máscara `SOT_R/W/X`; 0 = no especificado).
- `sot_vareserve_t` — `r` (tabla ordenada por `start`, disjunta), `n` (rangos en uso), `cap` (capacidad), `cursor` (desde dónde empieza a buscar `sot_vareserve_bump`: justo después del último rango que entregó).

## Funciones

### `sot_vareserve_init`
`static inline void sot_vareserve_init(sot_vareserve_t *v, sot_va_range_t *storage, size_t cap)`  ·  `vareserve.h:20`

**Qué hace:** fija `v->r = storage`, `n = 0`, `cap`, `cursor = 0`.
**Parámetros:** `v` — tabla · `storage` — arreglo de `cap` rangos (dueño: llamador) · `cap` — capacidad.
**Devuelve:** nada.
**Estado que toca:** `*v`.
**Precondiciones e invariantes:** deja la tabla vacía. Nota: `cursor = 0` implica que el primer `sot_vareserve_bump` buscará desde la dirección 0 salvo que el llamador fije `v->cursor`.
**Usa:** nada · **La usan:** `sot_proc_create_sized`, `sot_space_init`, tests.

### `sot_vareserve_at_r`
`static inline int sot_vareserve_at_r(sot_vareserve_t *v, uint64_t va, uint64_t bytes, uint32_t rights)`  ·  `vareserve.h:30`

**Qué hace:** reserva `[va, va+bytes)`. Rechaza (-1) si `bytes == 0`, si `va` o `bytes` no están alineados a página, si `va+bytes` desborda (`end <= va`) o si la tabla está llena (`n >= cap`). Busca el primer índice `i` con `r[i].end > va`; si ese rango empieza antes de `end`, hay solapamiento (-1). Si no, desplaza hacia arriba las entradas `i..n-1` e inserta el nuevo rango manteniendo el orden.
**Parámetros:** `va` — inicio alineado · `bytes` — longitud (múltiplo de 4096) · `rights` — se guarda tal cual en el rango.
**Devuelve:** 0 o -1.
**Estado que toca:** `v->r[]`, `v->n` (no toca `cursor`).
**Precondiciones e invariantes:** conserva «ordenada y disjunta»; solo mira el rango siguiente porque la tabla ya es disjunta.
**Usa:** nada · **La usan:** `sot_vareserve_at`, `sot_guest_elf_load`.

### `sot_vareserve_at`
`static inline int sot_vareserve_at(sot_vareserve_t *v, uint64_t va, uint64_t bytes)`  ·  `vareserve.h:51`

**Qué hace:** `sot_vareserve_at_r` con `rights = 0`.
**Parámetros/Devuelve:** igual que `sot_vareserve_at_r`.
**Estado que toca:** igual.
**Usa:** `sot_vareserve_at_r` · **La usan:** `sot_map_new_in`, `sot_proc_map_frames`, `sot_elf_load`, `sot_vareserve_any`.

### `sot_vareserve_find`
`static inline const sot_va_range_t *sot_vareserve_find(const sot_vareserve_t *v, uint64_t va)`  ·  `vareserve.h:58`

**Qué hace:** recorre linealmente y devuelve el rango con `start <= va < end`.
**Parámetros:** `va` — cualquier dirección.
**Devuelve:** puntero al rango (dentro de la tabla; se invalida con la próxima inserción/borrado) o `NULL`.
**Estado que toca:** ninguno.
**Usa:** nada · **La usan:** `src/lucas/gm.h:68` (derechos reservados de una dirección del guest) y tests de host.

### `sot_vareserve_free`
`static inline int sot_vareserve_free(sot_vareserve_t *v, uint64_t va)`  ·  `vareserve.h:68`

**Qué hace:** busca el rango que **empieza exactamente** en `va` y lo quita desplazando las entradas siguientes; `n--`.
**Parámetros:** `va` — `start` del rango.
**Devuelve:** 0, o -1 si no hay rango con ese inicio (una dirección interior no sirve).
**Estado que toca:** `v->r[]`, `v->n`. No retrocede `cursor`.
**Usa:** nada · **La usan:** caminos de deshacer de `sot_map_new_in`, `sot_unmap_free_in`, `sot_proc_*`, `sot_load__undo`, `sot_guest_elf_load`.

### `sot_vareserve_any`
`static inline int sot_vareserve_any(sot_vareserve_t *v, uint64_t lo, uint64_t hi, uint64_t bytes, uint64_t *out)`  ·  `vareserve.h:83`

**Qué hace:** primer ajuste (first fit) en `[lo, hi)`. Alinea `lo` hacia arriba a página como candidato `cand`. Rechaza `bytes == 0` o no alineado. Para cada hueco (antes del rango `i`, o hasta `hi` tras el último; `gap_end` se recorta a `hi`): si `cand+bytes` no desborda y es `<= gap_end`, reserva `[cand, cand+bytes)` con `sot_vareserve_at` y devuelve `cand`; si no, y el rango `i` termina después de `cand`, mueve `cand` al fin de ese rango.
**Parámetros:** `lo`, `hi` — ventana de búsqueda · `bytes` — tamaño (múltiplo de 4096) · `out` — recibe la dirección.
**Devuelve:** 0 y `*out`; -1 si no hay hueco, argumentos inválidos o falla la reserva (tabla llena).
**Estado que toca:** inserta un rango (rights = 0) en `v`.
**Usa:** `sot_vareserve_at` · **La usan:** `sot_vareserve_bump`.
**Notas:** `hi` no se exige alineado; el rango reservado queda siempre `<= hi`.

### `sot_vareserve_bump`
`static inline int sot_vareserve_bump(sot_vareserve_t *v, uint64_t hi, uint64_t bytes, uint32_t rights, uint64_t *out)`  ·  `vareserve.h:109`

**Qué hace:** orden de asignación tipo mmap: `sot_vareserve_any(v, v->cursor, hi, bytes, &at)`; si tiene éxito busca el rango que empieza en `at`, le pone `rights`, avanza `cursor = at + bytes` y devuelve `at`.
**Parámetros:** `hi` — tope exclusivo · `bytes` · `rights` — se guarda en el rango · `out`.
**Devuelve:** 0 y `*out`, o -1.
**Estado que toca:** `v->r[]`, `v->n`, `v->cursor`.
**Precondiciones e invariantes:** los huecos por debajo del cursor no se reutilizan salvo que el llamador retroceda `cursor`.
**Usa:** `sot_vareserve_any` · **La usan:** `src/lucas/gm.h:257` (`gm_new_stack`: pila del guest con una página de guarda, `hi = 0x7ffffffff000`, cursor inicial fijado a 0x10000000) y `tests/host/libsot/vareserve_test.c`.
**Notas:** con `cursor` inicial 0 la primera reserva puede caer en la página 0 si el llamador no lo fija antes.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
