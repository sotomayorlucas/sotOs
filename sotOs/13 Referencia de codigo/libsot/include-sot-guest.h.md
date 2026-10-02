---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/guest.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/guest.h

**Propósito del archivo:** la memoria de un guest (una sotbox) de forma nativa, para los handlers de orch. Reemplaza el vka personalizado de `arena.c`, el `vspace_t` de libsotvspace y `sotutils_dup_and_map`/`sotutils_unmap_dup`. Se apoya en [[include-sot-space.h]], [[include-sot-mem.h]] y [[include-sot-elf.h]].
- `mem` — arena del guest: su untyped y un rango contiguo de slots del CNode de orch.
- `space` — qué está mapeado dónde.
- `recycle` — frames devueltos por munmap, puestos a cero y reentregados antes de tocar el untyped (el watermark del untyped nunca retrocede, así que el reuso es lo que acota a un guest que rota memoria).
- «Peek» = cómo orch lee o escribe la memoria de un guest: los frames del guest se mapean, mediante capacidades derivadas, en una ventana de trabajo (`scratch_va`) del espacio de orch mientras dura el acceso.

## Estructuras y constantes

- `SOT_FRAME_PTR(va)` — igual que en [[include-sot-load.h]] (`#ifndef`).
- `SOT_GUEST_RECYCLE` = 2048 — capacidad de la lista de reciclaje.
- `sot_guest_t`: `mem` (`sot_mem_t`), `own` (`sot_space_t`, el espacio propio del guest: su almacenamiento), `space` (puntero al espacio que usan sus operaciones de página: `&own`, o el de un padre cuando el espacio está prestado —vfork—), `recycle[2048]` + `nrecycle` (slots de frames reciclables, pila LIFO), `fresh` (frames retipados del untyped), `reused` (frames tomados de la lista de reciclaje).

## Funciones

### `SOT_FRAME_PTR`
`#define SOT_FRAME_PTR(va) ((uint8_t *)(uintptr_t)(va))`  ·  `guest.h:16`

**Qué hace:** convierte una dirección de la ventana de trabajo propia en `uint8_t *` (definida solo si no existe; los tests de host la sustituyen).
**Parámetros:** `va` — dirección en nuestro espacio.
**Devuelve:** puntero.
**Estado que toca:** ninguno.
**La usan:** `sot_guest_peek`, `sot_guest_unmap`, `sot_guest_write`, `sot_guest_read`.

### `sot_peek_frame_r`
`static inline int sot_peek_frame_r(sot_mem_t *m, uint64_t frame, uint64_t scratch_va, uint64_t *tmp, uint64_t rights)`  ·  `guest.h:34`

**Qué hace:** reserva un slot `t`; `SOT_OBJ_COPY(frame, t, rights, 0)` (derivada con esos derechos); `SOT_OBJ_MAP(t, scratch_va, rights, SOT_CNODE_SELF)`. Si algo falla deshace (libera el slot, o `sot_frame_drop` de la derivada) y devuelve -1.
**Parámetros:** `frame` — slot del frame (el original no se toca) · `scratch_va` — dirección libre de nuestro espacio · `tmp` — recibe el slot de la derivada · `rights` — derechos del mapeo.
**Devuelve:** 0 y `*tmp`; -1 sin dejar nada.
**Estado que toca:** `m->slots`, un mapeo temporal en `scratch_va`.
**Usa:** `sot_slots_alloc`, `SOT_OBJ_COPY`, `SOT_OBJ_MAP`, `sot_frame_drop` · **La usan:** `sot_peek_frame`.

### `sot_peek_frame`
`static inline int sot_peek_frame(sot_mem_t *m, uint64_t frame, uint64_t scratch_va, uint64_t *tmp)`  ·  `guest.h:53`

**Qué hace:** `sot_peek_frame_r` con `SOT_R|SOT_W`.
**Usa:** `sot_peek_frame_r` · **La usan:** `sot_guest_peek`, `sot_guest_unmap`, `sot_guest_write`, `sot_guest_read`.

### `sot_unpeek_frame`
`static inline void sot_unpeek_frame(sot_mem_t *m, uint64_t scratch_va, uint64_t tmp)`  ·  `guest.h:59`

**Qué hace:** `SOT_OBJ_UNMAP(scratch_va, SOT_CNODE_SELF)` y `sot_frame_drop(m, tmp)`.
**Parámetros:** los de la llamada que hizo el peek.
**Devuelve:** nada.
**Estado que toca:** la ventana y el slot temporal.
**Usa:** `SOT_OBJ_UNMAP`, `sot_frame_drop`.

### `sot_guest_peek`
`static inline int sot_guest_peek(sot_guest_t *g, uint64_t va, uint64_t len, uint64_t scratch_va, uint64_t *tmp, uint64_t *npages, uint8_t **ptr)`  ·  `guest.h:68`

**Qué hace:** mapea las páginas `[va, va+len)` del guest de forma consecutiva desde `scratch_va` en nuestro espacio. `first = va` alineada hacia abajo; `last = (va+len)` redondeado hacia arriba. Por cada página: busca el frame en `g->space` y lo mapea con `sot_peek_frame` en `scratch_va + n*4096`, `tmp[n]`. Si alguna no existe o falla, desmapea las ya hechas y devuelve -1. En éxito: `*npages = n`, `*ptr = scratch_va + (va - first)` (donde aparece `va`).
**Parámetros:** `tmp` — al menos `(len+4095)/4096 + 1` entradas, necesita `sot_guest_unpeek` · `scratch_va` — ventana libre con espacio para `npages` páginas (no se reserva en ninguna tabla).
**Devuelve:** 0 o -1.
**Estado que toca:** mapeos temporales y slots de `g->mem`.
**Precondiciones e invariantes:** todas las páginas del rango deben estar mapeadas en el guest. Con `len == 0` y `va` alineada no mapea nada.
**Usa:** `sot_space_find`, `sot_peek_frame`, `sot_unpeek_frame`, `SOT_FRAME_PTR` · **La usan:** ningún código de producción (`src/` usa `sot_peek_frame_r` y `sot_guest_write` directamente desde `src/lucas/gm.h`); solo `tests/host/libsot/guest_test.c`.

### `sot_guest_unpeek`
`static inline void sot_guest_unpeek(sot_guest_t *g, uint64_t scratch_va, const uint64_t *tmp, uint64_t npages)`  ·  `guest.h:87`

**Qué hace:** `sot_unpeek_frame` para cada una de las `npages` páginas (`scratch_va + i*4096`, `tmp[i]`).
**Devuelve:** nada.
**Usa:** `sot_unpeek_frame`.

### `sot_guest_page`
`static inline int sot_guest_page(sot_guest_t *g, uint64_t va, uint32_t rights)`  ·  `guest.h:97`

**Qué hace:** una página en cero en `va`: si `nrecycle > 0` toma el último frame reciclado y lo mapea con `sot_space_map_frame`; si el mapeo falla devuelve -1 sin sacarlo de la lista; si va bien, `nrecycle--` y `reused++`. Si no hay reciclados, `sot_space_new_page` desde el untyped y `fresh++`.
**Parámetros:** `va` — alineada · `rights`.
**Devuelve:** 0 o -1 («nada cambió»).
**Estado que toca:** `g->recycle`, `nrecycle`, `fresh`/`reused`, el espacio.
**Precondiciones e invariantes:** los frames de la lista están a cero (los deja así `sot_guest_unmap`).
**Usa:** `sot_space_map_frame`, `sot_space_new_page` · **La usan:** `sot_guest_pages`, `sot_guest_elf_load`.

### `sot_guest_unmap`
`static inline int sot_guest_unmap(sot_guest_t *g, uint64_t va, uint64_t scratch_va)`  ·  `guest.h:117`

**Qué hace:** `sot_space_unmap_page` (si no está mapeada, -1). Luego, si hay lugar en la lista de reciclaje: con `scratch_va == 0` supone la página intacta (`clean = 1`); si no, la mapea con `sot_peek_frame`, la rellena de ceros (4096 bytes), la desmapea y `clean = 1` (si el peek falla, `clean` queda 0). Si `clean`, el frame va a `recycle[nrecycle++]`; si no (lista llena o no se pudo poner a cero) `sot_frame_drop`: su memoria vuelve con la arena.
**Parámetros:** `scratch_va` — página libre de orch, o 0 si se sabe que la página nunca se escribió.
**Devuelve:** 0 o -1.
**Estado que toca:** espacio, `recycle`, slots de `g->mem`.
**Precondiciones e invariantes:** conserva «todo frame de `recycle` está en cero».
**Usa:** `sot_space_unmap_page`, `sot_peek_frame`, `sot_unpeek_frame`, `sot_frame_drop`, `SOT_FRAME_PTR` · **La usan:** `sot_guest_pages` (deshacer), `sot_guest_unmap_pages`, `sot_guest_elf_load`.

### `sot_guest_pages`
`static inline int sot_guest_pages(sot_guest_t *g, uint64_t va, uint64_t pages, uint32_t rights)`  ·  `guest.h:145`

**Qué hace:** `pages` páginas consecutivas desde `va` con `sot_guest_page`; si una falla, deshace las ya hechas con `sot_guest_unmap(..., 0)` (sin poner a cero: están intactas).
**Devuelve:** 0 o -1 (todo o nada).
**Usa:** `sot_guest_page`, `sot_guest_unmap`.

### `sot_guest_unmap_pages`
`static inline int sot_guest_unmap_pages(sot_guest_t *g, uint64_t va, uint64_t pages, uint64_t scratch_va)`  ·  `guest.h:160`

**Qué hace:** `sot_guest_unmap` para cada página; sigue aunque alguna falle.
**Devuelve:** 0 si todas se desmapearon; -1 si alguna no estaba mapeada (las demás sí se desmapean).
**Usa:** `sot_guest_unmap`.

### `sot_guest_write`
`static inline int sot_guest_write(sot_guest_t *g, uint64_t va, const void *buf, size_t len, uint64_t scratch_va)`  ·  `guest.h:175`

**Qué hace:** copia `len` bytes de `buf` (de orch) a `va` del guest, página por página: calcula `page`, `off`, `n = min(4096-off, len)`, busca el frame en `g->space`, lo mapea con `sot_peek_frame` en `scratch_va`, copia `n` bytes, desmapea y avanza.
**Parámetros:** `scratch_va` — una página libre de orch.
**Devuelve:** 0; -1 si falta una página en el guest o el peek falla (puede haber escrito páginas anteriores: no hace deshacer).
**Estado que toca:** el contenido de los frames del guest.
**Usa:** `sot_space_find`, `sot_peek_frame`, `sot_unpeek_frame`, `SOT_FRAME_PTR` · **La usan:** `sot_guest_elf_load`, handlers de orch.

### `sot_guest_read`
`static inline int sot_guest_read(sot_guest_t *g, uint64_t va, void *buf, size_t len, uint64_t scratch_va)`  ·  `guest.h:201`

**Qué hace:** igual que `sot_guest_write` pero en sentido contrario (bytes del guest a `buf`).
**Devuelve:** 0 o -1 (`buf` puede quedar parcialmente escrito).
**Estado que toca:** `buf`.
**Usa:** `sot_space_find`, `sot_peek_frame`, `sot_unpeek_frame`, `SOT_FRAME_PTR`.

### `sot_guest_elf_load`
`static inline int sot_guest_elf_load(sot_guest_t *g, const uint8_t *img, const struct sot_elf_plan *pl, uint64_t scratch_va)`  ·  `guest.h:228`

**Qué hace:** carga un ELF ya analizado en el guest. (1) Reserva el rango de cada segmento en `g->space->va` con sus derechos (`sot_vareserve_at_r`); si falla, `undo`. (2) Por segmento: `sot_guest_page` de cada página con `e->rights`; tras mapear todas, si `filesz != 0`, copia el contenido con `sot_guest_write(g, e->dst, img + e->off, e->filesz, scratch_va)`, y solo entonces hace `mapped++`: un segmento cuenta como hecho únicamente si quedó entero mapeado Y escrito. (3) Fallos: `undo_pages` desmapea las `k` páginas del segmento `mapped` (el que falló, mapeado hasta la página `k-1`, posiblemente escrito en parte) y luego todas las páginas de los segmentos anteriores, siempre con `sot_guest_unmap(..., scratch_va)` para que las páginas con bytes del ELF se pongan a cero antes de entrar en `recycle`; `undo` libera las reservas.
**Parámetros:** `pl` — salida de `sot_elf_parse*` · `scratch_va` — página libre de orch.
**Devuelve:** 0; -1 (todo o nada: se reservan los rangos primero).
**Estado que toca:** `g->space` (reservas y mapeos), `recycle`/contadores.
**Precondiciones e invariantes:** las páginas nacen en cero (reciclados o frescos), así que el BSS no necesita escribirse. Al volver con -1 las páginas que recibieron bytes del ELF vuelven a `recycle` puestas a cero (invariante de `recycle` preservada).
**Usa:** `sot_vareserve_at_r`, `sot_guest_page`, `sot_guest_write`, `sot_guest_unmap`, `sot_vareserve_free` · **La usan:** `src/lucas/gm.h:247` (`gm_elf_load`, llamada desde `src/lucas/elf_segments.c:47`) y `tests/host/libsot/guest_test.c`.
**Notas:** los dos defectos que tenía esta rutina están corregidos. Antes se contaba el segmento (`mapped++`) antes de escribirlo, de modo que si `sot_guest_write` fallaba `undo_pages` recorría `pl->seg[mapped]` (el SIGUIENTE segmento, o uno sin inicializar / fuera de `seg[]`); y los deshacer pasaban `scratch_va = 0` a `sot_guest_unmap`, que mete la página en `recycle` sin ponerla a cero, rompiendo la invariante «todo frame de `recycle` está en cero». Ahora, si `sot_guest_write` falla, `k == e->pages` y `mapped` sigue apuntando al segmento fallido, que se desmapea entero.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
