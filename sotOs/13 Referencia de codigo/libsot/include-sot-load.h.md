---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/load.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/load.h

**Propósito del archivo:** carga un plan ELF ([[include-sot-elf.h]]) en un proceso hijo ([[include-sot-proc.h]]). Por página: un frame nuevo y puesto a cero, mapeado en NUESTRO espacio en una dirección de trabajo (`scratch_va`) para copiar los bytes del archivo, desmapeado de ahí y luego mapeado en el hijo con los derechos del segmento mediante la MISMA capacidad (un frame está mapeado en un solo lugar a la vez; queda el del hijo). Todo o nada.

## Estructuras y constantes

- `SOT_FRAME_PTR(va)` — macro (ver función abajo); si no está definida: `((uint8_t *)(uintptr_t)(va))`. Los tests de host la redefinen para apuntar a un modelo de memoria.
- Los arreglos `frames` y `fva` (de `cap` entradas): `frames[i]` recibe el slot del frame i-ésimo y `fva[i]` su dirección en el hijo; el dueño los necesita para liberar al morir el hijo.

## Funciones

### `SOT_FRAME_PTR`
`#define SOT_FRAME_PTR(va) ((uint8_t *)(uintptr_t)(va))`  ·  `load.h:14`

**Qué hace:** convierte la dirección virtual propia `va` (donde se mapeó el frame de trabajo) en un puntero `uint8_t *`. Se define solo si no existe ya (`#ifndef`), para que los tests de host la sustituyan.
**Parámetros:** `va` — dirección en nuestro espacio.
**Devuelve:** puntero a bytes.
**Estado que toca:** ninguno.
**La usan:** `sot_elf_load`, `sot_spawn_launch`, y en [[include-sot-guest.h]] (que tiene su propia copia idéntica del `#ifndef`).

### `sot_load__undo`
`static inline void sot_load__undo(sot_mem_t *m, sot_proc_t *p, const struct sot_elf_plan *pl, unsigned reserved, const uint64_t *frames, uint64_t nframes, const uint64_t *fva)`  ·  `load.h:18`

**Qué hace:** para `i < nframes`: `SOT_OBJ_UNMAP(fva[i], p->vspace)` y `sot_frame_drop(frames[i])`; luego libera en `p->va` las reservas de los primeros `reserved` segmentos (`sot_vareserve_free(&p->va, pl->seg[s].va)`).
**Parámetros:** `reserved` — cuántos segmentos del plan llegaron a reservarse · `frames`/`fva`/`nframes` — lo cargado hasta el momento.
**Devuelve:** nada.
**Estado que toca:** espacio del hijo, `m->slots`, `p->va`.
**Usa:** `SOT_OBJ_UNMAP`, `sot_frame_drop`, `sot_vareserve_free` · **La usan:** `sot_elf_load` (fallo), `sot_elf_unload`.

### `sot_elf_load`
`static inline int sot_elf_load(sot_mem_t *m, sot_proc_t *p, const uint8_t *img, const struct sot_elf_plan *pl, uint64_t scratch_va, uint64_t *frames, uint64_t *fva, uint64_t cap, uint64_t *nframes)`  ·  `load.h:31`

**Qué hace:** pone `*nframes = 0`; suma las páginas de todos los segmentos y rechaza (-1) si `total > cap`. Reserva cada segmento en `p->va` (`sot_vareserve_at`), contando `reserved`. Luego, por cada página de cada segmento: `sot_frame_new` → `frames[n]`; `SOT_OBJ_MAP` en NUESTRO espacio en `scratch_va` con `SOT_R|SOT_W` (si falla, borra el frame y deshace); calcula los bytes del archivo que caen en la página (`lo = max(dst, page_va)`, `hi = min(dst+filesz, page_va+4096)`) y los copia de `img[off + (a - dst)]` a la página; `SOT_OBJ_UNMAP` del scratch; `SOT_OBJ_MAP` del mismo frame en `page_va` del hijo (`p->vspace`) con `g->rights` (si falla, borra el frame y deshace); registra `fva[n] = page_va; n++`. Éxito: `*nframes = n`.
**Parámetros:** `img` — imagen que produjo `pl` · `scratch_va` — dirección alineada y libre de nuestro espacio para preparar páginas · `frames`/`fva` — `cap` entradas cada uno · `nframes` — salida.
**Devuelve:** 0 (y `*nframes` = páginas cargadas); -1 sin filtraciones (el camino `fail` llama `sot_load__undo`).
**Estado que toca:** `p->va`, `m->slots`, mapeos del hijo, el untyped, ventana scratch temporal.
**Precondiciones e invariantes:** `pl` salió de `sot_elf_parse*` (garantiza `off+filesz <= len` y segmentos disjuntos). El BSS queda en cero porque los frames nacen puestos a cero. En fallo, nada del hijo queda mapeado ni reservado.
**Usa:** `sot_vareserve_at`, `sot_frame_new`, `SOT_OBJ_MAP/UNMAP`, `SOT_FRAME_PTR`, `sot_frame_drop`, `sot_load__undo` · **La usan:** `sot_spawn_configure`.
**Notas:** una falla de MAP en el hijo ocurre con el frame ya desmapeado del scratch; el borrado del frame es suficiente.

### `sot_elf_unload`
`static inline void sot_elf_unload(sot_mem_t *m, sot_proc_t *p, const struct sot_elf_plan *pl, const uint64_t *frames, const uint64_t *fva, uint64_t nframes)`  ·  `load.h:83`

**Qué hace:** `sot_load__undo` con `reserved = pl->nseg`: libera lo que dejó `sot_elf_load`.
**Parámetros:** los mismos arreglos que `sot_elf_load` y su `*nframes`.
**Devuelve:** nada.
**Precondiciones e invariantes:** el hijo debe estar muerto, o se le arrancan las páginas bajo los pies.
**Usa:** `sot_load__undo` · **La usan:** `sot_spawn_configure` (fallo) y `tests/host/libsot/load_test.c:117`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
