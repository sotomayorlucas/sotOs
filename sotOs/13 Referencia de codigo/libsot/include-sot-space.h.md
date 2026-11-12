---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/space.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/space.h

**Propósito del archivo:** un espacio de direcciones que gestionamos por cuenta de un guest. Registra página a página qué frame está mapeado dónde y con qué derechos, de modo que mmap/munmap/mprotect/fork del guest se puedan responder sin preguntar al kernel, y cada cambio es atómico (la llamada al kernel y el registro se mueven juntos, o ninguno). Almacenamiento del llamador (sin heap): una tabla hash de direccionamiento abierto con clave = número de página, más las reservas de rangos ([[include-sot-vareserve.h]]). Lo usa [[include-sot-guest.h]]; sobre [[include-sot-mem.h]].

## Estructuras y constantes

- `struct sot_pg` — entrada de página: `key` = `(va >> 12) + 1` (0 = vacía, `SOT_PG_DEAD` = borrada/tumba), `frame` = slot de la capacidad del frame en NUESTRO CNode, `rights` = `SOT_R|SOT_W|SOT_X`.
- `SOT_PG_DEAD` = `~0ULL` — marca de tumba.
- `sot_space_t` — `vs` (slot del VSpace, o `SOT_CNODE_SELF` para el espacio propio), `tab`/`cap` (tabla; `cap` potencia de 2), `n` (registros vivos), `dead` (tumbas), `va` (reservas de rangos).
- Invariante de carga: nunca se llena más de 3/4 con vivos+tumbas, para que las sondas terminen.

## Funciones

### `sot_space_init`
`static inline void sot_space_init(sot_space_t *s, uint64_t vs, struct sot_pg *tab, size_t cap, sot_va_range_t *vr, size_t vr_cap)`  ·  `space.h:27`

**Qué hace:** pone `key = 0` en las `cap` entradas de `tab`, guarda `vs`, `tab`, `cap`, `n = dead = 0` y `sot_vareserve_init(&s->va, vr, vr_cap)`.
**Parámetros:** `vs` — VSpace o `SOT_CNODE_SELF` · `tab` — arreglo de `cap` entradas · `cap` — potencia de 2 (no se verifica; la función hash usa `cap - 1` como máscara) · `vr`/`vr_cap` — almacenamiento de rangos.
**Devuelve:** nada.
**Estado que toca:** `*s`, `tab[]`.
**Usa:** `sot_vareserve_init` · **La usan:** creación de guests y tests de host.

### `sot_space__h`
`static inline size_t sot_space__h(const sot_space_t *s, uint64_t key)`  ·  `space.h:39`

**Qué hace:** hash de la clave: `((key * 0x9E3779B97F4A7C15) >> 20) & (cap - 1)`.
**Parámetros:** `key` — clave de página.
**Devuelve:** índice inicial de sondeo.
**Estado que toca:** ninguno.
**La usan:** `sot_space_find`, `sot_space__insert`.

### `sot_space_find`
`static inline struct sot_pg *sot_space_find(const sot_space_t *s, uint64_t va)`  ·  `space.h:45`

**Qué hace:** `key = (va >> 12) + 1`; sondeo lineal desde el hash, hasta `cap` pasos: una entrada con `key == 0` corta (no está); una con la clave buscada la devuelve; las tumbas se saltan.
**Parámetros:** `va` — cualquier dirección (se mira su página).
**Devuelve:** puntero a la entrada, o `NULL`.
**Estado que toca:** ninguno.
**Usa:** `sot_space__h` · **La usan:** `sot_space_map_frame`, `sot_space_unmap_page`, `sot_space_protect_page`, `sot_guest_peek`, `sot_guest_write`, `sot_guest_read`.
**Notas:** el puntero se invalida si la entrada se borra.

### `sot_space__insert`
`static inline int sot_space__insert(sot_space_t *s, uint64_t va, uint64_t frame, uint32_t rights)`  ·  `space.h:61`

**Qué hace:** rechaza si `(n + dead + 1) * 4 > cap * 3`. Sondea desde el hash: si encuentra la clave devuelve -1; recuerda la primera tumba; al llegar a una entrada vacía usa la tumba recordada (si había; `dead--`) o esa vacía, escribe `key/frame/rights` y `n++`.
**Parámetros:** `va`, `frame`, `rights`.
**Devuelve:** 0; -1 si ya estaba registrada la página, la tabla está al límite de carga o el sondeo da toda la vuelta.
**Estado que toca:** `tab[]`, `n`, `dead`.
**Usa:** `sot_space__h` · **La usa:** `sot_space_map_frame`.
**Notas:** las tumbas solo se recuperan al insertar una clave cuyo sondeo llegue a una vacía; `dead` nunca baja de otro modo. Con mucha rotación de páginas la tabla puede alcanzar el 3/4 con tumbas aunque `n` sea pequeño y las inserciones empiecen a fallar (no hay recompactación en este archivo).

### `sot_space__remove`
`static inline void sot_space__remove(sot_space_t *s, struct sot_pg *p)`  ·  `space.h:89`

**Qué hace:** marca la entrada como tumba (`key = SOT_PG_DEAD`), `n--`, `dead++`.
**Parámetros:** `p` — entrada viva obtenida de `sot_space_find`.
**Estado que toca:** `*p`, `n`, `dead`.
**La usa:** `sot_space_unmap_page`.

### `sot_space_map_frame`
`static inline int sot_space_map_frame(sot_space_t *s, uint64_t frame, uint64_t va, uint32_t rights)`  ·  `space.h:98`

**Qué hace:** rechaza (-1) si `va` no está alineada o ya hay registro para esa página, o si la tabla ya está al límite de carga. Llama `SOT_OBJ_MAP(frame, va, rights, s->vs)`; si falla, -1. Registra con `sot_space__insert`; si el insert fallara (no debería tras la comprobación previa) hace `SOT_OBJ_UNMAP` para mantener la consistencia y devuelve -1.
**Parámetros:** `frame` — slot de nuestro CNode · `va` — alineada · `rights`.
**Devuelve:** 0 o -1.
**Estado que toca:** mapeo en el VSpace, registro en `tab`.
**Precondiciones e invariantes:** no toca `s->va` (las reservas las gestiona el llamador, p. ej. `sot_guest_elf_load`). Todo o nada.
**Usa:** `sot_space_find`, `SOT_OBJ_MAP`, `sot_space__insert`, `SOT_OBJ_UNMAP` · **La usan:** `sot_space_new_page`, `sot_guest_page`.

### `sot_space_new_page`
`static inline int sot_space_new_page(sot_space_t *s, sot_mem_t *m, uint64_t va, uint32_t rights, uint64_t *frame_out)`  ·  `space.h:115`

**Qué hace:** `sot_frame_new(m, &f)` y `sot_space_map_frame(s, f, va, rights)`; si el mapeo falla, `sot_frame_drop(m, f)` y -1. En éxito entrega el slot en `*frame_out` si no es `NULL`.
**Parámetros:** `m` — fuente de frames · `frame_out` — opcional.
**Devuelve:** 0 o -1 (sin filtraciones). La página queda puesta a cero.
**Estado que toca:** `m->slots`, untyped, mapeo y registro.
**Usa:** `sot_frame_new`, `sot_space_map_frame`, `sot_frame_drop` · **La usa:** `sot_guest_page`.

### `sot_space_unmap_page`
`static inline int sot_space_unmap_page(sot_space_t *s, uint64_t va, uint64_t *frame_out)`  ·  `space.h:132`

**Qué hace:** busca la página; si no está, -1. Si está: `SOT_OBJ_UNMAP(va, s->vs)` (resultado ignorado), entrega `p->frame` en `*frame_out` (opcional) y borra el registro. El frame NO se elimina: el llamador lo recicla o lo borra.
**Devuelve:** 0 y `*frame_out`, o -1 si no estaba mapeada.
**Estado que toca:** mapeo y registro.
**Usa:** `sot_space_find`, `SOT_OBJ_UNMAP`, `sot_space__remove` · **La usa:** `sot_guest_unmap`.
**Notas:** el registro se borra aunque el UNMAP del kernel falle.

### `sot_space_protect_page`
`static inline int sot_space_protect_page(sot_space_t *s, uint64_t va, uint32_t rights)`  ·  `space.h:147`

**Qué hace:** cambia los derechos de una página mapeada (mprotect): si no está registrada, -1; si los derechos ya coinciden, 0 sin llamar al kernel; si no, `SOT_OBJ_MAP(p->frame, va, rights | SOT_MAP_REMAP, s->vs)` (el mismo frame mapeado de nuevo sobre sí mismo) y, si el kernel acepta, actualiza `p->rights`.
**Devuelve:** 0, o -1 (y nada cambia).
**Estado que toca:** mapeo en el VSpace y `p->rights`.
**Usa:** `sot_space_find`, `SOT_OBJ_MAP` · **La usan:** `src/lucas/gm.h:219,226` (mprotect/remapeo del guest) y `tests/host/libsot/space_test.c`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
