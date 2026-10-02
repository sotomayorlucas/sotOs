---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/cspace.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/cspace.h

**Propósito del archivo:** el CSpace de un hijo de sotOs. Fija la convención de slots que usan los hijos (orch, procd, ...) para encontrar sus capacidades por número, y ofrece `sot_cs_init` (slots 1..7) y `sot_cs_give` (el resto, en orden). Depende de [[include-sot-proc.h]]. Todo se hace con `SOT_OBJ_CNODE_COPY` desde el CNode propio al del hijo.

## Estructuras y constantes

Slots fijos en el CNode del hijo:
- `SOT_CS_NULL` = 0 — nunca válido.
- `SOT_CS_CNODE` = 1 — su propio CNode (derechos R|W|X|GRANT).
- `SOT_CS_FAULT_EP` = 2 — endpoint de faltas (solo W; vacío si no hay).
- `SOT_CS_VSPACE` = 3 — su VSpace (R|W|X).
- `SOT_CS_ASID` = 4 — pool de ASID: transitorio, solo si el padre pasa `asid_src`; si no, queda vacío.
- `SOT_CS_TCB` = 5 — su TCB (R|W|X).
- `SOT_CS_SC` = 6, `SOT_CS_REPLY` = 7 — reservados (contexto de scheduling y objeto reply: no se usan en este kernel; no se llenan).
- `SOT_CS_FIRST_FREE` = 8 — desde acá, lo que el padre le da, en orden.

## Funciones

### `sot_cs__copy`
`static inline int sot_cs__copy(sot_proc_t *p, uint64_t dst, uint64_t src, uint64_t rights, uint64_t badge)`  ·  `cspace.h:21`

**Qué hace:** arma un `struct sot_cnode_op` (`dst_cnode = p->cnode`, `dst_idx = dst`, `src_cnode = SOT_CNODE_SELF`, `src_idx = src`, `rights`, `badge`) y llama `SOT_OBJ_CNODE_COPY(&op)`.
**Parámetros:** `dst` — índice en el CNode del hijo · `src` — slot de NUESTRO CNode · `rights` — máscara · `badge` — o `SOT_KEEP_BADGE` para conservar el de la fuente.
**Devuelve:** 0, o -1 si el kernel devuelve `< 0`.
**Estado que toca:** el CNode del hijo.
**Usa:** `SOT_OBJ_CNODE_COPY` · **La usan:** `sot_cs_init`, `sot_cs_give`.

### `sot_cs_init`
`static inline int sot_cs_init(sot_proc_t *p, uint64_t cs_slots, uint64_t fault_src, uint64_t asid_src)`  ·  `cspace.h:38`

**Qué hace:** guarda `p->cs_slots = cs_slots` y copia, en orden: su CNode a `SOT_CS_CNODE` (R|W|X|GRANT); `fault_src` (si es no nulo) a `SOT_CS_FAULT_EP` con solo `SOT_W`; `asid_src` (si no nulo) a `SOT_CS_ASID` (R|W|X|GRANT); su VSpace a `SOT_CS_VSPACE` (R|W|X); su TCB a `SOT_CS_TCB` (R|W|X); todo con `SOT_KEEP_BADGE`. Al final `p->next_slot = SOT_CS_FIRST_FREE`.
**Parámetros:** `cs_slots` — slots que tiene el CNode del hijo · `fault_src` — slot nuestro con el endpoint de faltas, 0 = ninguno · `asid_src` — slot nuestro, 0 = ninguno (capacidad transitoria que orch necesita para armar espacios de guests; «se va con la capa de compat»).
**Devuelve:** 0 o -1 al primer fallo (el llamador debe destruir el proceso; lo copiado hasta ahí queda en su CNode).
**Estado que toca:** `p->cs_slots`, `p->next_slot` (solo en éxito), CNode del hijo.
**Precondiciones e invariantes:** `p->cnode/vspace/tcb` válidos.
**Usa:** `sot_cs__copy` · **La usa:** `sot_spawn_configure`.

### `sot_cs_give`
`static inline uint64_t sot_cs_give(sot_proc_t *p, uint64_t src, uint64_t rights, uint64_t badge)`  ·  `cspace.h:58`

**Qué hace:** toma `slot = p->next_slot`; si `slot >= p->cs_slots` o la copia falla, devuelve 0; si no, `p->next_slot = slot + 1` y devuelve `slot`.
**Parámetros:** `src` — slot nuestro · `rights` · `badge` (`SOT_KEEP_BADGE` = el de la fuente).
**Devuelve:** el slot en el CNode del hijo, o 0 en fallo (0 nunca es un resultado válido). En fallo `next_slot` no avanza.
**Estado que toca:** `p->next_slot`, CNode del hijo.
**Precondiciones e invariantes:** `sot_cs_init` ya corrió. Los slots entregados son consecutivos desde 8; el hijo los conoce por convención.
**Usa:** `sot_cs__copy` · **La usan:** `src/root/bootstrap.c:126`, `src/orch/spawn_native.c:94`, `root/root_main.c:1050` y `tests/host/libsot/{cspace,spawn}_test.c`; es el paso que va entre `sot_spawn_configure` y `sot_spawn_launch`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
