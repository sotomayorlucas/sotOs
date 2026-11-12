---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/proc.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/proc.h

**Propósito del archivo:** un proceso hijo tal como lo ve libsot (anillo 3, lado del padre). Agrupa sus capacidades (VSpace, CNode, TCB, endpoint de faltas), crea sus objetos de kernel, comparte memoria con él con derechos más estrechos y lo arranca. Sobre [[include-sot-mem.h]]; lo extienden [[include-sot-cspace.h]], [[include-sot-load.h]] y [[include-sot-spawn.h]].

## Estructuras y constantes

`sot_proc_t` (todos los slots «nuestros» lo son en el CNode del padre salvo que se indique):
- `vspace`, `cnode`, `tcb` — slots (en NUESTRO CNode) de las capacidades del hijo.
- `fault_ep` — slot del endpoint donde llegan sus faltas (campo muerto: ni este archivo ni ningún otro de `sotkernel/`, `src/` ni `tests/host/libsot/` lo lee ni lo escribe; `sot_spawn_configure` usa `fault_src`).
- `next_slot` — próximo slot libre del CNode del HIJO (lo avanza `sot_cs_give`).
- `cs_slots` — cuántos slots tiene el CNode del hijo.
- `entry`, `ipcbuf_va`, `stack_top`, `stack_pages` — los llena `sot_spawn_configure`.
- `img`, `img_len` — imagen ELF de la que se cargó (de ahí se copian los program headers al lanzar).
- `fault_src` — slot NUESTRO del endpoint de faltas (0 = ninguno).
- `win[2]` — slots nuestros de los dos frames superiores de la pila, donde `launch` escribe argv/env/auxv.
- `va` (`sot_vareserve_t`) — rangos entregados en el espacio del HIJO.

## Funciones

### `sot_proc_map_frames`
`static inline int sot_proc_map_frames(sot_mem_t *m, sot_proc_t *p, uint64_t va, const uint64_t *frames, uint64_t n, uint64_t rights, uint64_t *out)`  ·  `proc.h:28`

**Qué hace:** mapea `n` frames que ya poseemos en `va..` del hijo, cada uno mediante una capacidad derivada con solo `rights`. Reserva `[va, va+n*4096)` en `p->va` (falla si `n == 0` o la reserva falla). Por cada frame: slot nuevo de `m->slots` en `out[i]`; `SOT_OBJ_COPY(frames[i], out[i], rights, 0)`; `SOT_OBJ_MAP(out[i], va+i*4096, rights, p->vspace)`. Fallo de COPY: libera el slot; fallo de MAP: `sot_frame_drop` de la derivada. Deshacer: recorre los anteriores con UNMAP y `sot_frame_drop`, y libera la reserva en `p->va`.
**Parámetros:** `frames[i]` — slots de nuestro CNode · `rights` — `SOT_R/W/X` (también se aplica al COPY, así que estrecha la capacidad derivada) · `out` — `n` entradas, recibe las derivadas.
**Devuelve:** 0 o -1 (todo o nada).
**Estado que toca:** `p->va`, `m->slots`, mapeos en el espacio del hijo. Nuestras capacidades originales no cambian: el mismo frame puede compartirse con varios hijos y conservarse.
**Precondiciones e invariantes:** `out` conserva la información que necesita `sot_proc_unmap_frames`.
**Usa:** `sot_vareserve_at`, `sot_slots_alloc`, `SOT_OBJ_COPY`, `SOT_OBJ_MAP`, `sot_frame_drop`, `sot_vareserve_free` · **La usan:** `src/root/procd_shm_map.c:56,63` y `src/root/bytepipe_shm_map.c:54` (root comparte memoria con procd/orch/bytepipe, anillos de solo lectura) y la prueba de host `tests/host/libsot/proc_test.c:69`.

### `sot_proc_unmap_frames`
`static inline void sot_proc_unmap_frames(sot_mem_t *m, sot_proc_t *p, uint64_t va, uint64_t n, const uint64_t *out)`  ·  `proc.h:57`

**Qué hace:** para cada `i`: `SOT_OBJ_UNMAP(va+i*4096, p->vspace)` y `sot_frame_drop(out[i])`; luego `sot_vareserve_free(&p->va, va)` (la reserva está en la tabla del HIJO, no en la nuestra).
**Parámetros:** como `sot_proc_map_frames`; `out` — las derivadas devueltas.
**Devuelve:** nada.
**Estado que toca:** `p->va`, `m->slots`, el espacio del hijo.
**Usa:** `SOT_OBJ_UNMAP`, `sot_frame_drop`, `sot_vareserve_free` · **La usan:** `sot_spawn_configure` (rutas de error), código de usuario.
**Notas:** en `sot_spawn_configure` se usa también sobre frames propios del hijo (no derivados): ahí `sot_frame_drop` los borra de verdad.

### `sot_proc__zero`
`static inline void sot_proc__zero(sot_proc_t *p)`  ·  `proc.h:68`

**Qué hace:** pone a cero byte a byte los `sizeof(*p)` bytes de `*p` (incluida `p->va`, es decir, el puntero a su almacenamiento).
**Parámetros:** `p`.
**Devuelve:** nada.
**Estado que toca:** `*p`.
**Usa:** nada · **La usa:** `sot_proc_create_sized`.

### `sot_proc__obj`
`static inline int sot_proc__obj(sot_mem_t *m, uint64_t type, uint64_t pages, uint64_t *slot)`  ·  `proc.h:79`

**Qué hace:** reserva un slot y hace `SOT_OBJ_RETYPE2` de un objeto `type` de `pages` páginas desde `m->ut` al CNode propio; ante error de kernel libera el slot.
**Parámetros:** `type` — `SOT_T_CNODE/VSPACE/TCB` · `pages` · `slot` — salida.
**Devuelve:** 0 y `*slot`, o -1.
**Estado que toca:** `m->slots`, presupuesto del untyped.
**Usa:** `sot_slots_alloc`, `SOT_OBJ_RETYPE2` · **La usa:** `sot_proc_create_sized`.
**Notas:** duplica `sot_obj_new` de [[include-sot-mem.h]].

### `sot_proc_destroy`
`static inline void sot_proc_destroy(sot_mem_t *m, sot_proc_t *p)`  ·  `proc.h:100`

**Qué hace:** si `p->tcb`, `p->vspace`, `p->cnode` son no nulos, les hace `sot_frame_drop` (en ese orden); los pone a 0 y `p->va.n = 0`. Los demás campos (`entry`, `fault_src`, etc.) no se tocan.
**Parámetros:** `p`.
**Devuelve:** nada.
**Estado que toca:** `m->slots`, capacidades del hijo, `p->va.n`.
**Precondiciones e invariantes:** no desmapea ni borra los frames cargados en el hijo (de eso se ocupan `sot_elf_unload` y compañía); tolera un `p` parcialmente creado (campos a 0).
**Usa:** `sot_frame_drop` · **La usan:** `sot_proc_create_sized` (fallo), `sot_spawn_configure` (fallo), dueños de procesos.

### `sot_proc_create_sized`
`static inline int sot_proc_create_sized(sot_mem_t *m, sot_proc_t *p, uint64_t cnode_pages, uint64_t vs_pages, sot_va_range_t *va_storage, size_t va_cap)`  ·  `proc.h:113`

**Qué hace:** `sot_proc__zero(p)`, `sot_vareserve_init(&p->va, va_storage, va_cap)`, y crea en orden un CNode (`cnode_pages`), un VSpace (`vs_pages`, pool de tablas) y un TCB (1 página). Si algo falla llama `sot_proc_destroy` y devuelve -1.
**Parámetros:** `cnode_pages` — páginas del CNode (un CNode de N slots son `(N*32+4095)/4096`) · `vs_pages` — páginas del pool de tablas (el kernel espera 512 para hijos de sotOs) · `va_storage`/`va_cap` — tabla de rangos del hijo.
**Devuelve:** 0 o -1 (nada filtrado).
**Estado que toca:** `*p`, `m->slots`, presupuesto del untyped.
**Usa:** `sot_proc__zero`, `sot_vareserve_init`, `sot_proc__obj`, `sot_proc_destroy` · **La usan:** `sot_proc_create`, `sot_spawn_configure`.

### `sot_proc_create`
`static inline int sot_proc_create(sot_mem_t *m, sot_proc_t *p, uint64_t vs_pages, sot_va_range_t *va_storage, size_t va_cap)`  ·  `proc.h:130`

**Qué hace:** `sot_proc_create_sized` con `cnode_pages = 1`.
**Usa:** `sot_proc_create_sized`.

### `sot_proc_start2`
`static inline int sot_proc_start2(sot_proc_t *p, uint64_t entry, uint64_t sp, uint64_t prio, uint64_t fault, uint64_t ipcbuf, int resume)`  ·  `proc.h:137`

**Qué hace:** arma un `struct sot_tcb_cfg` con `mask = SOT_CFG_ALL` (31: espacio, prioridad, contexto, IPC buffer, TLS), `cnode = p->cnode`, `vspace = p->vspace`, `fault`, `prio`, `flags = 0`, `entry`, `sp`, `arg = 0`, `ipcbuf`, `tls = 0` y llama `SOT_OBJ_TCB_CONFIGURE(p->tcb, &cfg)`. Si `resume` es no nulo, `SOT_OBJ_TCB_RESUME(p->tcb)`.
**Parámetros:** `entry` — rip inicial · `sp` — rsp inicial · `prio` — 1..20 · `fault` — slot **en el CNode del hijo** (por índice) del endpoint de faltas, 0 = ninguno · `ipcbuf` — va del IPC buffer en el hijo (0 = ninguno) · `resume` — arrancar o solo configurar.
**Devuelve:** 0; -1 si falla el configure o el resume.
**Estado que toca:** el TCB del hijo (y arranca el hilo).
**Precondiciones e invariantes:** `p->cnode/vspace/tcb` válidos; `rdi` inicial = 0 (`arg`); sin `SOT_TCB_SOTFAULT`/`INTERCEPT` (flags 0).
**Usa:** `SOT_OBJ_TCB_CONFIGURE`, `SOT_OBJ_TCB_RESUME` · **La usan:** `sot_proc_start`, `sot_spawn_launch`.

### `sot_proc_start`
`static inline int sot_proc_start(sot_proc_t *p, uint64_t entry, uint64_t sp, uint64_t prio, uint64_t fault)`  ·  `proc.h:160`

**Qué hace:** `sot_proc_start2(..., ipcbuf = 0, resume = 1)`.
**Usa:** `sot_proc_start2`.

### `sot_proc_map_new`
`static inline int sot_proc_map_new(sot_mem_t *m, sot_proc_t *p, uint64_t va, uint64_t pages, uint64_t rights, uint64_t *slots_out)`  ·  `proc.h:167`

**Qué hace:** páginas nuevas en el espacio del hijo (pila, heap): guarda `m->va` en `own`, pone `m->va = p->va`, llama `sot_map_new_in(m, p->vspace, ...)`, copia de vuelta `p->va = m->va` y restaura `m->va = own`.
**Parámetros:** como `sot_map_new_in`.
**Devuelve:** 0 o -1 (el resultado de `sot_map_new_in`).
**Estado que toca:** `p->va`, `m->slots`, el untyped; `m->va` queda como estaba.
**Precondiciones e invariantes:** copia estructuras por valor, comparten el arreglo de rangos subyacente; no es reentrante respecto de `m->va`.
**Usa:** `sot_map_new_in` · **La usan:** `sot_spawn_configure`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
