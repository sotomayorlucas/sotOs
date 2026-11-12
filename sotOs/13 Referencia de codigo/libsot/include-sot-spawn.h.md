---
tipo: referencia-codigo
area: libsot
fuente: sotkernel/include/sot/spawn.h
tags: [referencia, codigo, libsot]
estado: completo
---

# include/sot/spawn.h

**Propósito del archivo:** arrancar un hijo de sotOs desde una imagen ELF, en dos fases para que los llamadores conserven su forma: `sot_spawn_configure` (objetos, imagen, IPC buffer, pila, slots 1..7 del CSpace), luego el padre entrega capacidades con `sot_cs_give`, y `sot_spawn_launch` (argv/auxv, entrada, reanudar). Usa [[include-sot-load.h]], [[include-sot-cspace.h]], [[include-sot-stack.h]].

Layout de direcciones del hijo, por encima de su imagen: página del IPC buffer, una página de guarda y luego la pila (`stack_pages` páginas; `launch` escribe argv/env/auxv en las `SOT_SPAWN_WINDOW` páginas superiores). Lo que quiere el kernel: un CNode de N slots son `(N*32+4095)/4096` páginas; un VSpace son 512 páginas.

## Estructuras y constantes

- `SOT_SPAWN_VS_PAGES` = 512 — páginas del pool de tablas del VSpace por defecto.
- `SOT_SPAWN_WINDOW` = 2 — páginas superiores de la pila que se escriben al lanzar (`p->win[0..1]`).
- `SOT_SPAWN_MAXPH` = 64 — program headers máximos copiables.
- `struct sot_spawn_cfg`: `vs_pages` (0 = `SOT_SPAWN_VS_PAGES`), `cs_slots` (slots del CNode del hijo; potencia de 2, `>= SOT_CS_FIRST_FREE`), `stack_pages` (de `SOT_SPAWN_WINDOW` a 64), `prio`, `asid_src` (slot nuestro copiado al slot 4 del hijo; transitorio; 0 = ninguno), `fault_src` (slot nuestro del endpoint de faltas; 0 = ninguno), `elf_flags` (`SOT_ELF_*`), `scratch_va` (dirección libre y alineada de nuestro espacio para preparar páginas), `frames`/`fva`/`frames_cap` (espacio para los frames de la imagen; ver `sot_elf_load`), `nframes` (salida: páginas de la imagen cargadas). Nota: `prio` de la cfg no lo usa `sot_spawn_configure` (la prioridad se pasa a `sot_spawn_launch`).

## Funciones

### `sot_spawn_configure`
`static inline int sot_spawn_configure(sot_mem_t *m, sot_proc_t *p, sot_va_range_t *va_storage, size_t va_cap, const uint8_t *img, size_t len, struct sot_spawn_cfg *c)`  ·  `spawn.h:35`

**Qué hace:** (1) valida `stack_pages` en `[SOT_SPAWN_WINDOW, 64]` y `cs_slots >= SOT_CS_FIRST_FREE`; (2) `sot_elf_parse_flags(img, len, &plan, c->elf_flags)`; (3) `sot_proc_create_sized` con `cn_pages = (cs_slots*32+4095)/4096` y `vs_pages` (o 512); (4) si `elf_flags & SOT_ELF_ALLOW_WX`, `SOT_OBJ_VS_ALLOW_WX(vspace, 1)` (resultado ignorado); (5) `sot_elf_load` en `c->frames/fva`, dejando `c->nframes`; (6) calcula `end` = fin del segmento más alto; `ipc_va = end`, `stack_lo = ipc_va + 2 páginas` (una de guarda); (7) `sot_proc_map_new` de 1 página R|W en `ipc_va` y de `stack_pages` R|W en `stack_lo`; (8) `sot_cs_init(p, cs_slots, fault_src, asid_src)`; (9) rellena `p->entry`, `ipcbuf_va`, `stack_pages`, `stack_top = stack_lo + stack_pages*4096`, `img`, `img_len`, `fault_src`, `win[0] = stack_slots[stack_pages-2]`, `win[1] = stack_slots[stack_pages-1]`. Los fallos saltan en cascada: `fail_stack` (unmap de la pila) → `fail_ipc` (unmap del IPC buffer) → `fail_elf` (`sot_elf_unload`) → `fail` (`sot_proc_destroy`); `sot_proc_unmap_frames` aquí también borra los frames propios del hijo.
**Parámetros:** `va_storage`/`va_cap` — tabla de rangos del hijo · `img`/`len` — ELF (debe seguir vivo hasta `launch`: se guarda el puntero) · `c` — configuración; `c->nframes` es salida.
**Devuelve:** 0; -1 sin filtraciones.
**Estado que toca:** `*p`, `*c` (`nframes`), `m->slots`, untyped, CNode/VSpace/TCB del hijo, nuestro `scratch_va` (temporal).
**Precondiciones e invariantes:** `stack_slots[64]` y `ipc_slot[1]` son locales: de los frames de la pila solo `win[0..1]` quedan registrados en `*p`; el slot del frame del IPC buffer (`ipc_slot[0]`) y los de las demás páginas de pila no se guardan en ningún lado, así que el padre no puede hacerles `sot_frame_drop` luego (siguen ocupando slots de `m->slots` hasta que se destruya la arena/untyped de donde salen). Los frames de la imagen sí quedan en `c->frames`.
**Usa:** `sot_elf_parse_flags`, `sot_proc_create_sized`, `sot_elf_load`, `sot_proc_map_new`, `sot_cs_init`, `sot_proc_unmap_frames`, `sot_elf_unload`, `sot_proc_destroy` · **La usan:** `src/root/bootstrap.c:167` (root), `src/orch/spawn_native.c:81` (orch), el escenario `root/root_main.c:1046` y `tests/host/libsot/spawn_test.c`.
**Notas:** la página del IPC buffer se mapea, pero registrarla en el TCB ocurre en `sot_spawn_launch` (`sot_proc_start2`).

### `sot_spawn_launch`
`static inline int sot_spawn_launch(sot_mem_t *m, sot_proc_t *p, uint64_t scratch_va, uint64_t prio, int argc, const char *const *argv, int envc, const char *const *envp, int resume)`  ·  `spawn.h:89`

**Qué hace:** (1) deja un buffer local `win[8192]` a cero; (2) lee de `p->img` `e_phoff` (+32) y `e_phnum` (+56); rechaza si `phnum > 64` o la tabla se sale de `img_len`; copia los program headers a un buffer local `ph[64*56]`; (3) vuelve `PT_NULL` cada `PT_PHDR` (tipo 6) poniendo a cero los 4 bytes de su tipo («musl reubicaría todo tras un PT_PHDR»); (4) auxv extra: `AT_IPC_BUFFER_PTR = p->ipcbuf_va`, `AT_TCB = SOT_CS_TCB`; (5) `sot_stack_build(win, 8192, p->stack_top, ..., ph, phnum*56, 56, aux, 2, &sp)`; (6) por cada una de las `SOT_SPAWN_WINDOW` páginas: reserva un slot temporal, `SOT_OBJ_COPY(p->win[w], tmp, R|W, 0)`, `SOT_OBJ_MAP(tmp, scratch_va, R|W, SOT_CNODE_SELF)`, copia los 4096 bytes de `win`, `SOT_OBJ_UNMAP` del scratch y `sot_frame_drop(tmp)`; (7) `sot_proc_start2(p, p->entry, sp, prio, p->fault_src ? SOT_CS_FAULT_EP : 0, p->ipcbuf_va, resume)`.
**Parámetros:** `scratch_va` — página libre de nuestro espacio · `prio` — 1..20 · `argv`/`envp` — hasta 64 cadenas cada uno · `resume` — arrancar el hilo o solo configurarlo.
**Devuelve:** 0; -1 si los headers son inválidos, no cabe la pila, falla un slot/COPY/MAP, o falla `sot_proc_start2`.
**Estado que toca:** frames superiores de la pila del hijo, `m->slots`, el TCB (configura y reanuda).
**Precondiciones e invariantes:** `sot_spawn_configure` exitoso; `sot_cs_give` ya hecho. Ocupa ~12 KiB de pila del llamador (`win` + `ph`). En fallo a mitad no deshace: el hijo queda configurado pero sin arrancar, y quizá con la primera ventana ya escrita; el llamador debe destruirlo.
**Usa:** `sot_elf_u64/u16/u32`, `sot_stack_build`, `sot_slots_alloc`, `SOT_OBJ_COPY/MAP/UNMAP/DELETE`, `SOT_FRAME_PTR`, `sot_frame_drop`, `sot_proc_start2` · **La usan:** `src/root/bootstrap.c:206`, `src/orch/spawn_native.c:100`, `root/root_main.c:1052` y `tests/host/libsot/spawn_test.c:181`.
**Notas:** la ventana asume que `win[0]` es la penúltima página de la pila y `win[1]` la última; cubre `[stack_top - 8192, stack_top)`. Si `COPY` falla, el `SOT_OBJ_DELETE` del slot vacío es inofensivo.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[12 Desarrollo/Referencia de APIs|Referencia de APIs]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
