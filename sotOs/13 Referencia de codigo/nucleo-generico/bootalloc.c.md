---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/bootalloc.c
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/bootalloc.c

**Propósito del archivo:** asignador de arranque de tipo bump: avanza un cursor físico dentro de `[base, end)` y devuelve memoria puesta en cero. Se usa sólo durante el arranque (anillo 0, antes de `boot_handoff`); después el kernel no asigna, todo sale de retype. Las cotas son físicas; los punteros devueltos suman `BOOT_VIRT_OFFSET`. Interfaz en [[bootalloc.h]].

## Estructuras y constantes
Estado estático del archivo: `ba_cur` (cursor: próximo byte físico libre), `ba_end` (fin exclusivo de la región), `ba_frozen` (1 tras `boot_handoff`). Los tres arrancan en 0.

## Funciones

### `bootalloc_init`
`void bootalloc_init(uint64_t base, uint64_t end)`  ·  `bootalloc.c:12`

**Qué hace:** `KASSERT(!ba_frozen)` y `KASSERT(base < end)`; luego `ba_cur = base`, `ba_end = end`.
**Parámetros:** `base`, `end` — límites físicos de la región, `base < end`.
**Estado que toca:** `ba_cur`, `ba_end`. Puede llamarse de nuevo mientras no esté congelado (reinicia el cursor).
**La usan:** `arch/x86_64/main.c`.

### `boot_alloc`
`void *boot_alloc(uint64_t size, uint64_t align)`  ·  `bootalloc.c:21`

**Qué hace:** KASSERT de: no congelado, `size != 0`, `ck_align_up(ba_cur, align, &start)` sin error (`align` potencia de dos y sin overflow), `ck_add(start, size, &stop)` sin overflow, `stop <= ba_end`. Avanza `ba_cur = stop`, calcula `p = (uint8_t *)(start + BOOT_VIRT_OFFSET)` y pone a cero `size` bytes byte a byte.
**Parámetros:** `size` — bytes, ≠ 0; `align` — potencia de dos.
**Devuelve:** puntero a la región cerrada (nunca `NULL`: cualquier fallo es panic por KASSERT).
**Estado que toca:** `ba_cur` y la memoria entregada.
**Precondiciones e invariantes:** los rangos entregados son disjuntos y crecientes. Las cuentas usan aritmética chequeada.
**Usa:** `ck_align_up`, `ck_add`, `KASSERT` · **La usan:** `arch/x86_64/main.c` (módulos; además `main.c:210` la llama a propósito tras `boot_handoff` para comprobar que es un `KASSERT`), `arch/x86_64/root.c` (imagen de la raíz, pila, `bootinfo`), `arch/x86_64/objs.c` (`obj_boot`: el pool de objetos), `arch/x86_64/uspace.c` (PML4 y páginas de tabla cuando el espacio no tiene pool), `arch/x86_64/paging.c`, `arch/x86_64/syscall.c` y los tests `test_ipc.c`/`test_sched.c` (`uspace.h` y `mem.h` sólo la nombran en comentarios).
**Notas:** el cero se escribe con un bucle propio, no con `memset`.

### `boot_handoff`
`void boot_handoff(void)`  ·  `bootalloc.c:39`

**Qué hace:** `ba_frozen = 1`. A partir de ahí `bootalloc_init` y `boot_alloc` hacen panic.
**Estado que toca:** `ba_frozen`. **La usan:** `arch/x86_64/main.c`.

### `boot_frozen`
`int boot_frozen(void)`  ·  `bootalloc.c:45`

**Qué hace:** devuelve `ba_frozen` (0 o 1).
**Estado que toca:** ninguno. **La usan:** nadie (verificado con grep en todo `sotkernel/`: ni el kernel ni los tests la llaman).

### `bootalloc_mark`
`uint64_t bootalloc_mark(void)`  ·  `bootalloc.c:51`

**Qué hace:** devuelve `ba_cur`: primer byte físico NO entregado.
**Estado que toca:** ninguno. **La usan:** `arch/x86_64/main.c`, `arch/x86_64/root.c`.
**Notas:** quien reparte memoria después (untyped) arranca desde esa marca.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
