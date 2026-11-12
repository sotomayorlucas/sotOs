---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/uspace.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/uspace.c

**Propósito del archivo:** tablas de páginas de usuario. La mitad del kernel (PML4[256..511]) se copia de las tablas del kernel (`kernel_cr3`), sin bit U, así que el anillo 3 no puede tocarla; los mapeos de usuario van en las demás ranuras con U en todos los niveles. Las páginas de tabla salen de `boot_alloc` (F5 corre antes de que el asignador se congele) o de un pool propio del espacio (objeto VSpace; el retype de tablas es de F4). Incluye copia kernel↔usuario por las tablas (`uas_copy`). Anillo 0.

## Estructuras y constantes
- Bits de PTE: `P` (bit 0, presente), `W` (bit 1), `U` (bit 2), `NX` (bit 63), `ADDR` = `0x000FFFFFFFFFF000` (máscara de dirección). Bit 7 = página grande (se asevera ausente en niveles intermedios). PCD = bit 4, PWT = bit 3.
- `pcid_wrapped` (static int): 1 cuando se entregó el PCID 4095 una vez, es decir, el contador dio la vuelta: desde entonces dos espacios vivos pueden compartir etiqueta y `uas_switch` siempre invalida.
- Estructura `struct uas`, constantes `USER_BASE/USER_TOP/UP_*`: ver [[x86_64-uspace.h]].

## Funciones

### `uas_common`
`static void uas_common(struct uas *as)`  ·  `uspace.c:26`

**Qué hace:** asigna `as->pcid = next_pcid` (estático, inicia en 1; 0 es del kernel); si era 4095 pone `pcid_wrapped = 1`; avanza `next_pcid = next_pcid % 4095 + 1` (rango 1..4095). Pone `flushed = 0`, `mhead = 0`, `allow_wx = 0`, y copia las entradas 256..511 del PML4 de `p2v(kernel_cr3 & ADDR)` a `as->pml4`.
**Estado que toca:** `next_pcid`, `pcid_wrapped`, campos de `*as` y `as->pml4[256..511]`.
**Precondiciones e invariantes:** `as->pml4` ya apunta a una página cero. `kernel_cr3` debe estar fijado (`main.c:192`).
**Usa:** `p2v` · **La usan:** `uas_init`, `uas_init_pool`.
**Notas:** no es seguro entre CPU (contador sin atomicidad): se asume bajo BKL o arranque (no verificado).

### `uas_init`
`void uas_init(struct uas *as)`  ·  `uspace.c:42`

**Qué hace:** deja el pool vacío (`pool_next = pool_end = 0`), reserva el PML4 con `boot_alloc(4096,4096)` y llama `uas_common`.
**Estado que toca:** `*as`, memoria de `boot_alloc`. **Usa:** `boot_alloc`, `uas_common` · **La usan:** `root_run`, `user_run_cfg` (y los autotests `test_sched.c`, `test_ipc.c`).

### `uas_init_pool`
`void uas_init_pool(struct uas *as, uint64_t mem, uint64_t pages)`  ·  `uspace.c:50`

**Qué hace:** `KASSERT(pages >= 1 && (mem & 0xFFF) == 0)`; `as->pml4 = (uint64_t *)mem` (dirección virtual del kernel), `pool_next = mem + 4096`, `pool_end = mem + pages*4096` y `uas_common`.
**Parámetros:** `mem` — memoria virtual del kernel alineada y puesta a cero, primera página = PML4, el resto es el pool de tablas · `pages` — páginas totales.
**Estado que toca:** `*as`. **Usa:** `uas_common` · **La usan:** `objs.c:620` (objeto VSpace).

### `table_page`
`static uint64_t *table_page(struct uas *as)`  ·  `uspace.c:60`

**Qué hace:** si `pool_end == 0` devuelve `boot_alloc(4096,4096)`; si no, si `pool_next + 4096 > pool_end` devuelve NULL; si no, devuelve `pool_next` y lo avanza 4096.
**Devuelve:** página de tabla (cero) o NULL (pool agotado). **La usan:** `next_table`.
**Notas:** el pool debe estar a cero (`uas_init_pool`).

### `next_table`
`static uint64_t *next_table(struct uas *as, uint64_t *tab, unsigned idx)`  ·  `uspace.c:74`

**Qué hace:** si `tab[idx]` no está presente, pide una página con `table_page` (NULL si no hay) y escribe `v2p(n) | P | W | U` (los niveles superiores conceden, la hoja decide). `KASSERT` de que la entrada no es página grande (bit 7). Devuelve `p2v(tab[idx] & ADDR)`.
**Devuelve:** tabla del nivel siguiente o NULL si no hay página de tabla.
**Usa:** `table_page`, `v2p`, `p2v` · **La usan:** `uas_map`.

### `uas_map`
`int uas_map(struct uas *as, uint64_t va, uint64_t pa, unsigned prot)`  ·  `uspace.c:88`

**Qué hace:** `KASSERT` de W^X (`!(W && X)` salvo `UP_WX`) y de que `UP_DEV` no sea ejecutable; `pa = any2p(pa)` (admite lo que devolvió `boot_alloc`); `KASSERT` de `UP_R`, `va`/`pa` alineados a 4096 y `user_range_ok(va, 4096)` (nunca la mitad del kernel). Recorre/crea PDPT, PD y PT con `next_table` (si alguna falla devuelve -1). Arma la PTE `pa | P | U`, más `W` si `UP_W`, más `NX` si no `UP_X`, más PCD|PWT si `UP_DEV`. `KASSERT(!(pt[i] & P))` (no se pisa un mapeo) y la escribe.
**Parámetros:** `va` — dirección virtual de usuario alineada · `pa` — física (o puntero de `boot_alloc`) alineada · `prot` — combinación de `UP_*`; debe incluir `UP_R`.
**Devuelve:** 0 = mapeado; -1 = no quedó página de tabla en un espacio con pool. Las violaciones de precondición no devuelven: `KASSERT` (pánico).
**Estado que toca:** tablas de `as` (y su pool). No invalida el TLB (no hace falta: la PTE era no presente).
**Precondiciones e invariantes:** W^X, `UP_DEV` nunca X, no sobreescribir.
**Usa:** `next_table`, `any2p`, `user_range_ok` · **La usan:** `elf_load_user`, `root_run`, `user_run_cfg`, `objs.c` (verificado con grep; también los autotests `test_sched.c` y `test_ipc.c`).

### `uas_pte`
`uint64_t uas_pte(const struct uas *as, uint64_t va)`  ·  `uspace.c:113`

**Qué hace:** desciende PML4→PDPT→PD→PT con `shift` 39, 30, 21; si en algún nivel la entrada no está presente o es página grande (bit 7) devuelve 0; si no, devuelve la PTE hoja.
**Devuelve:** PTE hoja (puede tener P=0) o 0. No asigna nada.
**Estado que toca:** ninguno. **La usan:** `uas_copy`, `objs.c`.
**Notas:** no valida que `va` esté en la mitad de usuario.

### `uas_unmap`
`void uas_unmap(struct uas *as, uint64_t va)`  ·  `uspace.c:128`

**Qué hace:** `KASSERT(user_range_ok(va,4096) && alineada)`; desciende; si falta un nivel vuelve sin hacer nada; si no, pone la PTE en 0, `as->flushed = 0` (otros PCID pueden cachearla y este espacio puede no estar cargado: la próxima carga debe invalidar), ejecuta `invlpg va` y, si el CR3 actual apunta al PML4 de este espacio, llama `uas_switch(as)` (recarga con flush).
**Estado que toca:** PTE, `as->flushed`, TLB local.
**Precondiciones e invariantes:** las tablas intermedias no se liberan. Solo invalida el TLB de la CPU actual (no envía IPI; no verificado cómo se maneja en SMP, el protocolo de shootdown está en [[x86_64-bkl.c]]).
**Usa:** `read_cr3`, `uas_switch` · **La usan:** `objs.c`.

### `uas_cr3`
`uint64_t uas_cr3(const struct uas *as)`  ·  `uspace.c:149`

**Qué hace:** devuelve `v2p(as->pml4)` (solo la dirección, sin PCID ni bit de flush). **La usan:** nadie (verificado con grep en todo `sotkernel/`: solo aparece su definición y su declaración; código muerto por ahora).

### `uas_switch`
`void uas_switch(struct uas *as)`  ·  `uspace.c:159`

**Qué hace:** arma `v = v2p(as->pml4)`; con `pcid_enabled` agrega `as->pcid` (bits 11:0) y, si `as->flushed && !pcid_wrapped`, el bit 63 (no invalidar). Pone `as->flushed = 1` y `write_cr3(v)`.
**Estado que toca:** CR3, `as->flushed`.
**Precondiciones e invariantes:** la primera carga de un PCID invalida porque entradas de un espacio destruido con el mismo PCID pueden seguir en el TLB; tras la vuelta del contador (`pcid_wrapped`) siempre invalida.
**Usa:** `write_cr3` · **La usan:** `user_run_cfg`, `uas_unmap`, `sched.c`, `portal.c`.

### `user_range_ok`
`int user_range_ok(uint64_t va, uint64_t len)`  ·  `uspace.c:173`

**Qué hace:** calcula `end = va + len` con `ck_add` (0 si desborda) y devuelve verdadero si `va >= USER_BASE && va <= USER_TOP && (len == 0 || end-1 <= USER_TOP)`.
**Devuelve:** 1 = rango completamente dentro de `[USER_BASE, USER_TOP]`; 0 = fuera o desbordado.
**Estado que toca:** ninguno.
**Notas:** el comentario del código justifica `USER_BASE` diciendo que el kernel está identity-mapped bajo `USER_BASE` en la misma mitad baja y que SMAP solo impide leer páginas USER; esa justificación está desactualizada: el kernel ya no tiene mapeo identidad en la mitad baja (ver `paging_init`; `uas_common` copia solo `pml4[256..511]`). El límite inferior `USER_BASE` queda como guardia contra punteros nulos y el superior (`USER_TOP`) excluye la mitad alta y los no canónicos. Es el control central contra punteros de usuario hostiles.
**La usan:** `uas_map`, `uas_unmap`, `uas_copy`, `elf_load_user`, `objs.c`.

### `copy_from_user`
`int copy_from_user(void *dst, uint64_t user_src, uint64_t n)`  ·  `uspace.c:192`

**Qué hace:** `uas_copy(current_as(), user_src, dst, n, 0)`.
**Devuelve:** 0 o -1 (puntero sin mapear, sin U, rango inválido): nunca falta en anillo 0.
**Usa:** `current_as`, `uas_copy` · **La usan:** `syscall_dispatch` (`SYS_WRITE`), `objs.c`.

### `copy_to_user`
`int copy_to_user(uint64_t user_dst, const void *src, uint64_t n)`  ·  `uspace.c:198`

**Qué hace:** `uas_copy(current_as(), user_dst, (void *)src, n, 1)` (quita el `const` para reutilizar la función).
**Devuelve:** 0 o -1 (también si la página no es escribible).
**Usa:** `current_as`, `uas_copy` · **La usan:** `objs.c`.

### `uas_copy`
`int uas_copy(struct uas *as, uint64_t va, void *buf, uint64_t n, int write)`  ·  `uspace.c:206`

**Qué hace:** `user_range_ok(va, n)` o -1. Mientras `n > 0`: busca la PTE de la página con `uas_pte`; si no es `P`, no es `U`, o (escritura y no `W`) devuelve -1; copia `chunk = min(n, 4096 - off)` bytes entre `buf` y `p2v((pte & ADDR) + off)` (escritura: buf→página; lectura: página→buf), avanzando `va`, `buf` y `n`.
**Parámetros:** `as` — espacio objetivo · `va` — dirección de usuario · `buf` — buffer del kernel · `n` — bytes · `write` — 1 = escribe en el espacio, 0 = lee.
**Devuelve:** 0 = copiado todo; -1 = rango inválido o alguna página no accesible. Con falla a mitad de camino los bytes de páginas previas YA se copiaron (no es atómico).
**Estado que toca:** memoria física de las páginas de `as` o `buf`.
**Precondiciones e invariantes:** el kernel nunca copia donde el dueño no podría; no hay falta en anillo 0 ni se desactiva SMAP, porque se accede por la dirección física/directa, no por la dirección de usuario.
**Usa:** `user_range_ok`, `uas_pte`, `p2v` · **La usan:** `copy_from_user`, `copy_to_user`, `sched.c`, `ipc.c`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
