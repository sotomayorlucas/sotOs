---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/paging.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/paging.c

**Propósito del archivo:** construye las tablas de páginas del kernel con W^X por construcción, a partir de los símbolos de sección del enlazador, y mapea MMIO (framebuffer, I/O APIC). Imagen: `.text` = R+X, `.rodata` = R, `.data`/`.bss` = R+W+NX, en `KERNEL_VMA`; toda la RAM restante en el mapa directo `PHYS_MAP` = R+W+NX; todo lo demás, ausente. Ninguna página es W+X. `wx_audit` recorre las tablas vivas para demostrarlo, y se ejecuta también sobre las tablas de arranque (que sí violan W^X) para saber que el auditor puede fallar. Corre en anillo 0, solo en el arranque (el asignador `boot_alloc` debe seguir activo para crear tablas). Declaraciones en [[x86_64-paging.h]]; direcciones en [[x86_64-mem.h]].

## Estructuras y constantes

- Bits de PTE: `P` (bit 0, presente), `W` (bit 1, escribible), `PS` (bit 7, página grande en nivel PD/PDPT), `NX` (bit 63, no ejecutable). `ADDR_MASK` = `0x000FFFFFFFFFF000` (dirección física dentro de la entrada). `PAGE_SZ` = 4096; `HUGE_SZ` = 2 MiB. En `paging_map_mmio*` también `PCD` (bit 4) y `PWT` (bit 3) para memoria sin caché.
- `__text_start/__text_end`, `__rodata_start/__rodata_end`, `__data_start/__data_end`: símbolos del enlazador que delimitan las secciones de la imagen (virtuales, en `KERNEL_VMA`).
- `struct wx_report` (en `paging.h`): `leaves` (hojas presentes visitadas) y `writable_exec` (hojas con W y X efectivos; debe ser 0).
- Permisos efectivos al auditar: W efectivo = AND de los bits W de todos los niveles; NX efectivo = OR de los bits NX.
- Convención: los niveles superiores conceden (`P | W`, sin NX); la hoja decide.

## Funciones

### `walk_level`
`static uint64_t walk_level(const uint64_t *tab, unsigned level, uint64_t eff_w, uint64_t eff_nx, struct wx_report *r)`  ·  `paging.c:28`

**Qué hace:** recorre recursivamente una tabla de 512 entradas. Para cada entrada: calcula `w = eff_w & W(entrada)` y `nx = eff_nx | NX(entrada)`; ignora las no presentes; si es hoja (`level == 1` o bit `PS`) incrementa `r->leaves` y, si `w && !nx`, incrementa `r->writable_exec` y el contador local `bad`; si no es hoja, recurre al nivel inferior con `p2v(e & ADDR_MASK)`, `level - 1`, `w`, `nx` y suma lo que devuelva.
**Parámetros:** `tab` — tabla (dirección virtual del mapa directo) · `level` — 4 (PML4) a 1 (PT) · `eff_w`/`eff_nx` — permisos acumulados de niveles superiores (1/0 al inicio) · `r` — acumulador.
**Devuelve:** cantidad de hojas W+X halladas en el subárbol (`wx_audit` la descarta; usa `r->writable_exec`).
**Estado que toca:** `*r`.
**Precondiciones:** las tablas deben ser alcanzables vía `p2v` (mapa directo): sirve con las tablas de arranque (identidad y `PHYS_MAP` de 4 GiB) y con las del kernel.
**Notas:** el bit `PS` se trata como hoja en cualquier nivel, también en PML4 (donde sería reservado).
**La usa:** `wx_audit` (y ella misma).

### `wx_audit`
`void wx_audit(uint64_t cr3, struct wx_report *r)`  ·  `paging.c:52`

**Qué hace:** pone `leaves = 0`, `writable_exec = 0` y recorre desde la PML4 `p2v(cr3 & ADDR_MASK)` con nivel 4, `eff_w = 1`, `eff_nx = 0`.
**Parámetros:** `cr3` — valor de CR3 (o físico de una PML4) · `r` — informe de salida.
**Devuelve:** nada; resultado en `*r`.
**Estado que toca:** solo `*r`.
**Usa:** `walk_level` · **La usa:** `paging_selftest` ([[x86_64-main.c]]).

### `table_below`
`static uint64_t *table_below(uint64_t *tab, unsigned idx)`  ·  `paging.c:60`

**Qué hace:** devuelve la tabla de nivel inferior de `tab[idx]`, creándola si no está presente: reserva 4 KiB alineados con `boot_alloc` (vienen en cero), y escribe `tab[idx] = v2p(t) | P | W` (los niveles superiores conceden; la hoja decide). Luego `KASSERT(!(tab[idx] & PS))`: no se puede descender por una entrada de página grande. Devuelve `p2v(tab[idx] & ADDR_MASK)`.
**Parámetros:** `tab` — tabla actual (virtual) · `idx` — 0..511.
**Estado que toca:** puede reservar memoria de arranque; escribe `tab[idx]`.
**Precondiciones:** `boot_alloc` no congelado si hay que crear una tabla (si no, `KASSERT` en `boot_alloc`); si la tabla ya existe no reserva nada.
**La usan:** `map_page`, `paging_map_mmio_range`, `paging_map_mmio`.

### `map_page`
`static void map_page(uint64_t *pml4, uint64_t va, uint64_t pa, uint64_t flags, uint64_t huge)`  ·  `paging.c:73`

**Qué hace:** mapea `va` -> `pa`. Baja por PML4 -> PDPT -> PD con `table_below`. Si `huge`: `KASSERT(!(pd[i] & P))` y `pd[i] = pa | flags | P | PS` (2 MiB); si no, baja a la PT con `table_below`, `KASSERT(!(pt[i] & P))` y `pt[i] = pa | flags | P` (4 KiB). Nunca sobrescribe una entrada presente.
**Parámetros:** `pml4` — raíz virtual · `va`, `pa` — dirección virtual y física alineadas al tamaño de página · `flags` — combinación de `W`/`NX` (0 = R+X) · `huge` — distinto de 0 para 2 MiB.
**Estado que toca:** tablas de página (y memoria de arranque).
**La usa:** `paging_init`.

### `image_flags`
`static uint64_t image_flags(uint64_t va)`  ·  `paging.c:91`

**Qué hace:** devuelve los permisos que debe tener una página de la imagen según su sección: dentro de `[__text_start, __text_end)` devuelve 0 (R+X); en `[__rodata_start, __rodata_end)` devuelve `NX` (R); cualquier otra (`.data`, `.bss`, y también el RAM de las propias tablas) devuelve `W | NX`.
**Defecto intencional:** con `SELFTEST_WX_BUG` definido, `.text` devuelve `W` (escribible **y** ejecutable): defecto deliberado de configuración de prueba para comprobar que el auditor y el `KASSERT` de `paging_selftest` lo detectan.
**La usa:** `paging_init`.

### `paging_init`
`void paging_init(void)`  ·  `paging.c:105`

**Qué hace:** reemplaza el mapeo de arranque por tablas W^X y las activa. (1) Reserva una PML4 con `boot_alloc`. (2) Mapea la imagen: para cada página desde `__text_start` hasta `__data_end` (redondeado a 4096) mapea `va` -> `va - KERNEL_VMA` con `image_flags(va)` (4 KiB). (3) Para cada región `MEM_RAM` del `memmap`: base redondeada hacia arriba y fin hacia abajo a página, base mínima 1 MiB (el primer MiB queda sin mapear: null y restos de modo real); recorre por página y la mapea en `PHYS_MAP + pa` como `W | NX`, usando páginas de 2 MiB cuando `pa` está alineado a 2 MiB, quepa en la región y no se solape con la imagen; las páginas físicas de la imagen se omiten (tienen una única vista, en `KERNEL_VMA`). (4) `write_cr3(v2p(pml4))`.
**Estado que toca:** crea tablas con `boot_alloc`; CR3.
**Precondiciones e invariantes:** `memmap` poblado; `boot_alloc` activo; el código en ejecución está en `KERNEL_VMA` (tablas nuevas incluyen la imagen) y la pila, en `.bss`. Postcondición: ninguna hoja W+X (lo comprueba `paging_selftest`). El mapeo identidad y el MMIO físico desaparecen (el MMIO se mapea después con `paging_map_mmio*`).
**Usa:** `map_page`, `image_flags`, `boot_alloc`, `write_cr3`, `v2p` · **La usa:** `paging_selftest`.
**Notas:** los intervalos de RAM no alineados quedan recortados a páginas completas. Las tablas de páginas reservadas por `boot_alloc` viven en RAM que sí está mapeada en `PHYS_MAP`.

### `paging_map_mmio_range`
`void *paging_map_mmio_range(uint64_t phys, uint64_t bytes)`  ·  `paging.c:147`

**Qué hace:** mapea un rango de memoria de dispositivo (p. ej. un framebuffer, posiblemente sobre 4 GiB) en el mapa directo, sin caché. Redondea `lo` hacia abajo y `hi` hacia arriba a página; `KASSERT(hi > lo && hi < 2^46)`. Para cada página, `va = PHYS_MAP + pa`, baja con `table_below` por PML4/PDPT/PD/PT sobre `p2v(read_cr3() & ADDR_MASK)` y, si la entrada no estaba presente, escribe `pa | P | W | NX | PCD | PWT`. Si ya estaba presente la deja como estaba.
**Parámetros:** `phys` — dirección física inicial (no hace falta alineada) · `bytes` — longitud.
**Devuelve:** `PHYS_MAP + phys` (puntero al byte pedido).
**Estado que toca:** tablas de la CR3 actual (puede reservar tablas con `boot_alloc`).
**Precondiciones:** `boot_alloc` activo (antes de `boot_handoff`); la región no debe caer dentro de una página grande de 2 MiB del mapa de RAM (`table_below` haría `KASSERT` sobre `PS`). No invalida el TLB (solo agrega entradas nuevas).
**La usa:** `fbcon_init`.

### `paging_map_mmio`
`void *paging_map_mmio(uint64_t phys)`  ·  `paging.c:168`

**Qué hace:** mapea una página de MMIO (supervisor, no ejecutable, sin caché `PCD|PWT`) en el mapa directo: `va = PHYS_MAP + phys`, baja las tablas con `table_below` y, si no estaba presente, escribe `phys | P | W | NX | PCD | PWT`. `KASSERT((phys & 0xFFF) == 0 && phys < 4 GiB)`.
**Parámetros:** `phys` — dirección física alineada a 4 KiB, por debajo de 4 GiB.
**Devuelve:** la dirección virtual.
**Estado que toca:** tablas de la CR3 actual. Comentario del código: las tablas se comparten entre todos los espacios de direcciones (comparten la mitad alta).
**La usa:** `irq.c:49` (I/O APIC).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
