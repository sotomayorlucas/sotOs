---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/memmap.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/memmap.c

**Propósito del archivo:** interpreta la información de arranque (PVH `hvm_start_info` o Multiboot2) y la copia a tablas fijas del kernel (mapa de memoria, módulos, línea de comandos, RSDP, framebuffer), y construye el mapa libre (`freemap`) del que `kmain` saca el heap de arranque. Corre en el arranque, en anillo 0, leyendo la información del cargador por dirección física (válida porque las tablas de arranque son identidad de 0 a 4 GiB). El comentario de cabecera del archivo dice solo «PVH»; el archivo hoy cubre también Multiboot2. Tipos y variables públicas en [[x86_64-memmap.h]].

## Estructuras y constantes

- `struct hvm_start_info` (empaquetada): `magic` (`0x336ec578`, `HVM_MAGIC`), `version`, `flags`, `nr_modules`, `modlist_paddr` (puntero físico a `nr_modules` entradas de `{paddr, size, cmdline, reserved}`), `cmdline_paddr` (no se usa), `rsdp_paddr`, `memmap_paddr` (válido si `version >= 1`), `memmap_entries`, `reserved`.
- `struct hvm_memmap_entry`: `addr`, `size`, `type` (1 = RAM, coincide con `MEM_RAM`), `reserved`.
- `struct mb2_tag { uint32_t type, size; }`: cabecera de cada etiqueta Multiboot2. La información es `{total_size u32, reserved u32}` seguida de etiquetas alineadas a 8 hasta tipo 0.
- Variables definidas aquí: `modules[MODULES_MAX]`/`nmodules`; `memmap[MEMMAP_MAX]`/`memmap_n`; `rsdp_hint` (0 si el cargador no dio RSDP); `fbinfo`; `boot_cmdline[128]`; `boot_proto_kernel`; `freemap[FREEMAP_MAX]`/`freemap_n`/`freemap_heap`; `rsdp_copy[36]` (estática, alineada 16: copia de la RSDP porque Multiboot2 la entrega dentro de su bloque de información, que es reutilizable).
- Dimensiones: `MEMMAP_MAX` = 128, `MODULES_MAX` = 4, `FREEMAP_MAX` = 384 (`MEMMAP_MAX * 3`).

## Funciones

### `memmap_parse_mb2`
`static int memmap_parse_mb2(uint64_t info)`  ·  `memmap.c:43`

**Qué hace:** recorre las etiquetas de Multiboot2: `total = *(u32*)info`, empieza en `off = 8` y mientras `off + 8 <= total`: tipo 0 -> corta. Según el tipo:
- **6 (mapa de memoria)**, si `size >= 16`: `esz` = tamaño de entrada en `+8`; entradas desde `+16`; cantidad = `(size - 16) / (esz ? esz : 24)`; para cada una (mientras `memmap_n < MEMMAP_MAX`) copia `base` (u64), `size` (u64), `type` (u32 en `+16`) a `memmap[]`.
- **3 (módulo)**, si `size >= 16` y `nmodules < MODULES_MAX`: `lo` = `mod_start` (`+8`), `hi` = `mod_end` (`+12`); guarda `{lo, hi - lo}` (aritmética de 32 bits).
- **1 (línea de comandos)**: copia la cadena en `+8` a `boot_cmdline` hasta 127 caracteres, el NUL o el fin de la etiqueta (`n + 8 < size`), y la termina con 0.
- **14 o 15 (RSDP vieja/nueva)**, si `size >= 28`: copia hasta 36 bytes del cuerpo a `rsdp_copy` y fija `rsdp_hint = (uint64_t)rsdp_copy` (dirección virtual del kernel, no física; sirve porque las tablas de arranque mapean la imagen y `acpi_find_cpus` se llama antes de `paging_init`. Verificado con grep: el único consumidor de `rsdp_hint` es `smp_prepare` -> `acpi_find_cpus` (`smp.c:38`), que corre antes de `paging_init` (`main.c:181` frente a `main.c:188`); nadie más la dereferencia).
- **8 (framebuffer)**, si `size >= 8 + 22` (30: incluye el byte de tipo en `+29`): `fbinfo.addr` (u64 `+8`), `pitch` (u32 `+16`), `width` (`+20`), `height` (`+24`), `bpp` (u8 `+28`); `valid` = (tipo `p[off+29] == 1` (RGB directo), `bpp == 32`, `width` y `height` no nulos, `pitch >= width * 4`).
Avanza `off += (size + 7) & ~7`.
**Parámetros:** `info` — dirección física del bloque de información.
**Devuelve:** -1 si no se obtuvo ninguna región de memoria (`memmap_n == 0`), 0 si no.
**Estado que toca:** `memmap`, `memmap_n`, `modules`, `nmodules`, `boot_cmdline`, `rsdp_copy`, `rsdp_hint`, `fbinfo`.
**Precondiciones:** `info` apunta a memoria legible por el mapeo identidad; no valida que `total` sea razonable.
**Usa:** nada fuera del archivo · **La usa:** `memmap_parse`.
**Notas:** (a) si `esz == 0` el contador usa 24 pero el puntero `e` no avanza (`e += esz`), de modo que se copiaría la misma entrada varias veces: caso patológico que el cargador no produce (posible defecto). (b) La guarda de la etiqueta de framebuffer es `size >= 8 + 22` (30), de modo que el byte de tipo en `+29` queda dentro de la etiqueta (antes era `>= 29`: arreglado). (c) No impone `MODULES_MAX` en la rama de cmdline ni en RSDP; solo en módulos. (d) Valida solo cantidad de regiones, no su contenido.

### `memmap_parse`
`int memmap_parse(uint64_t start_info, uint32_t proto)`  ·  `memmap.c:94`

**Qué hace:** punto de entrada. Guarda `boot_proto_kernel = proto`. Con `proto == 2` devuelve `memmap_parse_mb2(start_info)`. Con PVH: valida `magic == HVM_MAGIC`, `version >= 1` y `memmap_paddr != 0` (si no, -1) y que `memmap_entries` esté en 1..`MEMMAP_MAX` (si no, -1); copia las entradas a `memmap[]`, fija `memmap_n`, `rsdp_hint = si->rsdp_paddr` (física); y, si hay módulos y `modlist_paddr != 0`, copia hasta `MODULES_MAX` pares `{paddr, size}` a `modules[]`.
**Parámetros:** `start_info` — dirección física del bloque; `proto` — 1 PVH, 2 Multiboot2 (cualquier otro valor se trata como PVH).
**Devuelve:** 0 = bien; -1 = formato inválido o sin mapa de memoria.
**Estado que toca:** las tablas globales mencionadas, `boot_proto_kernel`.
**Precondiciones e invariantes:** «copia todo lo que necesita a memoria del kernel» (no se vuelve a leer el bloque del cargador después, salvo `rsdp_copy` que es copia propia).
**Usa:** `memmap_parse_mb2` · **La usa:** `kmain`.
**Notas:** en PVH no se copia la línea de comandos (`cmdline_paddr` se ignora), por eso `cpus=N` solo funciona con Multiboot2; tampoco se rellena `fbinfo`. La magia de Multiboot2 no se verifica.

### `memmap_print`
`void memmap_print(void)`  ·  `memmap.c:125`

**Qué hace:** imprime una línea por región, `memmap[i] base..fin RAM|reserved` (`RAM` si `type == MEM_RAM`, `reserved` para cualquier otro tipo).
**Estado que toca:** solo consola. **La usa:** `kmain`.

### `freemap_cut`
`static void freemap_cut(uint64_t lo, uint64_t hi)`  ·  `memmap.c:136`

**Qué hace:** quita el rango `[lo, hi)` de todos los rangos de `freemap[]`. Para cada rango `[b, e)` que se solape: si el corte cae en el medio (`lo > b && hi < e`) y hay lugar (`freemap_n < FREEMAP_MAX`) crea un segundo rango `[hi, e)` al final de la tabla y acorta el original a `[b, lo)`; si `lo > b` (sin lugar, o corta el final) lo acorta a `[b, lo)` (con la tabla llena se pierde la parte alta `[hi, e)`); si `hi < e` (corta el comienzo) lo deja `[hi, e)`; si lo cubre entero deja `size = 0`.
**Estado que toca:** `freemap[]`, `freemap_n`.
**Notas:** no compacta: los rangos vaciados quedan con tamaño 0. Un rango nuevo agregado al final se revisa después en el mismo bucle pero no se solapa con `[lo, hi)`.
**La usa:** `freemap_build`.

### `freemap_build`
`void freemap_build(uint64_t kernel_end)`  ·  `memmap.c:160`

**Qué hace:** arma el mapa libre = RAM del `memmap` por encima de 1 MiB, menos la imagen del kernel (`[1 MiB, kernel_end)`) y menos los módulos de arranque (cada uno redondeado a páginas), y elige el heap. (1) `freemap_n = 0`; para cada región con `type == MEM_RAM` y fin > 1 MiB, recorta la base a 1 MiB y la agrega (`{b, e-b, MEM_RAM}`, mientras haya lugar). (2) `freemap_cut(0x100000, kernel_end)`. (3) `freemap_cut` por cada módulo con base redondeada hacia abajo y fin hacia arriba a 4096. (4) Heap: `freemap_heap = FREEMAP_MAX` (centinela); el rango con `size >= need` y `base == kernel_end` (empieza justo donde acaba la imagen: lo que da QEMU) es el heap; `need = MEM_PAGES * 4096 + 4 MiB`. Si no hay, el rango más grande.
**Parámetros:** `kernel_end` — dirección **física** del fin de la imagen, alineada a página.
**Devuelve:** nada; resultado en `freemap`, `freemap_n`, `freemap_heap`. Si no hay ningún rango, `freemap_heap` queda en `FREEMAP_MAX` (y `kmain` hace `KASSERT(freemap_heap < freemap_n)`).
**Estado que toca:** `freemap`, `freemap_n`, `freemap_heap`.
**Precondiciones e invariantes:** requiere `memmap_parse` ya hecha. El primer MiB nunca entra al mapa libre (null y restos de modo real; el trampolín de AP vive en `0x8000`).
**Usa:** `freemap_cut` · **La usa:** `kmain`.
**Notas:** en una PC el cargador puede poner los módulos justo después del kernel, así que «el fin de la región» no es el fin del heap; por eso el heap se elige por rango y no por región entera. El resto de rangos se entrega a la tarea raíz.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
