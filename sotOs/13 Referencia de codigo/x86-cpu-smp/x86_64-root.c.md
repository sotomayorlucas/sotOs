---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/root.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/root.c

**Propósito del archivo:** carga y lanza la primera tarea de usuario (raíz). El módulo de arranque es un ELF64 ejecutable y se trata como entrada no confiable: cada offset, tamaño y dirección se verifica, ningún segmento puede ser escribible y ejecutable a la vez, y nada se mapea fuera de la mitad de usuario ni encima de otra cosa. Corre en anillo 0 al final del arranque; arma el `sot_bootinfo` (de `<sotk/abi.h>`) que recibe la raíz en `rdi`. Usa [[x86_64-uspace.c]] para los mapeos y el planificador.

## Estructuras y constantes
- `struct elf64_ehdr` (packed): cabecera ELF: `ident[16]` (magia, clase, endian), `type` (2 = ET_EXEC), `machine` (62 = x86-64), `version`, `entry` (RIP inicial), `phoff` (offset de la tabla de cabeceras de programa), `shoff`, `flags`, `ehsize`, `phentsize`, `phnum`, `shentsize`, `shnum`, `shstrndx`.
- `struct elf64_phdr` (packed): `type`, `flags` (`PF_X`=1, `PF_W`=2, `PF_R`=4), `offset` en el archivo, `vaddr`, `paddr`, `filesz`, `memsz`, `align`.
- `PT_LOAD` = 1; `MAX_SEGS` = 16 (segmentos cargables admitidos).
- Del ABI: `SOT_BOOTINFO_MAGIC/VERSION`, `SOT_BOOTINFO_VA` (`0x8010000000`, una página de solo lectura), `SOT_ROOT_STACK_TOP` (`0x8020000000`), `SOT_ROOT_STACK_PAGES` = 16, `SOT_MAX_REGIONS` = 32. Campos de `bootinfo` que llena `root_run`: `ncpu`, `tsc_hz`, `pool_paddr`, `pool_pages`, `root_slots`, `nregions`, `regions[]` (cada una `{base, tamaño, 1, 0}`).
- `ROOT_WAIT_FOREVER` (opcional): en producción la raíz es el sistema y el kernel la sobrevive.

## Funciones

### `elf_load_user`
`static int elf_load_user(const uint8_t *img, uint64_t len, struct uas *as, uint64_t *entry)`  ·  `root.c:48`

**Qué hace:** valida la cabecera (`len >= sizeof`, magia `7F 'E' 'L' 'F'`, clase 2 = 64 bits, `ident[5]==1` little-endian, `type==2`, `machine==62`, `phentsize == sizeof(phdr)`, `1 <= phnum <= 32`) y que `phoff + phnum*sizeof(phdr)` no desborde ni supere `len` (`ck_mul`/`ck_add`); cualquier fallo devuelve -1. Para cada phdr: salta los que no son `PT_LOAD` o tienen `memsz == 0`; rechaza (-1) si ya hay `MAX_SEGS`, si `filesz > memsz`, si `offset+filesz` desborda o supera `len`; calcula `lo = vaddr` redondeado hacia abajo a 4096 y `hi = vaddr+memsz` redondeado hacia arriba (con `ck_*`) y exige `user_range_ok(lo, hi-lo)` (dentro de `[USER_BASE, USER_TOP]`); rechaza W+X a la vez (W^X); traduce flags: `PF_R`→`UP_R`, `PF_W`→`UP_W|UP_R`, `PF_X`→`UP_X|UP_R`, y rechaza `prot == 0`; rechaza si se solapa con un segmento anterior. Registra `[lo,hi)` y por cada página reserva con `boot_alloc(4096,4096)` (viene en cero: .bss y relleno gratis), copia byte a byte la parte del archivo que cae en esa página (`addr >= vaddr` y `addr - vaddr < filesz`) y llama `uas_map`. Al final exige `nseg > 0` y que `entry` esté dentro de algún segmento cargado y `user_range_ok(entry,1)`; entonces `*entry = eh->entry` y devuelve 0.
**Parámetros:** `img`/`len` — imagen y tamaño (memoria del módulo) · `as` — espacio ya inicializado donde mapear · `entry` — salida.
**Devuelve:** 0 = cargado; -1 = rechazo. El retorno -1 puede dejar páginas ya mapeadas en `as` (no se deshacen).
**Estado que toca:** `as` (tablas y páginas), memoria de `boot_alloc`.
**Precondiciones e invariantes:** `uas_map` hace `KASSERT` de W^X, de alineación y de no-sobreescritura (`!P`); los controles previos evitan que esos `KASSERT` se activen con un ELF hostil. No se valida que `uas_map` falle por falta de tablas (usa `boot_alloc`, nunca devuelve -1).
**Usa:** `ck_mul`, `ck_add`, `ck_align_up`, `user_range_ok`, `boot_alloc`, `uas_map` · **La usan:** `root_run`.
**Notas:** el `entry` no verifica que el segmento que lo contiene sea ejecutable.

### `root_run`
`void root_run(uint64_t ram_top)`  ·  `root.c:118`

**Qué hace:** `KASSERT(nmodules > 0)`; `obj_boot()` (el pool de objetos sale de la RAM antes de informar a la raíz cuánta queda); `uas_init(&root_as)` (estático); carga `modules[0]` con `elf_load_user`; si falla imprime "the boot module is not a loadable ELF64 executable: refused" y **vuelve** sin lanzar nada. Reserva y mapea la pila (`SOT_ROOT_STACK_PAGES` páginas R+W bajo `SOT_ROOT_STACK_TOP`). Arma `bootinfo` en una página (`magic`, `version`, `ncpu = cpus_online`, `tsc_hz`, `pool_paddr = obj_phys()`, `pool_pages = MEM_PAGES`, `root_slots = obj_root_cspace()->n`) y las regiones libres: para cada entrada de `freemap` (hasta `SOT_MAX_REGIONS`), si es la del heap (`freemap_heap`) ajusta `base` a `bootalloc_mark()` (lo que el kernel ya usó no es de la raíz) y `end = ram_top`; agrega la región si `end > base`. Mapea la página en `SOT_BOOTINFO_VA` solo-lectura. `sched_init_once`, `sched_start_timer`, `thread_create_user(&root_as, entry, SOT_ROOT_STACK_TOP - 8, 20)` (prioridad 20), le asigna `cs = obj_root_cspace()` y `saved->rdi = SOT_BOOTINFO_VA`. Imprime módulo/entrada. Con `ROOT_WAIT_FOREVER` espera todos los hilos de usuario (`sched_wait_all_user`); si no, espera hasta 5000 ticks (= 5000 ms, `TICK_HZ` = 1000) con `sched_wait_all_user_until(5000)` e informa si sigue corriendo. Al final `sched_active = 0` y `wrmsr(0x832, 1<<16)` (enmascara el temporizador LAPIC).
**Parámetros:** `ram_top` — fin de la RAM utilizable; fija el límite superior de la región del heap pasada a la raíz.
**Devuelve:** nada.
**Estado que toca:** `root_as` (static), pool de objetos, `boot_alloc`, planificador, MSR `0x832`.
**Precondiciones e invariantes:** corre en la BSP tras `smp_start` (usa `cpus_online`); `modules[0]` es la raíz.
**Usa:** `obj_boot`, `uas_init`, `elf_load_user`, `boot_alloc`, `uas_map`, `sched_*`, `thread_create_user`, `obj_phys`, `obj_root_cspace` · **La usan:** `main.c:201`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
