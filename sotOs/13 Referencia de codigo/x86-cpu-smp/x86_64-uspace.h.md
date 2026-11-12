---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/uspace.h
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/uspace.h

**Propósito del archivo:** espacios de direcciones de usuario. Cada espacio comparte la mitad del kernel (entradas supervisor-only) y es dueño del resto. Implementación en [[x86_64-uspace.c]] (salvo `current_as`, que está en [[x86_64-syscall.c]]). Sin funciones inline ni macros tipo función.

## Estructuras y constantes
- `USER_BASE` = `0x10000`: primera dirección de usuario válida (guardia contra null bajo ella). `USER_TOP` = `0x00007FFFFFFFFFFF`: última dirección canónica de la mitad baja. Los comentarios del código (`uspace.h`, `uspace.c`) todavía dicen que el kernel está mapeado por identidad por debajo de `USER_BASE`; ya no es así: las tablas del kernel (`paging_init`) solo mapean la imagen en `KERNEL_VMA` y la RAM en `PHYS_MAP` (mitad alta), y `uas_common` copia únicamente `pml4[256..511]`, de modo que la mitad baja de un espacio de usuario no contiene ningún mapeo del kernel salvo lo que el propio usuario mapea.
- Permisos de `prot`: `UP_R` = 1, `UP_W` = 2, `UP_X` = 4, `UP_DEV` = 8 (memoria de dispositivo, sin caché PCD|PWT), `UP_WX` = 16 (el dueño del espacio permite páginas W+X: un guest).
- `struct uas`: `pml4` (puntero virtual al PML4), `pcid` (etiqueta TLB cuando PCID está activo), `flushed` (¿el PCID ya se invalidó desde que se creó el espacio?), `allow_wx` (el dueño permite W+X), `mhead` (cabeza de la lista de registros de mapeo de `objs.c`), `pool_next`/`pool_end` (de dónde salen las páginas de tabla cuando `pool_end != 0`, un objeto VSpace; si no, de `boot_alloc`).

## Funciones
Sin cuerpos. Declara `uas_init`, `uas_map` (0, o -1 si un espacio con pool no tiene páginas de tabla), `uas_init_pool`, `uas_pte` (hoja o 0; no asigna), `uas_unmap` (limpia la hoja y la invalida, las tablas quedan), `uas_cr3` (dirección física del PML4), `uas_switch` (con PCID y sin flush tras la primera vez), `user_range_ok`, `current_as`, `copy_from_user`, `uas_copy` y `copy_to_user`, todas documentadas en [[x86_64-uspace.c]] y [[x86_64-syscall.c]]. Regla del encabezado: una página nunca es W y X a la vez; `uas_map` entra en pánico en vez de crearla.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
