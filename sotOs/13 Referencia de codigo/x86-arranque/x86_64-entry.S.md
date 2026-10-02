---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/entry.S
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/entry.S

**Propósito del archivo:** primer código del kernel. Contiene la cabecera Multiboot2, la nota ELF de Xen para PVH, las dos entradas de 32 bits (`_start32` para PVH y `_start_mb2` para Multiboot2, que convergen), la construcción de las tablas de arranque, el paso a modo largo y la llamada a `kmain` en las direcciones altas del kernel. Corre en anillo 0, sin paginación al comienzo; QEMU/Xen (PVH) y GRUB (BIOS o UEFI) entregan el control en modo protegido de 32 bits. También define `call_on_stack`, usada luego por el arranque de los procesadores de aplicación (AP). Se relaciona con [[x86_64-main.c]] (`kmain`, lee `boot_proto`), [[x86_64-memmap.c]] (interpreta el puntero de arranque) y [[x86_64-paging.c]] (reemplaza las tablas de arranque).

Sintaxis Intel (`.intel_syntax noprefix`). Las secciones `.mb2hdr`, `.note.Xen`, `.boot`, `.boot_data` y `.boot_bss` las coloca `linker.ld` a partir de 1 MiB (`. = 1M`; corren donde se cargan, mapeo identidad, por debajo de 4 GiB); `.text` y `.bss` están enlazadas en `KERNEL_VMA` (`0xFFFFFFFF80000000`).

## Estructuras y constantes

- `PVH_NOTE_TYPE` = 18 (`XEN_ELFNOTE_PHYS32_ENTRY`): tipo de la nota ELF que le dice a QEMU/Xen la dirección física de entrada de 32 bits.
- `MB2_MAGIC` = `0xE85250D6`: magia de la cabecera Multiboot2.
- Cabecera Multiboot2 (`.mb2hdr`, `mb2_start`..`mb2_end`, alineada a 8): `magic`, arquitectura 0 (i386), longitud (`mb2_end - mb2_start`), checksum `-(magic + 0 + longitud)`; luego las etiquetas (cada una alineada a 8): tipo 3 (dirección de entrada = `_start_mb2`, tamaño 12), tipo 6 (módulos alineados a página, tamaño 8), tipo 5 con flags 1 = opcional (framebuffer 1024x768x32, tamaño 20), tipo 0 (fin, tamaño 8).
- Nota `.note.Xen`: `namesz`, `descsz`, tipo `PVH_NOTE_TYPE`, nombre `"Xen"` y descriptor = dirección de `_start32` (32 bits).
- `boot_proto` (`.boot_data`, 4 bytes, global): protocolo de arranque. 1 = PVH, 2 = Multiboot2, 0 = no escrito aún. Lo escribe `_start32`/`_start_mb2` antes de activar la paginación; `kmain` lo lee (`extern volatile uint32_t boot_proto`).
- Tablas de arranque (`.boot_bss`, alineadas a 4096): `pml4` (4 KiB, global), `pdpt` (4 KiB), `pdpt_hi` (4 KiB), `pd` (4 x 4 KiB = 2048 entradas de 2 MiB = 4 GiB). Más 4 KiB de `boot_stack_top` (pila de 32 bits del arranque, crece hacia abajo desde la etiqueta).
- `kboot_stack_top` (`.bss`, tras 16 KiB alineados a 16): pila con la que corre `kmain` en las direcciones altas.
- GDT de arranque (`gdt`, `.boot_data`, alineada a 16): entrada 0 nula; `0x08` = `0x00209A0000000000` código de 64 bits DPL 0 (L=1); `0x10` = `0x0000920000000000` datos DPL 0. `gdt_end` marca el final y `gdt_desc` es el pseudo-descriptor (`limit = gdt_end - gdt - 1`, `base = gdt` de 32 bits) para `lgdt`.

## Funciones

### `mb2_start`
`mb2_start:` (inicio de la cabecera Multiboot2)  ·  `entry.S:15`

**Qué hace:** no es código; es la etiqueta que abre los datos de la cabecera Multiboot2 en `.mb2hdr` (ver «Estructuras y constantes»). El cargador la busca en los primeros 32 KiB de la imagen; el campo de longitud usa `mb2_end - mb2_start`. La etiqueta de dirección de entrada apunta a `_start_mb2`, por lo que el cargador salta ahí con `eax = 0x36d76289` y `ebx` = puntero a la información de arranque (el kernel no verifica `eax`).
**Estado que toca:** ninguno (datos de solo lectura, sección `"a"`).
**Notas:** pide framebuffer de forma opcional (flags = 1) porque las máquinas reales pueden no tener puerto serie; el resultado lo interpreta `memmap_parse_mb2` ([[x86_64-memmap.c]]).

### `mb2_end`
`mb2_end:` (fin de la cabecera Multiboot2)  ·  `entry.S:34`

**Qué hace:** etiqueta tras la etiqueta de fin (tipo 0); solo sirve para calcular la longitud y el checksum de la cabecera.
**Estado que toca:** ninguno.

### `_start32`
`.globl _start32` — entrada PVH  ·  `entry.S:49`

**Qué hace:** punto de entrada de 32 bits para PVH (su dirección está en la nota Xen). Ejecuta `cli`, escribe `boot_proto = 1` y salta a la etiqueta local `1:` (compartida con `_start_mb2`), donde se continúa con el resto del arranque (ver más abajo).
**Contrato de registros:** entrada: `ebx` = dirección física de `struct hvm_start_info`; el resto sin definir. Usa `ebx`, luego `esi`.
**Modo de CPU:** protegido de 32 bits, anillo 0, paginación desactivada, interrupciones deshabilitadas (`cli`). Segmentos planos de PVH.
**Pila:** al llegar a `1:` usa `boot_stack_top`.
**Destino:** continúa en la secuencia común (construcción de tablas, modo largo) y termina en `long_entry` -> `long_high` -> `kmain`. No retorna.

### `_start_mb2`
`.globl _start_mb2` — entrada Multiboot2  ·  `entry.S:54`

**Qué hace:** igual que `_start32` pero escribe `boot_proto = 2` (Multiboot2) y cae a la etiqueta `1:`. No inspecciona `eax` (la magia del cargador).
**Contrato de registros:** entrada: `ebx` = dirección física de la información Multiboot2; `eax` = `0x36d76289` (no usado).
**Modo de CPU:** igual que `_start32`.
**Destino:** secuencia común, `kmain`.

#### Secuencia común (etiqueta local `1:`, `entry.S:57` en adelante)
Continuación de ambas entradas (no es una etiqueta global):
1. `esi = ebx` copia el puntero de arranque a `esi` (el comentario del código dice solo «keep the boot information pointer across the switch»; `rdmsr`/`wrmsr` pisan `eax`, `ecx` y `edx` pero no `ebx`, así que el código no explica por qué elige `esi`; en todo caso `esi` no lo toca nada hasta `long_high`) y `esp = boot_stack_top`.
2. Tablas: `pml4[0]` y `pml4[256]` apuntan a `pdpt` (present|writable, 0x3): la misma tabla da el mapeo identidad (índice 0) y el mapa directo `PHYS_MAP = 0xFFFF800000000000` (índice 256). `pml4[511]` -> `pdpt_hi`. `pdpt[0..3]` -> `pd + 4096*i` (4 GiB). `pdpt_hi[510]` -> `pd[0..511]` (primer GiB) y `pdpt_hi[511]` -> `pd + 4096` (segundo GiB): así los 2 GiB bajos aparecen también en `KERNEL_VMA` (pml4[511], pdpt[510..511]).
3. `pd[i]` para `i = 0..2047` = `i << 21 | 0x83` (present|writable|PS) con la mitad alta en 0: 2048 páginas de 2 MiB que mapean 0..4 GiB. Todas escribibles y ejecutables (de ahí que el autotest de W^X espere violaciones en estas tablas).
4. `cr4 |= 0x20` (PAE); `cr3 = pml4`; `IA32_EFER (0xC0000080) |= 0x900` (LME bit 8 | NXE bit 11) vía `rdmsr`/`wrmsr` (usa `ecx`, `eax`, `edx`); `lgdt [gdt_desc]`; `cr0 |= 0x80010001` (PG | WP | PE); `ljmp 0x08, long_entry` carga CS de 64 bits y entra en modo largo.
**Estado que toca:** `boot_proto`, `pml4`, `pdpt`, `pdpt_hi`, `pd`, `boot_stack`, CR0/CR3/CR4, EFER, GDTR.

### `long_entry`
`long_entry:` (modo largo, aún en direcciones bajas)  ·  `entry.S:111`

**Qué hace:** ya en modo largo (código `.code64` de 64 bits), carga `ds`, `es`, `ss` con el selector `0x10`, pone `fs` y `gs` en 0 y salta con `movabs rax, offset long_high; jmp rax` a la dirección alta de enlace (necesita 64 bits porque el destino excede el rango de un salto relativo de 32 bits).
**Contrato de registros:** entrada: `esi` = puntero de arranque (preservado). Sale con `rax` = dirección de `long_high` (clobbered), `esi` intacto.
**Modo de CPU:** 64 bits, anillo 0, interrupciones deshabilitadas, corre bajo el mapeo identidad.
**Pila:** todavía la pila de arranque (`esp` de 32 bits, `boot_stack_top`), no se usa.
**Destino:** `long_high` (en `.text`, ya en `KERNEL_VMA`).

### `long_high`
`long_high:` (en `.text`)  ·  `entry.S:123`

**Qué hace:** `rsp = kboot_stack_top` (`movabs`), `edi = esi` (primer argumento System V: `start_info`, físico extendido con ceros), `ebp = 0` (marco nulo para trazas) y `call kmain`. Si `kmain` retornara, entra en bucle `cli; hlt; jmp 3b`.
**Contrato de registros:** entrada: `esi` = puntero de arranque. Salida hacia `kmain`: `rdi` = puntero (zero-extended), `rbp` = 0.
**Modo de CPU:** 64 bits, anillo 0, IF = 0.
**Pila:** `kboot_stack_top` (16 KiB en `.bss`).
**Destino:** `kmain(uint64_t)` en [[x86_64-main.c]]; no vuelve (`kmain` termina en `hlt`).

### `call_on_stack`
`void call_on_stack(uint64_t stack_top, void (*fn)(uint64_t), uint64_t arg)`  ·  `entry.S:134`  ·  `.globl`

**Qué hace:** cambia a otra pila y llama a `fn(arg)`; nunca retorna. `rsp = rdi`, `rdi = rdx`, `ebp = 0`, `call rsi`. Si `fn` volviera, bucle `cli; hlt`.
**Parámetros (ABI System V):** `rdi` = tope de la nueva pila (alineado a 16 por el llamador; la llamada a `call` deja la pila desalineada como en cualquier `call` normal) · `rsi` = función a llamar · `rdx` = su argumento.
**Contrato de registros:** entrada `rdi`, `rsi`, `rdx`; no hay salida; no preserva nada (no retorna).
**Modo de CPU:** 64 bits, anillo 0; no toca IF.
**Pila:** la que recibe en `rdi`; abandona la actual.
**Destino:** `fn`.
**La usan:** `ap_entry` en `smp.c:109` (pasa la pila definitiva del AP y `ap_main`).
**Notas:** no es un cambio de contexto: la pila anterior queda abandonada.

### `gdt`
`gdt:` (`.boot_data`)  ·  `entry.S:145`

**Qué hace:** tabla de datos, no código. Tres descriptores de 8 bytes (nulo, código 64 bits `0x08`, datos `0x10`), todos DPL 0. Es la GDT provisional de arranque; `cpu_tables_init` ([[x86_64-idt.c]]) la reemplaza por la GDT por CPU con TSS.
**Estado que toca:** ninguno (la lee `lgdt`).

### `gdt_end`
`gdt_end:`  ·  `entry.S:148`

**Qué hace:** etiqueta tras el último descriptor; `gdt_desc` calcula `limit = gdt_end - gdt - 1` (23).

### `gdt_desc`
`gdt_desc:`  ·  `entry.S:149`

**Qué hace:** pseudo-descriptor de 6 bytes (`.word` límite, `.long` base = `gdt`) que consume `lgdt [gdt_desc]` en modo protegido de 32 bits.

### `pml4`
`.globl pml4`  ·  `entry.S:156`

**Qué hace:** 4096 bytes de `.boot_bss`, raíz de las tablas de arranque. Global porque `smp_prepare` ([[x86_64-smp.c]]) la guarda en `tramp_cr3` para que los AP entren en modo largo con ella. La llena el código de `_start32`/`_start_mb2` (índices 0, 256 y 511).
**Estado que toca:** escrita por el arranque; leída por la MMU hasta que `paging_init` instala las tablas del kernel.

### `pdpt`
`pdpt:`  ·  `entry.S:157`

**Qué hace:** 4 KiB; entradas 0..3 apuntan a `pd + i*4096`: cubre 0..4 GiB. Referenciada desde `pml4[0]` (identidad) y `pml4[256]` (`PHYS_MAP`).

### `pdpt_hi`
`pdpt_hi:`  ·  `entry.S:158`

**Qué hace:** 4 KiB; solo las entradas 510 y 511 se rellenan, apuntando a `pd[0..511]` y `pd[512..1023]`. Desde `pml4[511]` hace que los primeros 2 GiB físicos aparezcan en `0xFFFFFFFF80000000`, donde se enlazó la imagen.

### `pd`
`pd:`  ·  `entry.S:159`

**Qué hace:** 16 KiB = 2048 entradas de directorio de páginas con páginas de 2 MiB (present|writable|PS), identidad 0..4 GiB. Compartida por los tres mapeos (identidad, `PHYS_MAP`, `KERNEL_VMA`).

### `boot_stack_top`
`boot_stack_top:`  ·  `entry.S:162`

**Qué hace:** tope de la pila de arranque de 32 bits (4096 bytes en `.boot_bss`; el `.balign 16` precede al `.space`). `esp` se carga con su dirección tras el `mov esi, ebx`.

### `kboot_stack_top`
`kboot_stack_top:`  ·  `entry.S:167`

**Qué hace:** tope de la pila de 16 KiB (`.bss`) con la que corre `kmain` en el BSP. Se carga en `long_high`.

### `boot_proto`
`.globl boot_proto`  ·  `entry.S:172`

**Qué hace:** variable de 32 bits en `.boot_data`, inicial 0. Se escribe en `_start32`/`_start_mb2` por dirección absoluta (antes de paginación; `.boot_data` está enlazada a partir de 1 MiB, dentro del mapeo identidad) con 1 (PVH) o 2 (Multiboot2). `kmain` la lee y la pasa a `memmap_parse`, que la copia a `boot_proto_kernel`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
