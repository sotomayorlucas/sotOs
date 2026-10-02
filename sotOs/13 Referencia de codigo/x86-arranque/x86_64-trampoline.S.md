---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/trampoline.S
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/trampoline.S

**Propósito del archivo:** código que ejecuta un procesador de aplicación (AP) tras recibir INIT-SIPI: arranca en modo real de 16 bits, pasa a modo protegido de 32 bits y luego a modo largo de 64 bits, y llama al punto de entrada que el BSP dejó en `tramp_entry` (`ap_entry`, en `smp.c`). El blob (`.tramp_blob`, enlazado dentro de `.rodata`) se **copia** a la dirección física `0x8000` (`TRAMP`; bajo 1 MiB y alineada a página: el vector SIPI es `0x08`) antes de que las tablas del kernel reemplacen el mapeo identidad de arranque, y corre sobre las tablas de arranque (`pml4`, W+X, transitorias); `ap_entry()` cambia a las tablas del kernel antes de tocar nada más. Lo copia y parametriza `smp_prepare` ([[x86_64-smp.c]]), solo si hay más de una CPU. El bloque de datos está en desplazamientos FIJOS al comienzo del blob para que toda dirección sea una constante del ensamblador (el ensamblador rechaza diferencias de etiquetas dentro de un operando de memoria).

## Estructuras y constantes

Constantes `.set` (desplazamientos desde el comienzo del blob, o sea desde `0x8000` ya copiado):
- `TRAMP` = `0x8000`: dirección física destino de la copia.
- `T_CR3` = `0x10`: `tramp_cr3`, 8 bytes; el BSP escribe aquí la dirección física de `pml4` (solo se leen los 32 bajos).
- `T_STACK` = `0x18`: `tramp_stack`, 8 bytes; tope de la pila (dirección de un símbolo del kernel, o sea enlazada en `KERNEL_VMA`, alcanzable por `pml4[511]` de las tablas de arranque) con la que llamará a la entrada (`&ap_boot_stack[AP_STACK]`, pila compartida: un AP a la vez).
- `T_ENTRY` = `0x20`: `tramp_entry`, 8 bytes; dirección de la función C a llamar (`ap_entry`).
- `T_GDT` = `0x28`: 4 descriptores (32 bytes): `0x00` nulo; `0x08` = `0x00CF9A000000FFFF` código de 32 bits plano; `0x10` = `0x00CF92000000FFFF` datos planos; `0x18` = `0x00209A0000000000` código de 64 bits.
- `T_GDT_DESC` = `0x48`: pseudo-descriptor: `.word 31` (límite) y `.long TRAMP + T_GDT` (base física).
- `T_CODE` = `0x50`: inicio de `tramp_code`.

`T_STACK`, `T_ENTRY` y `T_CR3` se rellenan después de la copia, en `smp_prepare` (`smp.c:65-69`), usando `tramp_x - ap_tramp_start` como desplazamiento.

## Funciones

### `ap_tramp_start`
`.globl ap_tramp_start`  ·  `trampoline.S:23`

**Qué hace:** primera instrucción del blob: `jmp tramp_code` (salto corto en 16 bits) para saltar el bloque de datos que sigue (`.org T_CR3` ...). Es también la referencia para calcular offsets (`smp.c` usa `ap_tramp_start`, `ap_tramp_end`). Con el vector SIPI `0x08` el AP arranca con `CS = 0x0800`, `IP = 0`, es decir en la dirección física `0x8000`.
**Modo de CPU:** real de 16 bits (`.code16`).
**Destino:** `tramp_code`.

### `tramp_cr3`
`.globl tramp_cr3`  ·  `trampoline.S:26`

**Qué hace:** campo de datos de 8 bytes (inicial 0) en el desplazamiento `0x10`. El BSP guarda aquí el CR3 de arranque (`pml4`); `tramp_prot` lo carga con `mov eax, [TRAMP + T_CR3]` (solo 32 bits: `pml4` está en `.boot_bss`, enlazada a partir de 1 MiB, o sea por debajo de 4 GiB, no «en el primer MiB»).

### `tramp_stack`
`.globl tramp_stack`  ·  `trampoline.S:27`

**Qué hace:** campo de datos de 8 bytes en `0x18`. El BSP escribe el tope de la pila inicial del AP; `tramp_long` lo carga en `rsp`.

### `tramp_entry`
`.globl tramp_entry`  ·  `trampoline.S:28`

**Qué hace:** campo de datos de 8 bytes en `0x20`. Dirección de la función C que se llama en modo largo (`ap_entry`, `void ap_entry(void)`).

### `tramp_code`
`tramp_code:` (16 bits)  ·  `trampoline.S:39`

**Qué hace:** `cli`, `cld`; `ds = cs` (para que `[T_GDT_DESC]` direccione `0x8048` con `ds = 0x800`); `lgdt [T_GDT_DESC]`; `cr0 |= 1` (PE); salto lejano con prefijo de tamaño de operando (`.byte 0x66, 0xEA`) a `0x08:(tramp_prot - ap_tramp_start + TRAMP)` (offset de 32 bits, selector de código de 32 bits plano).
**Contrato de registros:** entrada: ninguno definido por SIPI (salvo `CS`/`IP`); usa `ax`, `eax`. Salida: `eax` pisado.
**Modo de CPU:** real de 16 bits, anillo 0, interrupciones deshabilitadas, sin pila (no usa `push` ni `call`).
**Pila:** ninguna.
**Destino:** `tramp_prot`.

### `tramp_prot`
`tramp_prot:` (32 bits)  ·  `trampoline.S:53`

**Qué hace:** carga `ds`, `es`, `ss` con el selector `0x10` (datos planos); `cr4 |= 0x20` (PAE); `cr3 = [TRAMP + T_CR3]`; `IA32_EFER (0xC0000080) |= 0x900` (LME | NXE) con `rdmsr`/`wrmsr`; `cr0 |= 0x80010001` (PG | WP | PE) y salto lejano (`.byte 0xEA`, ptr16:32) a `0x18:(tramp_long - ap_tramp_start + TRAMP)`, el segmento de código de 64 bits.
**Contrato de registros:** usa `ax`, `eax`, `ecx`, `edx` (rdmsr/wrmsr); no hay entrada útil.
**Modo de CPU:** protegido de 32 bits, anillo 0, IF = 0; al activar PG pasa a modo largo (modo de compatibilidad hasta el salto lejano). Ejecuta con las tablas de arranque en mapeo identidad, por eso sigue ejecutando en `0x8xxx` tras activar paginación.
**Pila:** `ss = 0x10` cargado pero no se usa pila.
**Destino:** `tramp_long`.

### `tramp_long`
`tramp_long:` (64 bits)  ·  `trampoline.S:75`

**Qué hace:** `ds`, `es`, `ss` = `0x10`; `fs`, `gs` = 0; `rsp = [rip + tramp_stack]`, `rax = [rip + tramp_entry]` (direccionamiento relativo a rip: la copia en `0x8000` conserva la misma disposición), `ebp = 0`, `call rax`. Si la función retornara, bucle `hlt; jmp`.
**Contrato de registros:** salida hacia la función C: `rsp` = tope de pila compartida; `rbp` = 0; sin argumentos.
**Modo de CPU:** 64 bits, anillo 0, IF = 0, tablas de arranque.
**Pila:** `ap_boot_stack` (compartida por todos los AP, se arranca de a uno).
**Destino:** `ap_entry` (`smp.c`), que cambia a `kernel_cr3` y luego salta con `call_on_stack` a `ap_main` con una pila por CPU.

### `ap_tramp_end`
`.globl ap_tramp_end`  ·  `trampoline.S:89`

**Qué hace:** etiqueta tras el último byte del blob; `smp_prepare` calcula la longitud copiada como `ap_tramp_end - ap_tramp_start` y comprueba con `KASSERT(len <= 4096)` que cabe en una página.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
