---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/build_kernel.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/build_kernel.sh

**Propósito del archivo:** compila la imagen freestanding del kernel (ELF64 con nota PVH, arranca con `qemu -kernel`). Es la base de casi todas las demás herramientas ([[tools-qemu_test.sh]], [[tools-make_baremetal_iso.sh]], [[tools-sotk_image.sh]], [[tools-bench_guest_syscall.sh]]).

**Argumentos:** `build_kernel.sh [out.elf] [flags extra de clang...]` (por defecto `/tmp/sotk.elf`; por ejemplo `-DSELFTEST_PANIC`). Variables de entorno: `SOTK_MEM_PAGES` (1024), `SOTK_MAX_CAPS` (2048), `SOTK_ARENA_MAX` (64), `SOTK_ROOT_SLOTS` (1024), `SOTK_EXTRA` (flags adicionales); fijos `-DMAX_SLEEP=16` y `-DBOOT_VIRT_OFFSET=0xFFFF800000000000ULL`.
**Qué hace:** `cd core/`; compila con `clang -target x86_64-unknown-none-elf -ffreestanding -fno-pic -fno-pie -mno-red-zone -mno-sse -mno-mmx -mno-avx -mcmodel=kernel -fno-stack-protector -fno-builtin -Wall -Wextra -Werror -Wvla -Wframe-larger-than=1024 -O2` cada uno de los fuentes de una lista fija (`arch/x86_64/*.S|c`, `string.c`, `arena.c`, `kern.c`, `kprintf.c`, `bootalloc.c`) a objetos en un directorio temporal (se borra al salir) y enlaza con `ld -T arch/x86_64/linker.ld -z max-page-size=4096 -nostdlib -static`. Imprime `built <out> (<bytes> bytes)`.
**Qué comprueba / defecto que detecta:** que el kernel compile sin advertencias (`-Werror`), sin VLAs (`-Wvla`) y con frames de pila < 1024 bytes (`-Wframe-larger-than`). Códigos: `set -euo pipefail`, cualquier fallo de compilación o enlace aborta.
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
