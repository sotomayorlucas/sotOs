---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/build_root.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/build_root.sh

**Propósito del archivo:** compila el root task (el primer programa de usuario) como ELF64 estático.

**Argumentos:** `build_root.sh [out.elf]` (por defecto `/tmp/sotk-root.elf`).
**Qué hace:** desde `sotkernel/`, compila `root/start.S` y `root/root_main.c` con `clang -target x86_64-unknown-none-elf -ffreestanding -fPIE -mno-red-zone -mno-sse -mno-mmx -mno-avx -fno-stack-protector -fno-builtin -Wall -Wextra -Werror -Wvla -O2 -Iinclude -Ilibsot` y enlaza con `ld -T root/root.ld -z max-page-size=4096 -nostdlib -static`. Imprime `built <out> (<bytes> bytes)`.
**Qué comprueba:** que el root task compile sin advertencias.
**Usada por:** [[tools-qemu_test.sh]] (para los casos de root task y los ELF hostiles) y las pruebas de arranque.
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
