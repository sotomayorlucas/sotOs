---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/build_bench.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/build_bench.sh

**Propósito del archivo:** compila el root task de benchmark (`root/root_bench.c`) como ELF64 estático; misma receta que [[tools-build_root.sh]] pero con otro fuente principal.

**Argumentos:** `build_bench.sh [out.elf]` (por defecto `/tmp/sotk-bench.elf`).
**Qué hace:** compila `root/start.S` y `root/root_bench.c` con los mismos flags que `build_root.sh` y enlaza con `root/root.ld`. Imprime `built <out> (<bytes> bytes)`.
**Notas:** el comentario de la segunda línea del script dice "Build the root task... Usage: build_root.sh" (copiado de `build_root.sh`); el uso real es `build_bench.sh`.
**Usada por:** [[tools-bench_guest_syscall.sh]], [[tools-make_baremetal_iso.sh]], [[tools-baremetal_boot_test.sh]].
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
