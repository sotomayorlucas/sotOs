---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/root/start.S
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# root/start.S

**Propósito del archivo:** entrada de la tarea raíz y del micro-benchmark ([[root-root_main.c]], [[root-root_bench.c]]): ambos se enlazan con este `start.o` (ver `tools/build_root.sh` y `build_bench.sh`). Intel syntax, 64 bits, anillo 3. A diferencia de [[rt-src-crt0.S]], la raíz no tiene pila de arranque de argv/envp: el kernel pasa el puntero a la información de arranque.

## Funciones

### `_start`
`.globl _start`  ·  `root/start.S:4`

**Qué hace:** `and rsp, -16` (alinea la pila a 16), `call _start_c`. Si `_start_c` volviera: `ud2` y un `jmp` en bucle (nunca debería, `_start_c` termina con `sot_exit`).
**Contrato de registros:** entrada: `rdi` = puntero a `struct sot_bootinfo` y una pila válida (lo dice el comentario del código); `rdi` pasa intacto a `_start_c(const struct sot_bootinfo *bi)`. No retorna.
**Modo de CPU / pila:** 64 bits, anillo 3; pila de la raíz (`SOT_ROOT_STACK_TOP`, 16 páginas, según `abi.h`).
**Salta a:** `_start_c` de `root_main.c` o `root_bench.c`.
**Notas:** el `call` deja `rsp % 16 == 8` en la entrada de `_start_c` (ABI SysV). Es el símbolo `ENTRY(_start)` de [[root-root.ld]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
