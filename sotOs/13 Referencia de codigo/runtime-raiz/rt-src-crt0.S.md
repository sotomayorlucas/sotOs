---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/src/crt0.S
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/src/crt0.S

**Propósito del archivo:** punto de entrada de todo programa de usuario que no es la tarea raíz. Código de 64 bits en anillo 3, sintaxis AT&T, sección `.text`. El kernel (o el cargador) arranca el hilo con `rsp` apuntando a `argc` (formato de `sot/stack.h`). Salta a C: [[rt-src-start.c]].

## Funciones

### `_start`
`.global _start`  ·  `rt/src/crt0.S:4`

**Qué hace:** pone `ebp` en 0 (marca el fin de la cadena de marcos, para backtraces), copia `rsp` a `rdi` (primer argumento, el puntero a `argc`, que recibe `sotrt_start_c`), alinea `rsp` a 16 con `andq $-16, %rsp` y hace `call sotrt_start_c`. Si por algún motivo volviera, queda en un bucle `1: jmp 1b`.
**Contrato de registros:** entrada: `rsp` = dirección de `argc` (la pila de arranque); el resto de registros es lo que deje el kernel (no se usan). Salida: no retorna. `rdi` = pila original; `rbp` = 0.
**Modo de CPU / pila:** 64 bits, anillo 3, usa la pila del hilo (la misma de arranque: los datos de arranque quedan por encima de `rsp` alineado, así que `rdi` sigue apuntándolos).
**Salta a:** `sotrt_start_c` (nunca vuelve; la salida real es `SOT_SYS_EXIT` en `sotrt_exit`).
**Notas:** el `call` empuja la dirección de retorno, de modo que en la entrada de `sotrt_start_c` `rsp % 16 == 8` como pide la ABI SysV. La tarea raíz usa otra entrada: [[root-start.S]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
