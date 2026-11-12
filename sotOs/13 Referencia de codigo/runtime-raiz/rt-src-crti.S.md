---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/src/crti.S
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/src/crti.S

**Propósito del archivo:** abre las funciones `_init` y `_fini` (prólogo). Cada una es una función partida entre `crti.o`, los fragmentos `.init`/`.fini` de otros objetos y `crtn.o` ([[rt-src-crtn.S]]), que cierra el epílogo; el enlazador las une en ese orden (el orden de enlace lo fija la regla de enlace de musllibc (`musllibc_set_environment_flags`, fuera de este árbol); `rt/CMakeLists.txt` solo produce `crt0.o`/`crti.o`/`crtn.o` y dice que esa regla envuelve cada programa con ellos). `run_constructors`/`run_destructors` de [[rt-src-start.c]] las llaman. Código de 64 bits en anillo 3.

## Funciones

### `_init`
`.global _init` (sección `.init`)  ·  `rt/src/crti.S:3`

**Qué hace:** prólogo: `pushq %rbp; movq %rsp, %rbp`. Sin epílogo propio: el `leave; ret` lo aporta `crtn.S`; sin él, ejecutar `_init` sólo con este archivo caería en lo que siga en `.init`.
**Contrato de registros:** sin argumentos; preserva `rbp` (lo guarda en pila; lo restaura el `leave` de crtn).
**Pila:** la del hilo. **Salta a:** el resto de `.init` y finalmente `ret` de crtn.

### `_fini`
`.global _fini` (sección `.fini`)  ·  `rt/src/crti.S:9`

**Qué hace:** igual que `_init` pero en `.fini`: `pushq %rbp; movq %rsp, %rbp`. El epílogo está en `crtn.S`.
**Contrato / pila / salto:** como `_init`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
