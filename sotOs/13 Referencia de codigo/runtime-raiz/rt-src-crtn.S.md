---
tipo: referencia-codigo
area: runtime-raiz
fuente: sotkernel/rt/src/crtn.S
tags: [referencia, codigo, runtime-raiz]
estado: completo
---

# rt/src/crtn.S

**Propósito del archivo:** cierra `_init` y `_fini` que abre [[rt-src-crti.S]]. No define etiquetas ni símbolos globales: son bytes que continúan los cuerpos de funciones ya empezadas; por eso este archivo no tiene secciones de función (el verificador de cobertura cuenta 0).

## Contenido
- En `.init`: `leave; ret`: deshace el `push rbp; mov rbp, rsp` de `_init` y retorna a quien la llamó (`run_constructors` en [[rt-src-start.c]]).
- En `.fini`: `leave; ret`, igual para `_fini` (llamada por `run_destructors`).

Modo de CPU: 64 bits, anillo 3; no toca otros registros que `rsp`/`rbp`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[03 Nucleo/root|root]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
