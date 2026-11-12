---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/kstring.h
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/kstring.h

**Propósito del archivo:** declara las tres funciones de memoria que usa el núcleo genérico (`memset`, `memcpy`, `memmove`). En el kernel las provee [[string.c]]; en los tests hosted, la libc.

## Estructuras y constantes
Ninguna.

## Funciones
Sólo prototipos (sin cuerpo): `void *memset(void *, int, size_t)`, `void *memcpy(void *, const void *, size_t)`, `void *memmove(void *, const void *, size_t)`. Semántica en [[string.c]]. Incluye `<stddef.h>`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
