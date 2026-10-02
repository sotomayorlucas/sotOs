---
tipo: referencia-codigo
area: nucleo-generico
fuente: sotkernel/core/bootalloc.h
tags: [referencia, codigo, nucleo-generico]
estado: completo
---

# core/bootalloc.h

**Propósito del archivo:** interfaz del asignador «bump» de arranque. El anillo 0 no asigna NADA después de `boot_handoff()`: todo objeto posterior sale de un retype sobre un untyped. Llamar `boot_alloc` tras el handoff es un `KASSERT`. Implementación en [[bootalloc.c]].

## Estructuras y constantes
- `BOOT_VIRT_OFFSET` (0 por omisión, redefinible): lo que hay que sumar a una dirección física para obtener un puntero (el mapa directo, en el kernel; 0 en hosted).

## Funciones
Archivo sin cuerpos: sólo prototipos de `bootalloc_init(base, end)` (límites FÍSICOS), `boot_alloc(size, align)` (devuelve memoria en cero; panic al agotarse o tras el handoff), `boot_handoff()` (congela para siempre), `boot_frozen()` y `bootalloc_mark()` (primer byte físico no entregado). Cada una está documentada en [[bootalloc.c]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Modelo de capacidades]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
