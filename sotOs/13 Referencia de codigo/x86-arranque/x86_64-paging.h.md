---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/paging.h
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/paging.h

**Propósito del archivo:** interfaz de las tablas de páginas del kernel («W^X por construcción y un auditor que lo verifica»). Implementación en [[x86_64-paging.c]]. Sin funciones definidas; solo declaraciones.

## Estructuras y constantes

- `struct wx_report`: `leaves` (hojas presentes visitadas por el auditor) y `writable_exec` (hojas con permisos efectivos de escritura y ejecución a la vez; debe ser 0).
- Declaraciones: `wx_audit(uint64_t cr3, struct wx_report *)`; `paging_map_mmio_range(uint64_t phys, uint64_t bytes)` (rango de memoria de dispositivo, sin caché, devuelve la dirección virtual de `phys`); `paging_map_mmio(uint64_t phys)` (una página de MMIO, supervisor y NX, sin caché, en el mapa directo); `paging_init(void)` (reemplaza el mapeo de arranque por tablas W^X y cambia a ellas).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
