---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/apic.h
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/apic.h

**Propósito del archivo:** interfaz del x2APIC (por MSR, sin mapeo MMIO). Implementación en [[x86_64-apic.c]]. No define funciones inline ni macros tipo función.

## Estructuras y constantes
- `IPI_INIT` = `(5u << 8 | 1u << 14)`: ICR low para entrega INIT (delivery mode 5 en bits 10:8) con nivel assert (bit 14).
- `IPI_STARTUP` = `(6u << 8 | 1u << 14)`: SIPI (modo 6, assert); el vector de página (dirección/4096) va en los bits 7:0, se le hace OR en la llamada (`IPI_STARTUP | SIPI_VECTOR`, ver [[x86_64-smp.c]]).

## Funciones
Sin cuerpos de función. Declara `x2apic_init` (0 = habilitado, -1 = sin x2APIC), `apic_id`, `apic_ipi`, `apic_eoi` y `pic_disable` (remapea y enmascara los 8259, una vez, antes de `sti`), todas documentadas en [[x86_64-apic.c]].

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
