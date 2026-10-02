---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/acpi.h
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/acpi.h

**Propósito del archivo:** declara lo mínimo de ACPI: la búsqueda de CPU y el I/O APIC vía MADT. Implementación en [[x86_64-acpi.c]]. No define funciones inline ni macros tipo función.

## Estructuras y constantes
- `acpi_ioapic_addr`, `acpi_ioapic_gsi_base` (`extern uint32_t`): primer I/O APIC de la MADT (dirección física MMIO y GSI base); 0 en la dirección = ninguno. Los escribe `acpi_find_cpus`, los lee `ioapic_ready` ([[x86_64-irq.c]]).

## Funciones
Este encabezado no define cuerpos de función. Declara `acpi_find_cpus(uint64_t rsdp_hint, uint32_t *apic_ids, unsigned max)`, documentada en [[x86_64-acpi.c]]. Contrato declarado: llena `apic_ids` con los procesadores habilitados y devuelve cuántos (0 = sin MADT); debe correr mientras el mapa de identidad de arranque siga vivo.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
