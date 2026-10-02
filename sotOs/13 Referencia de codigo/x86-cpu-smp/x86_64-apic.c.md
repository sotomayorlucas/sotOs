---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/apic.c
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/apic.c

**Propósito del archivo:** acceso al APIC local en modo x2APIC (interfaz por MSR, sin MMIO), envío de IPI, EOI y desactivación de los PIC 8259 heredados. Anillo 0; lo usan el arranque ([[x86_64-smp.c]]), el temporizador del planificador, y el protocolo de IPI ([[x86_64-bkl.c]]). Máquinas solo-xAPIC no están soportadas.

## Estructuras y constantes
- `MSR_X2APIC_EOI` = `0x80B`, `MSR_X2APIC_SVR` = `0x80F`, `MSR_X2APIC_ICR` = `0x830` (`apic.c:6-8`): MSR del x2APIC (EOI, registro de vector espurio, Interrupt Command Register de 64 bits).
- `MSR_APIC_BASE` (de [[x86_64-cpu.h]]): MSR `0x1B`; bit 11 = enable global, bit 10 = modo x2APIC.

## Funciones

### `x2apic_init`
`int x2apic_init(void)`  ·  `apic.c:12`

**Qué hace:** consulta CPUID leaf 1; si `ECX` bit 21 (x2APIC) no está, imprime «apic: this CPU has no x2APIC ... the kernel needs it, stopping» y devuelve -1. Si está, lee `MSR_APIC_BASE`; si el bit 11 (APIC habilitado) está en 0, lo habilita con un primer `wrmsr` (el manual de Intel no permite pasar de «APIC deshabilitado» directo a modo x2APIC); luego un segundo `wrmsr(MSR_APIC_BASE, rdmsr(...) | bit11 | bit10)` (habilitado + modo x2APIC) y escribe `0x1FF` en el SVR (bit 8 = habilitación por software, vector espurio `0xFF`).
**Parámetros:** ninguno.
**Devuelve:** 0 = x2APIC habilitado en esta CPU; -1 = la CPU no tiene x2APIC (ya avisó por consola).
**Estado que toca:** MSR `0x1B` y `0x80F` de la CPU actual.
**Precondiciones e invariantes:** es idempotente (el planificador la vuelve a llamar con `KASSERT(x2apic_init() == 0)`). Cada CPU debe llamarla para sí misma.
**Usa:** `cpuid`, `rdmsr`, `wrmsr`, `kprintf` · **La usan:** `smp_start`, `ap_main` ([[x86_64-smp.c]]), `sched.c`.

### `apic_id`
`uint32_t apic_id(void)`  ·  `apic.c:34`

**Qué hace:** devuelve el x2APIC ID de la CPU actual leyendo CPUID leaf `0xB`, `EDX` (`r[3]`).
**Devuelve:** el ID de 32 bits.
**Estado que toca:** ninguno.
**Precondiciones e invariantes:** se puede llamar ANTES de habilitar el APIC (una AP arranca con él apagado y `rdmsr 0x802` daría #GP); por eso no usa el MSR.
**Usa:** `cpuid` · **La usan:** `ap_entry`, `smp_start` ([[x86_64-smp.c]]), `ioapic_ready`, `rte_write` ([[x86_64-irq.c]]).

### `apic_ipi`
`void apic_ipi(uint32_t dest, uint32_t icr_low)`  ·  `apic.c:43`

**Qué hace:** escribe en el ICR el valor `(dest << 32) | icr_low` en un único `wrmsr` (en x2APIC un solo write de 64 bits envía la IPI).
**Parámetros:** `dest` — x2APIC ID destino · `icr_low` — vector (bits 7:0), modo de entrega, nivel, etc. (p. ej. `IPI_INIT`, `IPI_STARTUP|vec`, o un número de vector para una IPI fija).
**Devuelve:** nada.
**Estado que toca:** MSR `0x830`.
**Usa:** `wrmsr` · **La usan:** `smp_start` ([[x86_64-smp.c]]), `shootdown_post` ([[x86_64-bkl.c]]).

### `apic_eoi`
`void apic_eoi(void)`  ·  `apic.c:49`

**Qué hace:** escribe 0 en el MSR EOI `0x80B`.
**Estado que toca:** el ISR del APIC local de la CPU actual.
**Usa:** `wrmsr` · **La usan:** `shootdown_ipi` ([[x86_64-bkl.c]]), `irq_dispatch` ([[x86_64-irq.c]]), manejador del temporizador.

### `pic_disable`
`void pic_disable(void)`  ·  `apic.c:60`

**Qué hace:** reinicializa los dos 8259 por puertos: ICW1 `0x11` (init, ICW4 requerido) a `0x20`/`0xA0`; ICW2 offsets `0x20` (maestro) y `0x28` (esclavo); ICW3 `0x04`/`0x02` (cascada); ICW4 `0x01` (modo 8086); luego máscara `0xFF` en ambos (todas las líneas enmascaradas). Motivo (comentario): los PIC arrancan mapeados sobre los vectores 8..15 (excepciones de CPU) y el PIT ya corre; sin esto el primer `sti` entregaría el "vector 8" y la IDT lo leería como doble falta.
**Estado que toca:** puertos `0x20/0x21/0xA0/0xA1`.
**Precondiciones e invariantes:** llamar una sola vez, antes de cualquier `sti`.
**Usa:** `outb` · **La usan:** `main.c` (arranque).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
