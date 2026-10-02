---
tipo: referencia-codigo
area: x86-cpu-smp
fuente: sotkernel/core/arch/x86_64/sync.h
tags: [referencia, codigo, x86-cpu-smp]
estado: completo
---

# core/arch/x86_64/sync.h

**Propósito del archivo:** bandera de interrupciones y declaración del BKL y del protocolo de shootdown. Implementación en [[x86_64-bkl.c]]. Nota del encabezado: la entrada de syscall corre con IF=0 (SFMASK), así que `bkl_lock` deshabilita interrupciones por sí mismo y, mientras gira, sondea el buzón (regla I6).

## Estructuras y constantes
Ninguna.

## Funciones

### `cpu_relax`
`static inline void cpu_relax(void)`  ·  `sync.h:7`

**Qué hace:** `pause` con clobber `"memory"` (pista de espera activa y barrera de compilador). **La usan:** `bkl_lock`, [[x86_64-smp_stress.c]].

### `irq_enable`
`static inline void irq_enable(void)`  ·  `sync.h:8`

**Qué hace:** `sti` con clobber `"memory"`. Las interrupciones se habilitan tras la instrucción siguiente. **La usan:** `killer`, `worker`, `smp_stress_bsp`.

### `irq_disable`
`static inline void irq_disable(void)`  ·  `sync.h:9`

**Qué hace:** `cli` con clobber `"memory"`. **La usan:** `bkl_lock`.

Declaradas aquí y documentadas en [[x86_64-bkl.c]]: `bkl_lock`, `bkl_unlock`, `shootdown_serve(struct percpu *)` ("cuerpo del manejador: estado per-CPU y un ack atómico, nada más") y `shootdown_post(void)` (bajo el BKL, tras `k_arena_kill()`, publica a cada CPU congelada).

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
