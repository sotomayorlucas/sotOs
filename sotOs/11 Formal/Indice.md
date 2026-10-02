---
tipo: referencia
area: formal
tags: [formal, hoare, invariantes]
estado: completo
---

# Especificación formal · triplas de Hoare e invariantes

Esta sección documenta el **comportamiento** y la **demostración de funcionamiento** de los algoritmos clave de sotOs: precondición/postcondición (triplas de Hoare `{P} f {Q}`), **invariantes de bucle** e **invariantes de estructura de datos**.

> [!note] Convención de notación
> - `{P} f {Q}` — tripla de Hoare: si `P` vale antes de `f`, entonces `Q` vale después.
> - `inv:` — invariante de bucle (vale antes de cada iteración y al terminar).
> - `I_<x>` — invariante de estructura de datos (vale tras cada operación que muta `<x>`).
> - `⊢` — «se cumple que».

Estas specs son el puente entre el **código** (las notas de `03`–`08`) y la **verificación formal** ([[09 Validacion/TLA+ e Isabelle|TLA+ e Isabelle]]). Donde TLA+ modela la *familia* de defectos, aquí se documenta el *contrato* de cada función.

## Las specs

| Nota | Qué especifica |
|---|---|
| [[11 Formal/VAD|VAD]] | el asignador/liberador de memoria + la máquina de estados de placeholders |
| [[11 Formal/Wait|Wait]] | el wait de dos fases (atomicidad de WaitAll) |
| [[11 Formal/Mapper|Mapper]] | el respaldo del kernel (reservas y páginas) |
| [[11 Formal/Exportaciones PE|Exportaciones PE]] | la búsqueda binaria de exportaciones + la tabla ordenada |
| [[11 Formal/WAL|WAL]] | el write-ahead log (integridad de frames) |

## Relación con la verificación existente

- `formal/tla/CSpaceLifecycle.tla` — el ciclo de vida de cslots (Teorema 1), espejo ejecutable en `include/orch/cap_invariants.h`.
- `formal/tla/ThreadFacts.tla` — la *familia* «un hecho de un nivel guardado en un campo de otro» (5 instancias en un día).
- `formal/tla/STO.tla` — el protocolo STO.

> El patrón que TLA+ encontró cinco veces en un día es el mismo que las invariantes de aquí evitan por diseño: **un solo dueño por hecho**, estado *derivado* en vez de *guardado dos veces*.
- `sotkernel/core/cbmc_delete.c` — L1 dirigido de `k_delete` (cadena de tres capacidades, cualquier víctima); rechaza `MUT_DELETE_ORPHANS`. Detalle en [[03 Nucleo/sotKernel y libsot|sotKernel y libsot]].

Ver [[08 daVE/vm-vad|vm-vad]], [[08 daVE/sync|sync]], [[08 daVE/mapper|mapper]], [[08 daVE/pe-loader|pe-loader]], [[05 sotfs/wal|wal]].

**El código verificado y sus arneses:** el modelo que CBMC recorre está en [[kern.c]] y [[arena.c]]; los arneses, en [[cbmc_step.c]] (paso inductivo) y [[cbmc_delete.c]] (dirigido); la especificación ejecutable y su fuzz diferencial, en [[spec-arena_spec.py]] y [[spec-difftest.py]] · [[Referencia de codigo|referencia de código]].
