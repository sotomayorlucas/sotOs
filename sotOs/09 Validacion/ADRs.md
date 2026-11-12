---
tipo: referencia
area: validacion
tags: [validacion, adr, decisiones]
estado: completo
---

# ADRs · decisiones de arquitectura

Las decisiones de arquitectura están en `docs/decisions/*.md` (formato ADR).

## Índice

| ADR | Decisión |
|---|---|
| `0001` | usar **seL4** como base de kernel *(histórico: reemplazado por sotKernel)* |
| `0002` | **libsel4 crudo**, sin framework *(histórico: hoy libsot)* |
| `0003` | **STO** como abstracción central |
| `0004` | **OCC** (optimistic concurrency) en vez de locking |
| `0005` | **Isabelle, no Coq** |
| `0006` | alcance de **cap_ext v1** |
| `0007` | specs **manuales** en Isabelle |
| `0008` | heredar **tests y patrones, no código** |

Cada ADR explica el contexto, la decisión y las consecuencias. Ver `docs/decisions/README.md`.

Ver [[09 Validacion/Gates|Gates]], [[02 Arquitectura/Arquitectura general|Arquitectura]].
