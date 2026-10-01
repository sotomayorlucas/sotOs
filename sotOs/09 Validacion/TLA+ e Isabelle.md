---
tipo: referencia
area: validacion
tags: [validacion, formal, tla]
estado: completo
---

# TLA+ e Isabelle · verificación formal

sotOs tiene **verificación formal** en dos frentes: TLA+ (activo) e Isabelle/HOL (pendiente).

## TLA+

En `formal/tla/`:

| Modelo | Qué modela |
|---|---|
| `STO.tla` | el protocolo STO en abstracción (TLC) |
| `CSpaceLifecycle.tla` | ciclo de vida de los cslots de reply (Teorema 1) — cada acción cita `archivo:línea` |
| `ThreadFacts.tla` | la *familia* de defectos "un hecho de un nivel guardado en un campo de otro" |

### Comandos

```bash
just verify                    # STO.tla
just verify-cspace             # Teorema 1a-1f · exhaustivo
just verify-cspace-regression  # prueba de que los invariantes tienen filo
just verify-threadfacts        # 33 estados · falla en 3 con el campo compartido
```

### El porqué del `-regression`

> Un invariante vacío también se verifica. El regression corre el modelo con `WakeGuardIsPerThread = FALSE` (el mecanismo anterior) y **exige** que TLC encuentre el contraejemplo — eso distingue "verificado" de "no encontró nada".

## Espejo ejecutable

`include/orch/cap_invariants.h` — los mismos invariantes como chequeos en orch (`sotos_cap_alloc/release/check`), pegados al `sot_msg_send` que vigilan.

## Isabelle/HOL

Pendiente: definir sobre sotKernel (ADR-0004/0007 eran de la etapa seL4). Ver `formal/README.md`.

Ver [[09 Validacion/Gates|Gates]], [[09 Validacion/ADRs|ADRs]].
