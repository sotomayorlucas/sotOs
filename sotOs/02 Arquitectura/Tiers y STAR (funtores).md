---
tipo: concepto
area: arquitectura
tags: [concepto, arquitectura, engaño, tiers]
estado: completo
---

# Tiers y STAR (funtores)

Cada sotBox corre en un **tier** que define qué tan real es su vista del sistema. El cambio de tier es **STAR**: un *swap de puntero* entre funtores categóricos, instantáneo e invisible.

## Los funtores

| Functor | Tier | Qué experimenta el proceso |
|---|---|---|
| `F_0` (identidad) | **Tier 0** | syscalls reales, estado real. El default. |
| `F_1` (silenciado) | **Tier 1** | las escrituras se revierten en silencio; el binario cree que tuvieron éxito |
| `F_2` (aislado) | **Tier 2** | las lecturas devuelven contenido **canary** (p.ej. un `/etc/passwd` fabricado, AWS keys plantadas) en vez del estado real |
| `F_0e` (egress real) | Tier 0 + egress | salida de red real autorizada |

```mermaid
stateDiagram-v2
    [*] --> Tier0: F_0 (identidad)
    Tier0 --> Tier1: F_1 (silenciado)
    Tier1 --> Tier2: F_2 (aislado)
    Tier2 --> Tier0: nunca downgrade automático
```

## La mecánica

- **Transición = reasignación de puntero.** `lucas_set_tier` intercambia el functor; no se recompila ni se migra nada.
- **Nunca se *promueve* un sotBox *trusted*.** `lucas_set_tier` se niega a degradar lo que el operador marcó como confiable.
- **Escalamiento reply-driven.** El proceso externo `anomaly` responde con el tier *autoritativo* y se aplica — nunca se hace *downgrade*.

## Por qué funciona

El functor es un **funtor Graph→Graph**: transforma el grafo del estado (archivos, procesos, red) que el invitado observa. El invitado no tiene forma de distinguir `F_0` de `F_2` porque toda su interfaz con el mundo pasa por el functor.

Ver [[04 LucAs/persona_session + functor|functor]], [[04 LucAs/cow_overlay|cow_overlay]], [[04 LucAs/anomaly + antidos|anomaly]].
