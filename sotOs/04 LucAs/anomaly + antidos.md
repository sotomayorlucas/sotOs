---
tipo: componente
area: lucas
tags: [componente, lucas, anomaly, seguridad]
estado: completo
---

# anomaly + antidos

Dos defensas: el **escalado de tier por sospecha** y la **cuarentena de fork-bombs**.

## `anomaly.c` — emisor de eventos (en LucAs)

```c
int anomaly_forward_sync(lucas_state_t *st, uint32_t kind, uint32_t magnitude);
int anomaly_apply_reply_tier(lucas_state_t *st, uint32_t tier);
```

- Forwarder síncrono `(kind, magnitude)` hacia el proceso externo de anomaly (Spec B reply-driven).
- Recibe por reply el **tier autoritativo** y lo aplica — **nunca downgrade**.

## `antidos.c` — cuarentena de fork-bombs

```c
int lucas_antidos_quarantine(lucas_state_t *st);
```

Ante abuso de fork: promueve a Tier-2, suspende el subárbol de TCBs, marca `marked_for_teardown`, y reapea vía `exit_group(137)`.

## El proceso `anomaly` (externo, `src/anomaly/main.c`)

- Recibe `ORCH_OP_ANOMALY_EVENT`, evalúa reglas con un **score ponderado** (T1=20→Tier 1, T2=40→Tier 2).
- Los eventos **síncronos** (WRITE/UNLINK/CRED/EXEC) responden el tier en `MR(0)`.
- Los **asíncronos** (NET/CURVATURE/DNS/TCP_OPEN/MSYSCALL) promueven vía `ORCH_OP_PROMOTE_TIER`.

> La decisión de escalado vive **fuera de orch** para evitar deadlock. La fallback es `procd OP_SET_TIER / OP_REBIND_FUNCTOR`.

## El flujo

```mermaid
sequenceDiagram
    participant L as LucAs
    participant A as anomaly (proceso)
    participant P as procd
    L->>A: anomaly_forward_sync(kind, magnitude)
    A->>A: score ponderado
    A-->>L: reply tier autoritativo
    L->>L: anomaly_apply_reply_tier (nunca downgrade)
    A->>P: OP_SET_TIER / OP_REBIND_FUNCTOR
```

Ver [[Tiers y STAR (funtores)]], [[03 Nucleo/sotguard|sotguard]], [[Modelo de amenaza]].
