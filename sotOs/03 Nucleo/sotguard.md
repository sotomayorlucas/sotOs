---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotguard, anomaly]
estado: completo
---

# sotguard · motor de políticas

**sotguard** (`src/sotguard/`) es el motor de políticas de seguridad que puntúa eventos y emite **veredictos de sospecha** → `target_tier`.

## Los dos archivos

| Archivo | Qué hace |
|---|---|
| `event_bus.c` | anillo estático sin locks (orch es single-threaded); cada `emit` se espeja al WAL de sotfs (`sotfs_wal_log_anomaly_ev`) |
| `policy_engine.c` | máquina de estados por-pid + reglas de correlación |

## Las funciones

```c
int sotguard_emit(...);
int sotguard_recent(...);
int sotguard_engine_eval(/* eventos recientes */);
```

## Reglas de correlación

- **burst-write** — ráfaga de escrituras.
- **canary-read** — lectura de contenido canary (el atacante tocó el señuelo).
- **recon→exfil** — reconocimiento seguido de exfiltración.
- **forkbomb** — abuso de fork (lo contiene [[04 LucAs/anomaly + antidos|antidos]]).

## Scoring (ejemplo)

`recon` (lectura de `passwd`/`maps`) suma +5; los umbrales mapean a `target_tier`. La tabla de contexto cubre 16 pids.

## Fase actual

- **Fase 3 (observación)**: `orch/sotguard_pump.c` hace poll del anillo y loguea el veredicto; la promoción de tier sigue inline en los sitios de trigger.
- **Fase 4 (futuro)**: la promoción se moverá al pump.

> El motor **no se suscribe** al anillo (el caller lo invoca) — sin malloc/bloqueo. La promoción real la hace [[04 LucAs/anomaly + antidos|anomaly]], no sotguard.

Ver [[04 LucAs/anomaly + antidos|anomaly]], [[05 sotfs/wal|WAL]], [[orch]].
