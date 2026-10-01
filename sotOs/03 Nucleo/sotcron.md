---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotcron]
estado: completo
---

# sotcron · cron

**sotcron** (`src/sotcron/`) es el scheduler de timers estilo systemd. Es un proceso Path D con un loop de poll **nunca bloqueante**.

## Responsabilidad

- **Walk de timers** (1 s) + handlers de consulta en el mismo loop `sot_msg_nbrecv`.
- **Parsear** `OnCalendar=*-*-* HH:MM:SS` y `OnUnitActiveSec=<N>(s|min|h|d)`.
- **Disparar** a sotinit vía `SOTINIT_OP_ACTIVATE`.

## Archivos clave

| Archivo | Qué hace |
|---|---|
| `main.c` | entry + poll loop (`sot_msg_nbrecv` con badge gating) |
| `calendar.c` | `sotcron_parse_on_calendar`, `sotcron_compute_next_calendar` |
| `scan.c` | timers embebidos (`demo-tick.timer` → 30 s) |
| `queries.c` | `SOTCRON_OP_LIST` / `FIRE_NOW` |
| `tsc.c` | `sotcron_tsc_now`, `sotcron_tsc_calibrate` (fallback 2.4 GHz) |
| `sotfs_scan.c` | stubs de persistencia (backdoor.timer "never-fire") |

## IPC

| Opcode | Acción |
|---|---|
| `SOTCRON_OP_LIST` / `FIRE_NOW` | operador |
| `SOTINIT_OP_ACTIVATE` | dispara un servicio |

## El porqué del poll no bloqueante

> El loop **nunca** bloquea: combina el walk de timers con los handlers de consulta. Un `sot_msg_recv` bloqueante dejaría los timers sin disparar mientras espera un mensaje que no llega.

## La persistencia "never-fire"

`sotfs_scan.c` registra `next_fire_tsc = UINT64_MAX` para paths nunca disparados (backdoor.timer) — hace **visible** (audit) la política de persistencia "nunca dispara", en vez de callarla.

Ver [[sotinit]], [[procd]], [[root]].
