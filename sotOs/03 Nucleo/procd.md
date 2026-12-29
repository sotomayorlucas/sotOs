---
tipo: componente
area: nucleo
tags: [componente, nucleo, procd]
estado: completo
---

# procd · process server

**procd** (`src/procd/`) es la **fuente de verdad** de la tabla de procesos. Posee la composición autoritativa de cada proceso (TCB + CSpace + VSpace + **tier** + **functor**) y actúa de *policy gate* para mutaciones de tier desde anomaly.

## Responsabilidad

- **Accounting** de procesos: slot, `synthetic_pid`, tier, functor, pledge. La mecánica del kernel queda en orch.
- **Event ring**: anillo SPSC en SHM que publica `PROC_BORN/EXITED/SIGCHLD/REAPED` a los lectores (orch, lucas, anomaly).
- **Testigo**: una UART que es solo suya (`0x2F0`): cada cambio de tier sale de la máquina antes de anotarse y acusarse, y el resumen SHA-256 encadenado del detalle de orch, después (`witness.c`, ADR 0013).
- **WAL mirror**: espeja las mutaciones de procesos al WAL de sotfs (`procd_mut` es *audit trail forward-only*, no fuente de restauración).

## Archivos clave

| Archivo | Qué hace |
|---|---|
| `main.c` | dispatcher IPC (`sot_msg_recv`) |
| `handlers_lifecycle.c` | `OP_SPAWN/FORK/EXIT/WAIT/EXEC` |
| `event_ring.c` | anillo de eventos (`head_seq` atómico, `OVERFLOW` > N/2) |
| `table.c` | slot allocator de procs/threads (slot 0 = "no parent", pid monotónico) |
| `witness.c` | el testigo: la UART propia y sus líneas |
| `shm_init.c` | init de la SHM + anillo (`PROCD_SHM_MAGIC`) |

## IPC

| Opcode | Acción |
|---|---|
| `OP_SPAWN/FORK/EXIT/WAIT/EXEC` | ciclo de vida |
| `OP_SET_TIER` / `OP_REBIND_FUNCTOR` | escalado de tier (desde anomaly) |

## El porqué del event ring

> procd es el único escritor; los lectores (orch, lucas, anomaly) usan **seqlock** y su propio cursor. `OVERFLOW` al superar N/2 — un lector lento no debe frenar al escritor.

## La distinción audit trail vs. restauración

> Los registros `procd_mut` son **audit trail forward-only**: `procd_wal_replay` es *intencionalmente no-op* (la tabla no se restaura desde el WAL). El snapshot es otro camino (`procd_wal_snapshot`, tabla→WAL en boot/poweroff). Confundirlos sería dos registros del mismo hecho separándose.

Ver [[orch]] (la mecánica), [[04 LucAs/anomaly + antidos|anomaly]] (el escalado), [[Modelo de capacidades]].
