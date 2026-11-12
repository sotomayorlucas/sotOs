---
tipo: referencia
area: referencia
tags: [referencia, ipc, sotkernel]
estado: completo
---

# Layout de IPC

El IPC de sotOs usa **endpoints badgeados** y **Message Registers** (MRs). El `op` viaja en `MR(0)`, los argumentos en `MR(1..)`.

## Los endpoints

| EP | Opcodes | Quién |
|---|---|---|
| **orch listen** | BOOTSTRAP/SPAWN/SHUTDOWN + WAL/persist/audit/anomaly/sotabi | orch |
| **fault EP compartido** | syscalls de los sotBoxes (badge = slot+1) | fault loop |
| **procd listen** | OP_SPAWN/FORK/EXIT/WAIT/EXEC + OP_SET_TIER/REBIND_FUNCTOR | procd |
| **sotinit EP** | LIST/STATUS/START/STOP/ACTIVATE/PROC_EXITED | sotinit |
| **sotcron EP** | LIST/FIRE_NOW | sotcron |
| **sto EP** | BEGIN/READ/WRITE/STAGE/COMMIT/ROLLBACK/WRAP | sto |
| **anomaly event/callback** | eventos + promoción de tier | anomaly |

## Los badges

- `badge = slot_index + 1` — identifica el sotBox en el fault EP (badge 0 = protocol error).
- Badges fijos (`BADGE_*` `0xA000-0xA009`) — distinguen sesiones y orígenes en root.

## Las llamadas de IPC

`sot_msg_call` (request/reply síncrono), `sot_msg_reply`, `sot_msg_recv`/`sot_msg_nbrecv` (bloqueante/no bloqueante), `sot_msg_nbsend` (one-way), `sot_signal` (NTF), `sot_yield`. Un mensaje es un valor (`sot_msg_t`): palabras 0-2 por registros, el resto por el buffer IPC del hilo.

## SHM cross-vspace

frame físico → copia RO (`COPY` con `SOT_R`) → `MAP`. Ver [[Modelo de capacidades]].

## Audit

La auditoría de dependencias entre componentes está en `docs/ipc-dependency-audit.md`.

Ver [[Modelo de capacidades]], [[03 Nucleo/root|root]].
