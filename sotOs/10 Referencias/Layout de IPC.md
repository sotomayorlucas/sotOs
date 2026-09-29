---
tipo: referencia
area: referencia
tags: [referencia, ipc, sel4]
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

## Las syscalls seL4

`seL4_Call` (request/reply síncrono), `seL4_Reply`, `seL4_Recv`/`seL4_NBRecv` (bloqueante/no bloqueante), `seL4_NBSend` (one-way), `seL4_Signal` (NTF), `seL4_Yield`.

## SHM cross-vspace

frame físico → cap-copy RO (`seL4_CanRead`) → `sel4utils_map_page`. Ver [[Modelo de capacidades]].

## Audit

La auditoría de dependencias entre componentes está en `docs/ipc-dependency-audit.md`.

Ver [[Modelo de capacidades]], [[03 Nucleo/root|root]].
