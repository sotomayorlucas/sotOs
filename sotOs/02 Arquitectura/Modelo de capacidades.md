---
tipo: concepto
area: arquitectura
tags: [concepto, arquitectura, sotkernel]
estado: completo
---

# Modelo de capacidades

sotKernel usa un modelo de **capacidades** (caps): tokens de kernel **infalsificables** para acceder a recursos. *Sin token no hay acceso.*

## Los conceptos

| Concepto | Significado |
|---|---|
| **cap** | referencia infalsificable a un objeto del kernel (frame, endpoint, TCB, CNode…) |
| **CNode** | tabla de caps de un proceso (su CSpace) |
| **retype** | partir un *untyped* en objetos (frames, endpoints, TCBs) |
| **mint** | derivar una cap nueva con un *badge* (marca) y derechos reducidos |
| **delegate** | pasar una cap a otro proceso |

## Los badges

Los **badges** son marcas que se mintean en los endpoints para distinguir **de quién** viene un mensaje. Es el mecanismo que da identidad sin estado global:

- `badge = slot_index + 1` identifica el sotBox en el *fault EP* compartido.
- Badges fijos (`BADGE_*` `0xA000-0xA009`) distinguen sesiones y orígenes en root (STO server, orch STO, anomaly event/callback, procd event, set-tier…).

## CSpace de cada sotBox

Cada sotBox tiene su **CSpace** propio: un CNode (16 slots) + el mint del *fault EP* compartido con badge `slot_index+1`. Así el fault loop de orch sabe **qué sotBox** falló.

## Cross-vspace SHM

El patrón para compartir memoria entre procesos (procd↔orch, compositor↔guest, fork) sin copia:

1. Alocar un **frame** físico.
2. Hacer una **cap-copy de solo lectura** (`COPY` con `SOT_R`).
3. Mapear en el segundo vspace (`MAP`).

Ver [[03 Nucleo/root|root]] (minting de EPs), [[03 Nucleo/procd|procd]] (SHM), [[10 Referencias/Layout de IPC|Layout de IPC]], y la doc `docs/architecture/03-cap-extensions.md`.

**El código:** las operaciones sobre objetos y capacidades están en [[x86_64-objs.c]] (una subsección por cada `SOT_OBJ_*`), el modelo de arenas, épocas y derivación en [[kern.c]] y [[arena.c]], y el ABI que lo nombra en [[include-sotk-abi.h]] · [[Referencia de codigo|referencia de código]].
