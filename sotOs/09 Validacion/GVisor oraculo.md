---
tipo: referencia
area: validacion
tags: [validacion, gvisor]
estado: completo
---

# GVisor · oráculo de syscalls Linux

Además del oráculo de Wine (daVE), sotOs valida el lado **Linux** contra **gVisor**.

## Qué es

`external/gvisor` — la suite de syscalls de gVisor corriendo sobre **LucAs** (los sotBox Linux). El hallazgo-a-hallazgo está en `docs/gvisor-oracle-findings.md` (227 KB).

## El paralelo con daVE

- **daVE** → oráculo de `virtual.c` (Wine), mide la superficie NT.
- **LucAs** → oráculo de gVisor, mide la superficie Linux.

Ambos son *oráculos*: suites reales que corren sobre el emulador/supervisor y revelan qué falta.

Ver [[04 LucAs/LucAs|LucAs]], [[08 daVE/oracle|oráculo de daVE]], [[09 Validacion/Gates|Gates]].
