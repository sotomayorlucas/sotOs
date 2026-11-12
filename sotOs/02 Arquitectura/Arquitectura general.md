---
tipo: concepto
area: arquitectura
tags: [concepto, arquitectura]
estado: completo
---

# Arquitectura general

sotOs es un grafo de **procesos sobre sotKernel**, el kernel propio (ver [[sotKernel y libsot]]). No hay un monolito: cada responsabilidad es un proceso con un *endpoint* (EP) y *badges* para distinguir orígenes.

## Los procesos

```mermaid
flowchart TD
    K[sotKernel] --> ROOT[root]
    ROOT --> ORCH[orch · orquestador]
    ROOT --> PROCD[procd · tabla de procesos]
    ROOT --> SOTINIT[sotinit · launcher]
    ROOT --> SOTCRON[sotcron · cron]
    ROOT --> ANOMALY[anomaly · escalado de tier]
    ROOT --> STO[sto · transacciones]
    ORCH --> SB[sotBoxes · LucAs / daVE]
    SB --> NET[net-synth]
    SHELL[sotshell · consola] --> ORCH
    SOTCTL[sotctl] --> ORCH
```

## Capas

1. **root** — primer proceso tras el kernel; delega *untypeds* y mintea EPs badgeados a los demás.
2. **orch** — el corazón: el *fault loop* que atiende las syscalls de **todos** los sotBoxes, más sotfs, sotnet, la consola y la telemetría.
3. **Servicios (Path D)** — procd (tabla de procesos), sotinit (launcher), sotcron (cron), anomaly (escalado de tier), sto (objetos transaccionales).
4. **sotBoxes** — los invitados: **LucAs** (Linux) o **daVE** (Windows NT), cada uno en su vspace/cspace/TCB.
5. **Operador** — sotshell (consola) y sotctl (CLI nativa) ven la *verdad* vía el truth-core.

## La división de responsabilidades

> **orch** conserva la *mecánica* (spawn, fork, mapeo, faults); **procd** conserva el *accounting* (slot, synthetic_pid, tier, functor, pledge).

Esta separación es un principio repetido en todo el código: **un hecho, un dueño**.

## Principios transversales

- **Un hecho, un dueño** — nunca dos fuentes de verdad para lo mismo (de ahí el *truth-core*).
- **Sintético vs. real** — lo que se presenta al invitado (fachada Linux) nunca filtra el mecanismo real (frames del kernel, grafo sotfs).
- **Freestanding, pools estáticos** — cada módulo de estado es un pool acotado, host-testable sin dependencias del kernel.
- **Aritmética separada de ejecución** — la lógica que falla en silencio vive en módulos puros testables.

Ver [[Modelo de amenaza]], [[Modelo de capacidades]], [[03 Nucleo/orch|orch]].
