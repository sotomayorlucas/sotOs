---
tipo: mapa
tags: [mapa, indice]
---

# 🏠 sotOs · State Of Truth OS

> *Un sistema operativo de engaño sobre **sotKernel**, un kernel propio con verificación por módulo y por niveles, que ejecuta binarios Linux sin modificar dentro de sandboxes aisladas — **el operador ve la verdad; el intruso nunca sabe que está en un laberinto.***

```mermaid
flowchart TD
    subgraph sotKernel["sotKernel · kernel propio"]
    end

    subgraph PathD["Procesos de servicio (Path D)"]
        ROOT[🌱 root] --> ORCH[🎛️ orch]
        ROOT --> PROCD[🧾 procd]
        ROOT --> SOTINIT[🚀 sotinit]
        ROOT --> SOTCRON[⏰ sotcron]
        ROOT --> ANOMALY[⚠️ anomaly]
        ROOT --> STO[🔐 sto]
    end

    subgraph Orch["orch · orquestador"]
        FAULT[fault loop] --> SOTBOX[sotBox · LucAs]
        FAULT --> DAVE[sotBox · daVE]
        ORCH --> SOTFS[🗂️ sotfs · VFS transaccional]
        ORCH --> SOTNET[🌐 sotnet · red]
    end

    SOTBOX --> NETSYNTH[🕸️ net-synth · TLS/SSH sintético]
    SOTSHELL[🖥️ sotshell · consola del operador] --> ORCH
    SOTCTL[🛠️ sotctl] --> ORCH

    sotKernel --- ROOT
    ORCH --- sotKernel

    classDef kernel fill:#1b1b1b,stroke:#555,color:#fff
    classDef proc fill:#123,stroke:#4af,color:#cdf
    classDef orch fill:#122,stroke:#4af,color:#cdf
    classDef attacker fill:#300,stroke:#f66,color:#fcc
    classDef operator fill:#032,stroke:#6f6,color:#cfc
    class sotKernel kernel
    class ROOT,PROCD,SOTINIT,SOTCRON,ANOMALY,STO proc
    class ORCH,SOTFS,SOTNET,FAULT orch
    class SOTBOX,DAVE,NETSYNTH attacker
    class SOTSHELL,SOTCTL operator
```

## Mapa del vault

- **[[01 Introduccion/Que es sotOs|01 · Introducción]]** — qué es, estado actual, terminología, hitos
- **[[02 Arquitectura/Arquitectura general|02 · Arquitectura]]** — modelo de amenaza, tiers/STAR, personas, capacidades, STO
- **[[03 Nucleo/orch|03 · Núcleo]]** — orch, root, procd, sotinit, sotcron, sto, sotguard, sottrace
- **[[04 LucAs/LucAs|04 · LucAs]]** — el supervisor Linux por sotBox
- **[[05 sotfs/sotfs|05 · sotfs]]** — el VFS transaccional (grafo DPO + WAL)
- **[[06 Red/sotnet|06 · Red]]** — sotnet + net-synth (TLS/SSH sintético)
- **[[07 Consola/sotshell|07 · Consola]]** — sotshell, sotctl, framebuffer
- **[[08 daVE/daVE|08 · daVE]]** — el emulador NT (ejecuta .exe de Windows)
- **[[09 Validacion/Gates|09 · Validación]]** — gates, oráculo, TLA+, certificados
- **[[10 Referencias/Indice de codigo|10 · Referencias]]** — build, IPC, índice de código
- **[[11 Formal/Indice|11 · Formal]]** — triplas de Hoare e invariantes de los algoritmos clave
- **[[12 Desarrollo/Guia para desarrolladores|12 · Desarrollo]]** — guía para desarrolladores + referencia de APIs
- **[[13 Referencia de codigo/Referencia de codigo|13 · Referencia de código]]** — cada archivo de `sotkernel/`, función por función (el detalle de 03 y 11)

## Estado actual

El oráculo de `virtual.c` (suite ntdll de Wine corriendo sobre daVE) está en **62 fallos** (tope 545), todos *esperados*: stack-guard `todo_wine` (42), `AT_ROUND_TO_PAGE` `todo_wine` (2) y `version.dll`/`kernel32.dll` ausentes (~20). Ver [[01 Introduccion/Estado actual|Estado actual]].

---

```dataview
TABLE tipo, area, estado
FROM "01 Introduccion" OR "02 Arquitectura" OR "03 Nucleo" OR "04 LucAs" OR "05 sotfs" OR "06 Red" OR "07 Consola" OR "08 daVE" OR "09 Validacion" OR "10 Referencias" OR "11 Formal" OR "12 Desarrollo" OR "13 Referencia de codigo"
SORT file.path ASC
```
