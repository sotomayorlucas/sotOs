---
tipo: componente
area: sotfs
tags: [componente, sotfs]
estado: completo
---

# sotfs · VFS transaccional

**sotfs** (`src/sotfs/`) es el sistema de archivos de sotOs: un **grafo DPO** con **WAL** para durabilidad.

## Las capas

```mermaid
flowchart TD
    REWRITE[rewrite.c · reglas DPO] --> GRAPH[graph.c · grafo DPO]
    GRAPH --> BLKDEV[blkdev.c · bloques 4KiB]
    BLKDEV --> STORAGE[storage · vtable]
    STORAGE --> RAM[storage_ram · volátil]
    STORAGE --> VBLK[storage_virtio_blk · persistente]
    GRAPH --> WAL[wal.c · write-ahead log]
    WAL --> REPLAY[wal_replay.c]
    GRAPH --> CURV[graph_curvature.c]
```

## Componentes

| Módulo | Qué hace |
|---|---|
| `graph.c` | grafo DPO en memoria (Inodes/Edges/Blocks 64/128/16, 64 KiB datos) |
| `rewrite.c` | reglas DPO (span L←K→R + NAC), todo-o-nada |
| `wal.c` | WAL append-only v2 (frames 24 B: seq+kind+len+crc64), checkpoint cada 4096 |
| `wal_replay.c` | replay por subsistema (files/procd/anomaly/sotnet) |
| `blkdev.c` | superblock + bitmap libre + heap de bloques, caché LRU write-back |
| `storage_ram/virtio_blk/virtio_net` | backends (RAM 64 KiB / virtio-blk persistente / virtio-net) |
| `graph_curvature.c` | curvatura Ollivier-Ricci (firmas de malware) |
| `io.c` | lectura/escritura de archivo a nivel de bloque (sparse-zero) |
| `op_log.c` | colapsador de ráfagas para la consola |
| `crc64.c` | CRC-64 ECMA-182 (integridad de cada frame) |
| `virtio_pci_modern.c` | parsing de capabilities PCI virtio moderno |
| `selftest.c` | autotest de 9 comprobaciones |

## La semántica

> Cada operación es una **transformación del grafo** (DPO) que luego se **serializa al WAL**. El replay restaura el estado al arrancar. La durabilidad real viene de `storage_virtio_blk` (escritura persistente a `sotfs.img`).

## El colapsador de ráfagas (`op_log.c`)

`so_burst_ok` / `sot_burst_muted` / `sot_burst_muted_total` — reduce el ruido de líneas repetidas (medido: 88.7% del serial eran 5 flujos repetitivos), sin apagar el diagnóstico: imprime enteras las primeras de una racha y un latido cada 512. Un Linux real no inunda la consola.

Ver [[graph]], [[wal]], [[storage]], [[graph_curvature]], [[04 LucAs/backends_sotfs|backends_sotfs]].
