---
tipo: componente
area: sotfs
tags: [componente, sotfs]
estado: completo
---

# wal · write-ahead log

**`wal.c`** es el log append-only que hace **durable** cada reescritura del grafo.

## Formato

- **Frames v2** de 24 B: `seq + kind + len + crc64`.
- Región acotada, **checkpoint** periódico cada 4096 registros.
- `sotfs_crc64` (CRC-64 ECMA-182) verifica integridad — registros rasgados → `WAL_TORN_RECORD`.

## La API

```c
int sotfs_wal_init(...);
int sotfs_wal_append(...);
int sotfs_wal_compact(...);   /* checkpoint */
int sotfs_wal_flush(...);
int sotfs_wal_log_create_file(...);
int sotfs_wal_log_write(...);
int sotfs_wal_log_procd_mut(...);
int sotfs_wal_log_anomaly_ev(...);
int sotfs_wal_log_sotnet_synth(...);
```

## Los `kind`

| kind | Qué serializa |
|---|---|
| `create_file`, `write`, … | operaciones de archivo |
| `procd_mut` | mutaciones de procesos (audit trail forward-only) |
| `anomaly_ev` | eventos de anomalía |
| `sotnet_synth` | contadores del bucle de engaño |

## Replay (`wal_replay.c`)

`wal_replay.c` escanea registros v2 y deriva por `kind` a manejadores por subsistema, todos dentro del espacio de direcciones de orch:

```c
int sotfs_wal_replay_apply(...);   /* → sotfs_wal_replay_files, procd_wal_replay,
                                      anomaly_wal_replay, sotnet_wal_replay */
```

## El porqué

> El WAL es lo que hace que un `simreboot` (reset en userspace, `simreboot.c`) demuestre **persistencia WAL→replay** sin reiniciar el kernel real. El puente débil `sotfs_wal_audit_emit` enlaza con el anillo de auditoría de orch.

Ver [[sotfs]], [[graph]], [[03 Nucleo/orch|orch]] (hospeda el grafo), y la especificación formal [[11 Formal/WAL|WAL]].
