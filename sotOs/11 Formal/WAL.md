---
tipo: referencia
area: formal
tags: [formal, hoare, invariantes, sotfs, wal]
estado: completo
---

# WAL · especificación formal

El contrato de `src/sotfs/wal.c` ([[05 sotfs/wal|wal]]).

## El formato del frame

```
frame ≜ struct { uint32 seq; uint32 kind; uint32 len; uint64 crc64; }  — 24 B
```

## El invariante de integridad `I_wal`

```
I_wal ≜
    (1) cada frame es append-only · los `seq` son monótonos no decrecientes
    (2) crc64(frame) == sotfs_crc64(payload)   — un frame rasgado → WAL_TORN_RECORD
    (3) la región está acotada · checkpoint cada 4096 frames (compact)
    (4) el orden de append == el orden de reescritura del grafo
```

## `sotfs_wal_append` — hacer durable

```
{ P }  sotfs_wal_append(w, kind, payload, len)  { Q }
```

```
P ≜  w inicializado  ∧  len ≤ lo que cabe
Q ≜  existe un frame f con f.kind == kind ∧ f.payload == payload
     ∧ f.seq == seq_anterior + 1  ∧  I_wal(w)
```

## La propiedad que importa: WAL-before-apply

```
{ se va a mutar el grafo }
  sotfs_wal_append(...)      — primero el log
  reescribir el grafo (DPO)  — después el estado
{ si hay crash entre ambos, el replay restaura un estado consistente }
```

> El WAL es **write-ahead**: el log se escribe **antes** de aplicar la reescritura. Es lo que hace que un `simreboot` demuestre persistencia sin reiniciar el kernel real.

## El replay (`wal_replay.c`)

```
{ I_wal(w) }  sotfs_wal_replay_apply(w)  { ∀ frame: su efecto por subsistema fue reaplicado }
```

La derivación por `kind`:

| kind | handler |
|---|---|
| archivo | `sotfs_wal_replay_files` |
| `procd_mut` | `procd_wal_replay` (**no-op intencional** — audit trail forward-only) |
| `anomaly_ev` | `anomaly_wal_replay` (buffer pasivo FIFO, no re-emite al anillo) |
| `sotnet_synth` | `sotnet_wal_replay` (restaura contadores, sin re-emitir IPC) |

> [!note] La distinción audit trail vs. restauración
> `procd_mut` es **audit trail forward-only**, no fuente de restauración. El snapshot es otro camino (`procd_wal_snapshot`, tabla→WAL en boot/poweroff). Confundirlos sería dos registros del mismo hecho separándose.

## El checkpoint (`sotfs_wal_compact`)

```
{ la región se llenó }  sotfs_wal_compact(w)  { I_wal ∧ el espacio se reutilizó sin perder frames no-compactados }
```

Ver [[05 sotfs/wal|wal]], [[05 sotfs/sotfs|sotfs]], [[05 sotfs/graph|graph]].
