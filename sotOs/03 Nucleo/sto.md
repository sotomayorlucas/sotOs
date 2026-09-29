---
tipo: componente
area: nucleo
tags: [componente, nucleo, sto]
estado: completo
---

# sto · servidor transaccional

**sto** (`src/sto/`) es el servidor que implementa el protocolo [[STO]] (objeto transaccional). Recibe su EP badgeado por `argv[1]` y ejecuta `sto_serve(listen_ep)`.

## Archivos clave

| Archivo | Qué hace |
|---|---|
| `main.c` | entry + `sto_serve(listen_ep)` |
| `registry.c` | transacciones con fases FREE/ACTIVE, conjuntos read/write, detección de conflictos, wrappers de caps |
| `ipc.c` | handlers `BEGIN/READ/WRITE/STAGE/COMMIT/ROLLBACK/WRAP` |

## Las fases de una transacción

1. `BEGIN` — abre la tx (fase FREE → ACTIVE).
2. `READ`/`WRITE` — registra objetos en el conjunto (leídos/escritos).
3. `STAGE` — escenifica un cambio.
4. `COMMIT` — comprueba conflictos (`can_commit`) y aplica; o `ROLLBACK`/abort.
5. `WRAP` — envuelve una cap (cap_ext v3).

## La registry

```c
int sto_registry_begin(...);
int sto_registry_find(...);
int sto_registry_add_read(...);
int sto_registry_add_write(...);
int sto_registry_can_commit(...);
int sto_registry_commit(...);
int sto_registry_abort(...);
int sto_registry_wrap(...);
```

> **Conflictos:** dos transacciones que tocan el mismo objeto → `STO_CONFLICT`. Es la base del aislamiento — OCC (optimistic concurrency) en vez de locking (ADR-0004).

Ver [[STO]], [[08 daVE/object + om|daVE · object]] y `docs/architecture/02-sto-design.md`.
