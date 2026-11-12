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

## STO v4: plano de datos (Fase 6)

Hasta la v3 el servidor llevaba sólo ids de objeto: `STAGE` no guardaba contenido y nada se podía deshacer. La v4 es **aditiva** (no toca el OCC ni el `commit_log` de la v3):

- Operaciones nuevas `PUT=9`, `GET=10`, `UNDO=11`, `HIST=12`, `HIST_OBJ=13` y estados `STO_NOT_UNDOABLE=7`, `STO_UNDO_CONFLICT=8`.
- Objetos de 4 palabras, 64 objetos, 8 valores por transacción, historial de 32. Las escrituras quedan **en etapa** (privadas de la transacción) y se instalan **todo o nada** al confirmar.
- `UNDO` compara la versión antes de restaurar la imagen anterior y **restaura también la versión**, así que deshacer en orden funciona. Un `UNDO` entra al `commit_log` como una escritura más y no se puede deshacer otra vez.
- Modelo en `formal/tla/STOData.tla`; prueba en `src/test/sto_unit` con 9 mutantes de `registry.c`; gate `tools/sto-data-gate.sh`.

Lo usa el motor de configuración del plano de gestión ([[sotKernel y libsot]], sección «escritura transaccional»).
