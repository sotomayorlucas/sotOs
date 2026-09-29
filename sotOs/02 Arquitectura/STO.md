---
tipo: concepto
area: arquitectura
tags: [concepto, arquitectura, sto]
estado: completo
---

# STO (Transactional Object Manager)

**STO** es el *objeto transaccional* de sotOs: un servidor que da **transacciones** con aislamiento y atomicidad sobre **objetos** identificados por `obj_id`.

## Qué garantiza

- **Aislamiento** — una transacción lee/escribe objetos; si dos transacciones pisan el mismo objeto, hay **conflicto** (`STO_CONFLICT`).
- **Atomicidad** — se *commitea* todo o se *rollbackea* todo.
- **Wrappers de caps** — las caps se envuelven (WRAP) para controlar su ciclo de vida.

## El protocolo IPC

| Opcode | Acción |
|---|---|
| `BEGIN` | abre una transacción |
| `READ` / `WRITE` | lee/escribe un objeto (registrado en el conjunto de la tx) |
| `STAGE` | escenifica un cambio sin commitear |
| `COMMIT` / `ROLLBACK` | cierra la tx |
| `WRAP` | envuelve una cap (cap_ext v3) |

## El porqué

> El objeto NT (consola, archivo, mutex) tiene **identidad** separada de su **transaccionalidad**. STO modela la identidad (`obj_id`); solo abre una transacción lo que la necesita.

daVE usa STO como *store* de objetos NT (ver [[08 daVE/object + om|object]] y `dave/nt/object.c`). La separación identidad/transacción está en `docs/architecture/02-sto-design.md` y las decisiones en `docs/decisions/0003-sto-as-core-abstraction.md`.

Ver [[03 Nucleo/sto|sto (componente)]].
