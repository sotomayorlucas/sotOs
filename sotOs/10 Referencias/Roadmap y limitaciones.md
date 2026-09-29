---
tipo: referencia
area: referencia
tags: [referencia, roadmap]
estado: completo
---

# Roadmap y limitaciones

## Líneas en curso

- **`main`** — `v1.4.0-labyrinth` (estable) + `v1.5` (resistencia 24 h) + `v2.x` (compatibilidad).
- **`demo/arsenal`** — el trabajo activo de daVE (oráculo en 62 fallos).

## Limitaciones honestas (daVE)

- daVE solo presenta **ntdll** — no hay `kernel32.dll` ni `version.dll` (los ~20 fallos del oráculo son esa ausencia deliberada).
- **Stack-guard** (`todo_wine`, 42) — el comportamiento de guard-page/StackLimit que ni Wine implementa.
- El **bump allocator no reusa** huecos (divergencia con el first-fit de Windows).
- **`ss`** (AF_NETLINK SOCK_DIAG) — el volcado funciona pero `ss` se cuelga por una 6ª causa no identificada (documentada en `handlers_net.c`).

## Los docs de referencia

- `docs/v1.0-known-limitations.md` — limitaciones conocidas.
- `docs/roadmap-operability.md` — roadmap de operabilidad.
- `docs/linux-boxes-status.md` — estado de los boxes Linux.

Ver [[01 Introduccion/Estado actual|Estado actual]], [[08 daVE/oracle|oráculo]].
