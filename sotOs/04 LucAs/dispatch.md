---
tipo: componente
area: lucas
tags: [componente, lucas, dispatch]
estado: completo
---

# dispatch · despacho de syscalls

**`dispatch.c`** es el punto único de entrada de las syscalls Linux en LucAs.

## Las dos funciones

```c
uint32_t lucas_dispatch(lucas_state_t *st, uint64_t num, uint64_t a0, uint64_t a1, ...);
uint32_t lucas_dispatch_call(lucas_state_t *st, uint64_t num, ...);
```

- **`lucas_dispatch`** — tabla número de syscall → handler; si no está registrado, cae en un stub `ENOSYS` honesto (`sys_enosys`).
- **`lucas_dispatch_call`** — aplica la compuerta **pledge** *antes* de invocar el handler, y fija el *current caller* thread-local alrededor del handler.

## El orden

1. **pledge gate** — `pledge_check_args` decide si la syscall está permitida por la máscara de promesas.
2. **`lucas_set_current_caller`** — fija el caller real (para que `/proc/self` y el gate de ownership resuelvan correctamente).
3. **handler** — invoca la implementación.
4. **entrega de señales** — tras el return, el fault loop despacha las señales encoladas.

## Los stubs honestos

`sys_enosys`, `sys_fsync`, `sys_noop` — **no** enmascaran gaps con éxito sintético por defecto. Un `ENOSYS` honesto es mejor que un éxito falso: el binario sabe que esa syscall no existe, en vez de corromperse más adelante.

> Es lo que costó caro en LucAs: un `newfstatat` que truncaba el camino en silencio devolvía ÉXITO sobre otro archivo. El análisis apuntaba al lugar equivocado.

## Conceptos

- **`lucas_set_current_caller()`** — fija el *caller real*; clave para que `/proc/self` refleje al abridor y el gate de ownership funcione (un backend `op_stat`/`op_read`/`op_getdents` resuelve visibilidad por sesión).
- **pledge** — ver [[pledge]].

Ver [[LucAs]], [[pledge]], [[03 Nucleo/orch|fault loop]], [[infra]] (señales, threading).
