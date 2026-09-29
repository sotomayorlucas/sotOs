---
tipo: componente
area: lucas
tags: [componente, lucas, handler]
estado: completo
---

# handlers_proc · procesos e identidad

**`handlers_proc.c`** implementa el ciclo de vida de procesos/hilos y el ABI de identidad.

## Qué implementa

`exit`/`exit_group`, `getpid`/`gettid`, `fork`/`clone`/`vfork`, `wait4`/`waitpid`, `execve`/`execveat`, `uname`/`uname2`, `arch_prctl`, `kill`/`tkill`/`tgkill`, `set_tid_address`, `getppid`.

## Responsabilidades

- **Ciclo de vida**: suspender TCBs al salir para reciclar slots sin contaminar (`lucas_sys_exit_group` — "do NOT reply · its TCB is suspended, do NOT reap the sotbox").
- **Identidad**: `lucas_sys_uname` (coherente con `os-release`).
- **execve** — la reescritura de imagen (ver [[03 Nucleo/orch|execve]]).

## El pid/tid sintético

El pid/tid **sintético** (estable, independiente de ASLR) es lo que el atacante lee primero en un recon (`ps`, `echo $$`). `procd` lo asigna y `procd_view.c` lo lee de la SHM con seqlock.

## El porqué

> Una incoherencia en `uname -a` o `ps` se delata en el primer comando del recon. `handlers_proc.c` es la cara de identidad de la fachada.

## API (handlers)

| Firma | Contrato |
|---|---|
| `lucas_sys_exit_group(st, code, ...)` | suspende TCBs para reciclar slots sin contaminar |
| `lucas_sys_fork(st)` / `lucas_sys_clone` / `lucas_sys_vfork` | clona el sotBox |
| `lucas_sys_execve(st, path, argv, envp)` | reescritura de imagen |
| `lucas_sys_uname(st, &uts)` | coherente con `os-release` |

Ver [[LucAs]], [[dispatch]], [[Personas]], [[03 Nucleo/procd|procd]].
