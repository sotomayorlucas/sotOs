---
tipo: componente
area: lucas
tags: [componente, lucas, infra]
estado: completo
---

# Infraestructura de LucAs

El resto de módulos de soporte de LucAs, agrupados por función.

## Señales y reloj

- **`signals.c`** — frame builder de `sigframe` x86_64, alt-stack, loop de entrega en el fault loop. `struct lucas_k_sigaction` (32 B), flags `SA_*`, `pending_signals` acotado. Soporta `rt_sigaction`/`rt_sigprocmask`/`sigaltstack`.
- **`clock.c`** — reloj de pared desde TSC (`rdtsc`) + epoch 2026 + vDSO mult/shift (`lucas_clock_walltime`, `lucas_clock_tsc_mult_shift`). Avanza monótonamente desde un epoch creíble (mata el *tell* de 1970).

## I/O asíncrona

- **`iomux.c`** — epoll (`epoll_create/ctl/wait`), select/pselect6, poll/ppoll. Readiness por fd, `iomux_select_scan`/`iomux_poll_scan`/`iomux_check_epoll_waiters`, parking/wakeup. Base de asyncio/apt/bash.
- **`fasync.c` + `fasync_table.c`** — I/O dirigida por señal (O_ASYNC/F_SETOWN), colgada del **archivo** (pipe), con semántica exacta de dup/close. `fa_fd` se fija una sola vez al crear. La tabla es plana y host-testable.

## Estado por sesión / hilo

- **`sotfs_session.c`** — ownership de inodos del upper por `cow_session` (invisibles al operador, reapeables): `lucas_sotfs_session_tag/owner/visible/next_owned`.
- **`sotfs_session_route.c`** — rutas `/` base-miss → subárbol compartido del grafo sotfs (`tier2_routes`), clave `<session>:<path con /→US 0x1F>`.
- **`parks.c`** — registro de parks **por hilo** (TCB + reply_cap + kind): reemplaza el `st->state == WAITING_FOR_X` compartido que los hilos hermanos pisaban. Invariantes TLA `ParkedThreadIsWakeable`/`NoOrphanSlot`.
- **`reclock_table.c`** — byte-range locks por inodo/owner (`reclock_conflict/set/clear`), soporte de `flock`.

## Conectores

- **`procd_view.c`** — snapshot de procesos desde SHM de procd (seqlock): `lucas_procd_view_load`, `lucas_procd_view_by_synthetic_pid`.
- **`shellhook.c`** — reescribe argv de shells (whitelist) para inyectar rc files de login silenciosamente (`lucas_shellhook_should_apply`).
- **`client_setup.c`** — CSpace del cliente: CNode (16 slots) + mint del fault EP (badge = slot+1).
- **`audit_ipc.c`** — emisor de audit (llamada directa a `orch_anomaly_log_append`, sin IPC).
- **`truth_core.c`** — la *fuente única de verdad* que alimenta a ambos renderers (procfs atacante, sotctl operador).
- **`unveil.c`** — restricción de paths (como `unveil(2)` de OpenBSD).
- **`threading.c`** — futex/clone threads.
- **`fault_loop.c`** — el loop que atrapa faults y despacha syscalls. Las triviales (getpid, sched_yield…) se contestan con una sola respuesta `SOT_REPLY_SYSRET`; el marco de registros llega en una página compartida. Ver [[sotKernel y libsot]].
- **`vma_table.c`** — la tabla de VMA del proceso.
- **`vvar_fill.c`** — rellena la página `vvar` del vDSO.
- **`tty_session.c`** + **`backends_pty.c`** — PTY/TTY.

Ver [[LucAs]], [[cow_overlay]], [[03 Nucleo/procd|procd]], [[09 Validacion/TLA+ e Isabelle|TLA+]].
