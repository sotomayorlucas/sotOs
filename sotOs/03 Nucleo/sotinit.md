---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotinit]
estado: completo
---

# sotinit · service launcher

**sotinit** (`src/sotinit/`) es el launcher *systemd-like*: activa servicios desde unidades INI con dependencias `After=` y política `Restart=`.

## Responsabilidad

- **Scan** de unidades (`[Unit]`/`[Service]`) embebidas en `.rodata`.
- **Topo-sort** de Kahn por `After=` (orden determinista, detección de ciclos).
- **Activar** un servicio → `procd OP_SPAWN`.
- **Restart** ante `PROC_EXITED` con backoff de 500 ms (acota crash-loops).

## Archivos clave

| Archivo | Qué hace |
|---|---|
| `main.c` | entry + listen loop |
| `launcher.c` | tokeniza `ExecStart=` y spawna (`sotinit_activate_service`) |
| `ini_parser.c` | parser INI systemd-style (callback-driven, sin malloc) |
| `topo_sort.c` | orden de Kahn (`SOTINIT_MAX_UNITS=64`, `MAX_AFTER=3`) |
| `scan.c` | scan de unidades embebidas (`g_bundled[]`) |
| `queries.c` | `LIST/STATUS/START/STOP` |
| `restart.c` | `Restart=` + backoff TSC 500 ms |
| `unit_registry.c` | tabla `unit_t[]` (64, alineada 4 KiB para SHM futuro) |

## IPC

| Opcode | Acción |
|---|---|
| `LIST/STATUS/START/STOP/ACTIVATE` | operador |
| `PROC_EXITED` | reenviado por orch → política de reinicio |

## El porqué del topo-sort

> Un `After=` mal resuelto da un orden de arranque no determinista. Kahn con detección de ciclos degrada como systemd: un ciclo no mata el arranque, se reporta.

Ver [[sotcron]] (dispara `ACTIVATE`), [[procd]] (spawn), [[root]].
