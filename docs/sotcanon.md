# sotcanon v0 · traza canónica compartida sotOs ↔ sotLinux

**Propósito.** Medir la fidelidad de lucAs como número, no como afirmación:
el mismo binario corre en sotLinux (Linux real = oráculo) y en sotOs/lucAs, y
las dos trazas se comparan syscall a syscall.

**Principio.** sotcanon es una capa **derivada offline**. No toca
`sotguard_event_t` (96 B, `_Static_assert`) ni la cadena FNV de los rings: la
cadena pliega el struct crudo, cualquier cambio de layout la rompe.

```
sotOs  ── COM2 live drain ──► sotcanon_from_serial.py ─┐
                                                      ├─► sotcanon_diff.py ─► reporte
sotLinux ── strace -f ... ──► sotcanon_from_strace.py ─┘
```

## Registro (JSONL, una línea por syscall completada)

| campo   | significado |
|---------|-------------|
| `v`     | versión del formato (0) |
| `src`   | `sotos` \| `linux` |
| `run`   | etiqueta libre de la corrida |
| `lseq`  | orden global de finalización (EXIT) |
| `ltid`  | tid lógico por orden de primera aparición |
| `sysno` | numeración Linux x86_64 (-1 si el nombre no está en la tabla) |
| `name`  | nombre de la syscall |
| `args`  | argumentos canónicos (ver abajo) |
| `ret`   | retorno canónico; `-1` si hubo error |
| `err`   | nombre de errno Linux, o `null` |
| `dt`,`dtu` | duración y unidad (`tsc` \| `ns`); opcional |
| `tr`    | tracer que la produjo (`strace`), si condiciona el timing |
| `trunc` | algún path venía cortado (sotOs: 63 chars; strace: `-s`) |

## Normalizaciones

Tabla de firmas en `tools/sotcanon_common.py` (`SYSCALLS`). Cada argumento tiene
una clase:

- **fd** → `f<n>` lógico por orden de creación dentro del ltid; `AT_FDCWD`
  simbólico; fds nunca vistos nacer (0/1/2 heredados) → `u<raw>`.
- **path** → string desreferenciado; `null` = el productor no lo vio.
- **ptr** → `null` \| `ptr`. Nunca se compara el valor (ASLR, layout distinto).
  El contenido de buffers (`read`/`write`) tampoco se compara en v0.
- **pid** → `t<n>` con la misma numeración que `ltid`; ≤0 queda literal.
- **int** → literal (flags, modos, longitudes). Exige `strace -X raw`.
- `open`/`openat`: el modo vale `"-"` si no hay `O_CREAT|O_TMPFILE` (el
  registro trae basura y strace no lo imprime).
- errno: retornos crudos en `[-4095, -1]` → `ret=-1, err=<NOMBRE>`. Tabla
  Linux hardcodeada (el módulo `errno` de Python sigue al host, y esto corre en
  Windows también).

## Lado sotOs

1. Correr con `sottrace on` y capturar **COM2** (la sink de texto del drain en
   vivo). **No** usar el snapshot: el ring retiene 1024 eventos y una sesión
   normal emite decenas de miles de ENTER/EXIT (`[forensic] ... lost=`).
2. `python3 tools/sotcanon_from_serial.py com2.log -o cand.jsonl`

Limitaciones conocidas del productor (hoy):

- **Paths:** el arm `syscall` trae punteros crudos. El path sale del evento
  `FS OPEN` del mismo pid entre ENTER y EXIT, y solo existe para opens que
  llegan al backend. `stat`/`access`/`execve`/`statx` quedan con path `null`
  → el diff los cuenta como **unverified**, no como coincidencias.
- **`pid=0` en eventos FS:** `trace_emit_fs` usa pid 0 cuando
  `lucas_get_current_caller()` devuelve NULL (visto en
  `evidence/refactor-r4-runner-*/guest-linux-fifo/run/serial.log`: los
  `FS OPEN` salen con `pid=0` y las syscalls con `pid=1`). El conversor
  adjunta ese path solo si hay exactamente una syscall en vuelo que toma path,
  y marca `path_inferred`. Arreglo de fondo: que el caller esté seteado en
  todo camino que llega al backend.
- **Dos formatos de línea:** el drain en vivo (`sottrace_format_line`, 6 args
  + rip) y el snapshot del comando `sottrace` de sotshell
  (`commands_observe.c`, solo `arg0`, y su `tsc=` es el seq del ring, no TSC).
  Se aceptan ambos; los registros del snapshot llevan `snap` y no tienen `dt`.
  El snapshot además es una ventana (`ORCH_TRACE_REPLY_MAX`): sirve para
  probar, no para medir.
- **`exit`/`exit_group`:** sotOs emite EXIT con `ret=0`; Linux no retorna. Se
  normaliza a `ret=null` en ambos lados.
- **Interleaving en COM1:** en los logs de evidencia hay líneas de sottrace
  mezcladas con la consola del operador a mitad de línea. Otro motivo para
  capturar COM2.
- **Truncado a 63** (`detail.fs.path[64]`): el diff compara por prefijo y lo
  reporta como `trunc_match`.
- **Granularidad:** el evento trae `synthetic_pid`, no tid; con hilos, lucAs
  y Linux pueden no alinear. Mientras orch sea single-thread, un pid tiene a
  lo sumo una syscall en vuelo, que es lo que asume el pareo ENTER/EXIT.
- **Timing:** bajo seed fija el timestamp es lógico (`src/lucas/clock.c`) →
  `--no-dt`. El canal de timing exige modo TSC real.

## Lado sotLinux

```
strace -f -qq -xx -s 4096 -ttt -T -X raw -o trace.txt -- <cmd>
python3 tools/sotcanon_from_strace.py trace.txt -o ref.jsonl
```

`-X raw` es obligatorio (flags numéricos); el conversor avisa cuántos
argumentos le llegaron simbólicos. `-T` incluye overhead de ptrace: sirve para
el canal semántico, **no** para timing (el diff lo rechaza sin `--force`).

## Diff

```
python3 tools/sotcanon_diff.py ref.jsonl cand.jsonl [--json rep.json] [--ignore a,b]
```

Por ltid, alinea las secuencias por nombre (`difflib`, sin autojunk) y compara
cada par. Categorías: `missing`, `extra`, `args`, `ret`, `errno`; más
`unverified` y `trunc_match`, que no son divergencias pero el reporte las
declara. Salida 0 = sin divergencias, 1 = con divergencias.

Una divergencia arrastra consecuencias: un `openat` que falla en el candidato
hace que el `close` posterior nombre un fd distinto (`f2` vs `u3`) y falle con
EBADF. El reporte muestra **la primera divergencia por ltid**, que es la causa.

Timing (`--timing --tsc-hz HZ`): KS de dos muestras por syscall sobre `dt`.
Solo vale con ambos lados medidos en el mismo hardware y con tracer no
perturbador.

## Supuestos a validar

- [ ] lucAs usa la numeración Linux x86_64 sin remapear (`sys=` del drain).
- [ ] **Espacio de pids:** en `evidence/refactor-catalog-*/guest-after/operator.log`
      el proceso de la traza es `pid=2`, pero `setsid()` le devuelve 9 (en Linux
      setsid devuelve el pid del llamador). O sea, el `pid=` de sottrace
      (`synthetic_pid`) no es el pid que ve el guest. Hasta que la traza emita
      el pid visible, `getpid`/`setsid`/`getpgid` van a divergir en `ret` como
      falso positivo (o el conversor necesita el mapa synthetic → visible).
- [ ] El orden de creación del árbol de procesos coincide en ambos lados (si
      no, los `ltid` no alinean y hace falta emparejarlos por `execve`).
- [ ] Este checkout es pre-sotKernel (último commit 2026-09-14, todavía seL4):
      revisar si `trace.c`/`sottrace_format_line` cambiaron con la migración.

## Roadmap

- **v1 timing:** sotLinux con eBPF (`raw_tracepoint` `sys_enter`/`sys_exit`,
  filtro por cgroup, `bpf_probe_read_user_str` para paths, ringbuf).
- **v1 sotOs paths:** ring lateral de blobs de argumentos (path completo para
  toda syscall con argumento path) sin agrandar el evento de 96 B.
- **v2:** contenido de `/proc`, `uname`, `stat` por hash (las tells
  estáticas), y emparejamiento de ltids por `execve`.

Test: `python3 tests/test_sotcanon.py` (autocontenido, sin strace ni QEMU).
