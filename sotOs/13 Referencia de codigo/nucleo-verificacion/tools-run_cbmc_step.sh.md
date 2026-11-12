---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/run_cbmc_step.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/run_cbmc_step.sh

**Propósito del archivo:** ejecuta el paso inductivo L1 de [[cbmc_step.c]] en PARALELO y dividido por grupo de propiedad: cada par (operación, grupo) es una corrida de CBMC independiente (CaDiCaL, `--slice-formula`), `JOBS` a la vez. Una corrida que alcanza el tope de memoria o de tiempo se informa como ERROR, nunca como OK. Lo llama [[tools-check_cbmc.sh]].

**Argumentos:** `run_cbmc_step.sh [op ...]` (por defecto `99 0 1 ... 12`; 99 = `k_init` establece `wf`). Entorno: `EXTRA_DEFS` (p. ej. `-DMUT_KILL_NO_EPOCH` para comprobar que un núcleo roto es rechazado), `JOBS` (2), `CAP_MB` (5000 por corrida, grupos 1-3), `CAP4_MB` (7000, grupo 4, solo), `TIMEOUT` (1500 s), `PARTS` (`"1 2 3 4"`), `RAMP` (12 s), `TICK` (15 s), `LOGDIR` (`/tmp/cbmc-step`, se borra y se recrea), `CBMC`, y los tamaños `ARENA_MAX`=2, `MEM_PAGES`=2, `MAX_CAPS`=2, `MAX_SLEEP`=1, `MAX_RUNQ`=1, `MAX_MBOX`=1 (más `-DMAX_CPU=2` fijo), `UNWIND`=5.
**Nombres de operación:** `NAMES=(k_arena_create k_retype k_derive k_revoke k_touch k_sleep_on k_wake_all k_enter_kernel k_schedule k_arena_kill k_ipi_handler k_arena_reap k_delete)`, índice = valor de `OP`.
**Qué hace:** arma la lista de trabajos (`99 0` va solo, con grupo 0 = todo; los demás con cada grupo de `PARTS`). Fase 1: los trabajos de grupo distinto de 4 con `xargs -P $JOBS`. Fase 2: los de grupo 4 (capacidades, el pesado) uno solo con `CAP_MB=$CAP4_MB`. Cada corrida (`cbmc cbmc_step.c kern.c arena.c -DOP=.. -DPART=.. ... --object-bits 12 --unwind $UNWIND --unwinding-assertions --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --slice-formula --sat-solver cadical`) escribe `$LOG/op<op>_p<part>.log` y una línea `op part OK|FAIL|ERROR segundos` en `$LOG/.done`. Mientras corre imprime cada `TICK` un `[avance]` con progreso, tiempo y ETA (promedio por corrida x restantes / ranuras) y las corridas terminadas. Al final resume por operación (`OK · k_xxx`, `FAIL · k_xxx p<g>:<mensajes FAILURE>` o `ERROR · ...`).
**Seguridad de memoria (una corrida previa con 8 trabajos hizo que el OOM-killer matara toda la sesión):** cada corrida es un `systemd-run --user --scope` con `MemoryMax=CAP_MB` y sin swap (el cgroup mata ESA corrida y se informa ERROR); ajusta su `oom_score_adj` a 1000; control de admisión (una a la vez, con `flock`, solo si `MemAvailable >= CAP_MB + 1500` MB, y pausa `RAMP` para que se vea la memoria de la anterior); y un vigilante que mata el `cbmc` de mayor RSS si `MemAvailable < 1200` MB.
**Código de salida:** 0 si todas las operaciones dan `OK`; 1 si alguna `FAIL`/`ERROR`.
**Qué defecto detecta:** violaciones de `wf` tras una operación (I1, I2, I4, I5, I6, Z, cdt, fugas de slots) y `KASSERT` alcanzables; con `EXTRA_DEFS`, que un mutante sea visible.

## Funciones

### `avail_mb`
`avail_mb() { awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo; }`  ·  `run_cbmc_step.sh:25`

**Qué hace:** imprime `MemAvailable` de `/proc/meminfo` en MiB (entero). Se exporta con `export -f` para que lo usen `one` y el vigilante.

### `one`
`one() { op=$1; part=$2 ... }`  ·  `run_cbmc_step.sh:27`

**Qué hace:** ejecuta una corrida (operación, grupo): espera su turno bajo `flock` en `$LOG/.admit` hasta que `avail_mb >= CAP_MB + 1500` y duerme `RAMP`; lanza CBMC dentro de `systemd-run --user --scope` con el tope de memoria y `timeout $TIMEOUT`, redirigiendo a `op<op>_p<part>.log`; agrega `rc=<código>` al log; clasifica el log (`VERIFICATION SUCCESSFUL` → OK, `VERIFICATION FAILED` → FAIL, otro → ERROR) y agrega una línea a `$LOG/.done` (una sola línea corta: atómico con `O_APPEND`).
**Parámetros:** `$1` — `op`; `$2` — `part`. **Devuelve:** nada (resultado en `.done`).
**La usa:** `xargs ... bash -c 'one $0 $1'` (exportada con `export -f`).

### `watchdog`
`watchdog() { while :; do ... done; }`  ·  `run_cbmc_step.sh:55`

**Qué hace:** cada 2 s, si `avail_mb < 1200`, toma el PID del `cbmc` con mayor RSS (`ps -C cbmc --sort=-rss`) y le hace `kill -9`, avisando `[watchdog] MemAvailable ... matando cbmc <pid>`. Corre en segundo plano; un `trap` lo mata al salir.

### `fmt`
`fmt() { printf '%dm%02ds' $(( $1 / 60 )) $(( $1 % 60 )); }`  ·  `run_cbmc_step.sh:73`

**Qué hace:** formatea segundos como `MmSSs`.
**La usa:** el bucle de progreso.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
