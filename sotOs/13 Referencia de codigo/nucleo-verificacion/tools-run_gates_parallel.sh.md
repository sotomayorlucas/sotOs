---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/run_gates_parallel.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/run_gates_parallel.sh

**Propósito del archivo:** ejecuta los gates de sotOs contra `build/` (sotKernel) en paralelo, cada uno en su propio sandbox `bubblewrap`: red privada (los puertos `hostfwd` no chocan), espacio de PID privado (las comprobaciones "otro QEMU vivo" solo ven el suyo), `/tmp` privado y una copia privada de las imágenes (cada gate escribe `sotfs.img`). Los gates que recompilan (`ninja`/`cmake`/`just`) NO son seguros en paralelo: se separan en una lista aparte para correrlos después, de a uno, con [[tools-run_gate_sotk.sh]].

**Argumentos:** `run_gates_parallel.sh [-j N] [-o outdir] [gate.sh ...]` (por defecto: todos los `tools/*-gate.sh`, N=3, `/tmp/sotk-par`). Entorno: `BUILD` (árbol de imágenes a probar, por defecto `build`; `build-sotapi-archive` corre los mismos gates sobre las imágenes legadas como línea base).
**Qué hace:** crea `$OUT` y `~/.cache/sotk-slots`; omite los gates que ya tienen `$OUT/<nombre>.rc`; clasifica cada gate con `is_builder`; escribe la lista de los que construyen en `$OUT/serial-list.txt` (no los ejecuta); lanza los demás en segundo plano limitando a `J` simultáneos (con 1 s entre lanzamientos) y espera. Al terminar agrega `PARALLEL-DONE` a `$OUT/summary.txt`.
**Salida por gate:** `$OUT/<nombre>.log`, `$OUT/<nombre>.rc`, y una línea `nombre rc=N :: <última línea del log>` en `summary.txt`.
**Qué comprueba:** nada propio; agrega resultados de los gates. Lo que detecta es lo que detecte cada gate.
**Observaciones (leídas del código):** el sandbox monta `$SLOTS/empty.conf` sobre `/etc/ssh/ssh_config` y el script no lo crea (debe existir de antes: no verificado); las imágenes del `BUILD` elegido se montan sobre `$root/build/images` dentro del sandbox; el script no corre la lista serial: solo la deja escrita.

## Funciones

### `is_builder`
`is_builder() { ... "$1" }`  ·  `run_gates_parallel.sh:13`

**Qué hace:** devuelve 0 (verdadero) si el archivo del gate contiene `demo-full`, o si contiene una invocación de `ninja`, `cmake` o `just` (al principio de línea, tras `cd .. &&`, o tras `|`, `;`, `&&`, `||`, `$(`, o `timeout N ninja|just`), por regex `grep -Eq`; si no, devuelve 1.
**Parámetros:** `$1` — ruta del gate. **La usa:** el bucle que reparte gates.

### `one`
`one() { # slot gate }`  ·  `run_gates_parallel.sh:14`

**Qué hace:** prepara `$SLOTS/<slot>/{images,tmp}` (borrándolo antes), copia las imágenes del `BUILD` con `cp --reflink=auto --sparse=always`, copia el gate a `tools/.par-<slot>-<nombre>.sh` y lo ejecuta con `timeout 1200 bwrap --dev-bind / / --proc /proc --unshare-net --unshare-pid --die-with-parent` con `/tmp` y `build/images` reemplazados por los del slot y `/etc/ssh/ssh_config.d` vacío; guarda log, `rc` y la línea de resumen; borra las imágenes y la copia del gate.
**Parámetros:** `$1` — número de slot; `$2` — gate.
**Estado que toca:** escribe en `$OUT`, `$SLOTS` y crea/borra el archivo temporal bajo `tools/`.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
