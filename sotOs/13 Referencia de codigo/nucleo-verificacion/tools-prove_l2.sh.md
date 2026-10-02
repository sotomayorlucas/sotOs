---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/prove_l2.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/prove_l2.sh

**Propósito del archivo:** L2: verificación deductiva de `core/arena.c` con Frama-C/WP (Alt-Ergo). Dos mitades, y la segunda importa tanto como la primera: (1) el fuente real con sus contratos ACSL y los cuatro teoremas debe demostrarse COMPLETO; (2) cinco copias rotas de `arena.c` NO deben demostrarse (una prueba que también acepta un programa roto no prueba nada). Lo llama `just test-sotkernel-l2`.

**Argumentos:** ninguno. Necesita el switch de opam `framac` (si falta: `no opam switch 'framac'`, sale 2) y `frama-c` (si no: `no frama-c`, sale 2); ajusta `PATH` y `LD_LIBRARY_PATH` a instalaciones locales sin root (ver `docs/tcb-budget.md`).
**Qué hace:** (1) `prove "$SRC"` → `OK · arena.c: p / t proof goals proved` solo si `p == t` y `t > 200`; si no `FAIL`. (2) cinco mutantes sobre copias temporales en las que un script Python sustituye un texto de `arena.c` (y afirma que la sustitución se aplicó): «kill does not advance the epoch» (borra `a->a_epoch++;`), «reuse restarts the epoch» (`arena_reuse` hace `a_epoch = 1`), «reap ignores the acks» (quita el `if (A_LOAD(&a->a_acks) != a->a_cpus) return -1;`), «retype without the end bound» (quita `if (end > a->a_end) return -1;`), «cap_valid ignores the epoch» (quita la comparación de época). Cada uno debe quedar con `mp != mt` (no todos los objetivos demostrados); si se demuestra por completo, `FAIL ... the proof has no teeth`.
**Código de salida:** 0 si todo coincide; 1 si no.
**Qué defecto detecta:** contratos ACSL que no se cumplen (overflow, I1, I5, I6, época monótona) y especificaciones demasiado débiles que aceptan cualquiera de esas cinco rupturas.
**Notas:** si la copia rota ni siquiera produce un número de objetivos (`mp` vacío, p. ej. por error de compilación) el resultado es `FAIL`, no `OK`.

## Funciones

### `prove`
`prove() { # dir -> prints "proved total" }`  ·  `prove_l2.sh:14`

**Qué hace:** en el directorio dado corre `frama-c -wp -wp-rte -wp-prover alt-ergo -wp-timeout 30 -wp-par 4 -wp-no-print arena.c arena_proofs.c -cpp-extra-args="-I."` con `timeout 600` y extrae con `sed` el último `Proved goals: P / T`, imprimiendo `"P T"`.
**Parámetros:** `$1` — directorio. **Devuelve:** `"P T"` o vacío si no hay resumen.

### `mutant`
`mutant() { # name, python expression body that edits `s` }`  ·  `prove_l2.sh:23`

**Qué hace:** copia `arena.c`, `arena.h`, `arena_proofs.c`, `overflow.h` y `kassert.h` a un directorio temporal; ejecuta Python sobre `arena.c` con el cuerpo `$2` (que edita `s`), con `assert s != o` ("mutation did not apply"); corre `prove` sobre la copia; imprime `OK · broken arena.c (<name>) NOT proved: mp / mt` si `mp != mt`, o `FAIL ...` si se demostró o no hubo número; borra el directorio.
**Parámetros:** `$1` — nombre; `$2` — código Python de la mutación.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
