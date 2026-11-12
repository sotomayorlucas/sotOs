---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/spec/test_arena_spec.py
tags: [referencia, codigo, nucleo-verificacion]
estado: completo
---

# spec/test_arena_spec.py

**Propósito del archivo:** pruebas `unittest` de la especificación ejecutable [[spec-arena_spec.py]] (`just test-sotkernel-spec`). Dos mitades y la segunda es la importante: (1) el modelo CORRECTO sobrevive al fuzzer (no dispara ningún invariante) y (2) cada MUTACIÓN (un defecto reconstruido) es detectada por el invariante escrito para ella. Una corrida verde con invariantes que no pueden dispararse no prueba nada, así que una mutación no detectada falla el test igual que un bug del modelo.

## Estructuras y constantes
- `EXPECT`: mapa mutación → tupla de prefijos de invariante con los que debe empezar el primer informe: `kill_no_epoch` I5, `retype_past_end` I1/I2, `retype_overlap` I2, `reap_ignores_acks` I6, `kill_waits` I6, `ipi_takes_bkl` I6, `sleeper_cross_arena` I4, `sched_no_epoch` I5, `retype_no_zero` Z, `revoke_leaves_child` cdt/I5.
- `SEEDS = range(300)`, `STEPS = 400`.

## Funciones

### `CorrectModel`
`class CorrectModel(unittest.TestCase)`  ·  `test_arena_spec.py:23`

**Qué hace:** grupo de pruebas del modelo sin mutación (4 métodos, abajo).

### `CorrectModel.test_fuzz_finds_nothing`
`def test_fuzz_finds_nothing(self)`  ·  `test_arena_spec.py:24`

**Qué hace:** para cada semilla de `SEEDS`, `fuzz(s, STEPS)` debe devolver violaciones vacías; si no, falla con la semilla, el largo del log y las violaciones.
**Detecta:** un invariante que se rompe en el modelo correcto (bug del modelo o invariante mal escrito).

### `CorrectModel.test_fuzz_actually_exercises_the_interesting_paths`
`def test_fuzz_actually_exercises_the_interesting_paths(self)`  ·  `test_arena_spec.py:29`

**Qué hace:** "sin violaciones" solo es evidencia si la corrida llegó a kill → ipi → reap → reuso. Acumula en un `Counter` los nombres de operación de los logs de todas las semillas y exige > 200 ejecuciones de `arena_kill`, `ipi_handler`, `arena_reap`, `retype`, `sleep_on`, `schedule`, `revoke`. Luego repite 60 veces un escenario dirigido: arena de 4 páginas, un `frame` con `touch`, `enter_kernel(0)`, `arena_kill`, `ipi_handler(0)`, `arena_reap`; exige que la arena quede `FREE`, que `arena_create(4)` devuelva la MISMA arena, que la capacidad vieja `c` no resuelva (I5) y la nueva sí, y `check(m) == []`.
**Detecta:** un fuzzer degenerado que no ejercita los caminos críticos, o reutilización de arena que resucite capacidades.

### `CorrectModel.test_kill_does_not_wait_and_reap_needs_all_acks`
`def test_kill_does_not_wait_and_reap_needs_all_acks(self)`  ·  `test_arena_spec.py:53`

**Qué hace:** `Model(ncpu=3)`, una arena en la que entran las tres CPUs; `arena_kill` vuelve en el acto y cada buzón tiene 1 entrada; con solo el ack de la CPU 0, `arena_reap` NO libera (estado distinto de `FREE`); tras los acks de 1 y 2, sí; `check(m) == []`.
**Detecta:** I6 (kill que espera, reap sin todos los acks).

### `CorrectModel.test_stale_thread_is_never_resumed`
`def test_stale_thread_is_never_resumed(self)`  ·  `test_arena_spec.py:66`

**Qué hace:** arena de 8 páginas con un `tcb` y un `endpoint`; el hilo duerme, se mata la arena y se llama `wake_all`; `schedule()` debe devolver `None` (la entrada vieja se descartó, nunca se reanuda).
**Detecta:** I4/I5 (reanudar un hilo de una arena muerta).

### `Mutations`
`class Mutations(unittest.TestCase)`  ·  `test_arena_spec.py:74`

**Qué hace:** grupo con un único método.

### `Mutations.test_every_mutation_is_caught`
`def test_every_mutation_is_caught(self)`  ·  `test_arena_spec.py:75`

**Qué hace:** afirma que `set(EXPECT) == set(MUTATIONS)` (toda mutación tiene expectativa y viceversa). Para cada mutación recorre las semillas con `fuzz(s, STEPS, mutation=mut)` hasta el primer informe de violación; exige que exista (si no: "its invariant has no teeth") y que empiece con alguno de los prefijos de `EXPECT[mut]` (si no: "caught by the wrong invariant").
**Detecta:** invariantes sin dientes o que atrapan el defecto por la razón equivocada.

### `ReuseWhenTheWatermarkIsFull`
`class ReuseWhenTheWatermarkIsFull(unittest.TestCase)`  ·  `test_arena_spec.py:89`

**Qué hace:** regresión hallada por el primer usuario de las syscalls de objeto: con el pool no tipado totalmente tallado, una arena FREE del mismo tamaño debe poder reutilizarse (solo una arena NUEVA necesita memoria fresca).

### `ReuseWhenTheWatermarkIsFull.test_full_pool_still_reuses`
`def test_full_pool_still_reuses(self)`  ·  `test_arena_spec.py:93`

**Qué hace:** `Model(ncpu=1, mem_pages=8)`: crea dos arenas de 4 páginas (pool lleno); una tercera de 4 devuelve `None`; mata `a`, `ipi_handler(0)`, `arena_reap(a)`; `arena_create(4)` devuelve `a` (reuso aunque la marca de agua esté al tope) y `arena_create(2)` devuelve `None` (otro tamaño necesita memoria fresca).
**Detecta:** que `arena_create` exija memoria fresca antes de intentar reusar una arena FREE.

### `__main__`
`if __name__ == "__main__"`  ·  `test_arena_spec.py:106`

**Qué hace:** `unittest.main(verbosity=2)`.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
