---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/spec/difftest.py
tags: [referencia, codigo, nucleo-verificacion]
estado: completo
---

# spec/difftest.py

**Propósito del archivo:** prueba diferencial (L0): la especificación Python ([[spec-arena_spec.py]]) y el núcleo C (`core/kern.c`, vía [[test_harness.c]]) deben coincidir tras CADA paso, tanto en el resultado como en el estado canónico completo. Genera una secuencia aleatoria con la misma distribución que `arena_spec.fuzz`, la aplica a la spec mientras la genera, alimenta la misma secuencia al binario del harness y compara línea a línea. Imprime la primera divergencia con la operación y ambos estados. Con `--mutant X` compila el C con `-DMUT_X` y EXIGE una divergencia (sin eso "coincide" no significa nada). Se invoca desde `just test-sotkernel-diff`.

Uso: `difftest.py` (200 semillas x 400 pasos, 2 CPUs) · `difftest.py --mutant X` · opciones `--seeds`, `--steps`, `--ncpu`.

## Estructuras y constantes
- `HERE`: directorio del script. `CORE`: `$SOTK_CORE` o `<HERE>/../core` (permite apuntar a otro árbol del núcleo).
- `MUTANTS`: los defectos del C aceptados por `--mutant`: `RETYPE_NO_ZERO`, `REVOKE_SKIP`, `KILL_NO_EPOCH`, `REAP_NO_ACK`, `REAP_KEEP_CAPS`, `DELETE_ORPHANS` (cada uno es un `#ifdef MUT_*` en `kern.c`). El bucle de `just test-sotkernel-diff` (`justfile`) recorre los SEIS (con `--seeds 100` cada uno), incluido `DELETE_ORPHANS`; además corre la comparación limpia con `--ncpu 2` y con `--ncpu 4 --seeds 100`. (El comentario del `justfile` sobre ese objetivo dice "cuatro variantes rotas": está desactualizado.)

## Funciones

### `build`
`def build(mutant=None, san=True)`  ·  `difftest.py:20`

**Qué hace:** compila el harness con `clang -std=c11 -O1 -g -Wall -Wextra -Werror -Wvla -I CORE`, con `-fsanitize=address,undefined -fno-sanitize-recover=all` si `san`, y `-DMUT_<mutant>` si se pasó; fuentes `test_harness.c`, `kern.c`, `arena.c`. Salida en `<tmp>/sotk_harness_<mutant|clean>`; `subprocess.run(check=True)` propaga un fallo de compilación como excepción.
**Parámetros:** `mutant` — nombre sin `MUT_`; `san` — activar sanitizadores.
**Devuelve:** ruta del binario.
**Estado que toca:** escribe un archivo en el directorio temporal del sistema (se reutiliza entre corridas).

### `gen`
`def gen(seed, steps, ncpu=2)`  ·  `difftest.py:32`

**Qué hace:** genera `steps` operaciones con `random.Random(seed)` y un `Model(ncpu)`, con la misma distribución de umbrales que `arena_spec.fuzz`. Para cada una aplica la operación a la spec, arma la línea de protocolo (`arena_create n`, `retype a t n`, `derive c r`, `revoke c`, `delete c`, `touch c`, `sleep_on t e`, `wake_all a`, `enter_kernel c a`, `arena_kill a`, `ipi_handler c`, `arena_reap a`, `schedule`) y el resultado esperado: `-` si la operación devuelve `None`, el id si devuelve uno, `.` si no devuelve nada, o el handle (`_h`) en `schedule`. Limpia `m.traces` (para que no crezca) y guarda `(op, res, render(m))`.
**Parámetros:** `seed`, `steps`, `ncpu`.
**Devuelve:** lista de tuplas `(línea de operación, resultado de la spec, estado canónico de la spec)`.
**Usa:** `Model`, `OBJ_TYPES`, `render`, `_h` de [[spec-arena_spec.py]] · **La usa:** `compare`.
**Notas:** las ids son canónicas (1, 2, 3...), por eso el harness traduce con `real_id`/`made`.

### `compare`
`def compare(binary, seeds, steps, ncpu=2, quiet=False)`  ·  `difftest.py:74`

**Qué hace:** por cada semilla: `gen`, arma la entrada `init <ncpu>\n` + una operación por línea, ejecuta el binario con `subprocess.run` (stdin/stdout capturados), y revisa: código de salida 0 (si no: `(seed, -1, "harness exited N: ...", "", "")`); el mismo número de líneas que operaciones (si no: `(seed, n_lineas, "line count differs", ...)`); y que cada línea `== f"{res} | {estado}"`. Se detiene en la primera diferencia.
**Parámetros:** `binary` — harness; `seeds` — iterable; `steps`; `ncpu`; `quiet` — no se usa.
**Devuelve:** `None` si todo coincide; si no, la tupla `(seed, índice de paso o -1, operación o mensaje, línea esperada, línea obtenida)`.
**Usa:** `gen` · **La usa:** `main`.

### `main`
`def main()`  ·  `difftest.py:91`

**Qué hace:** parsea `--mutant` (uno de `MUTANTS`), `--seeds` (200), `--steps` (400), `--ncpu` (2); compila con `build(a.mutant)` y compara. Modo mutante: si no hubo divergencia imprime `FAIL · mutant X was NOT detected` y devuelve 1; si la hubo, `OK · mutant X detected: seed S step I (op)` y devuelve 0. Modo normal: si hubo divergencia imprime `DIVERGENCE seed .. step .. op ..` con las dos líneas (`spec:` y `C   :`) y devuelve 1; si no, `OK · C core == spec on ...` y 0.
**Devuelve:** código de salida (`sys.exit(main())`).
**Defecto que detecta:** cualquier diferencia observable entre `kern.c` y la spec; con los mutantes, que el test tiene dientes para cada `MUT_*`.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
