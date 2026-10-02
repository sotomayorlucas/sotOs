---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/check_cbmc.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/check_cbmc.sh

**Propósito del archivo:** orquesta L1 para `core/kern.c`: (1) toda operación preserva el invariante `wf()` desde CUALQUIER estado bien formado (paso inductivo de [[cbmc_step.c]], 13 operaciones x 4 grupos de propiedades más `k_init`); (2) núcleos rotos (`-DMUT_*`) deben ser RECHAZADOS; y luego llama a [[tools-check_cbmc_delete.sh]]. Pesado (unos 20 min en 22 núcleos, hasta ~7 GB) y opt-in: `just test-sotkernel-cbmc`. Necesita CBMC.

**Argumentos:** ninguno (se ubica en `tools/`).
**Qué hace:**
1. Corre `bash ./run_cbmc_step.sh` ([[tools-run_cbmc_step.sh]]) filtrando con `grep -E "^(OK|FAIL|ERROR) ·|\[avance\] terminado"`.
2. Para cada `"MUTANTE OP"` de `KILL_NO_EPOCH 9`, `REAP_NO_ACK 11`, `RETYPE_NO_ZERO 1`, `REVOKE_SKIP 3`, `REAP_KEEP_CAPS 11` corre `run_cbmc_step.sh <OP>` con `EXTRA_DEFS=-DMUT_<X>` y `LOGDIR=/tmp/cbmc-mut-<X>`; si aparece alguna línea `FAIL ·` imprime `OK · MUT_X rechazado: ...`; si no, `FAIL · MUT_X NO fue rechazado: el invariante no lo ve` y marca fallo.
3. Llama a `check_cbmc_delete.sh` (cubre `MUT_DELETE_ORPHANS`, que necesita 3 capacidades; también lo rechaza `spec/difftest.py`, según el comentario del propio script).
**Código de salida:** 0 si no se marcó ningún fallo.
**Qué defecto detecta:** que el invariante no sea inductivo, o que sea demasiado débil para ver un defecto concreto.
**Observaciones sobre el propio script (leídas del código, no ejecutadas):** (a) el encabezado y el título de la sección 2 dicen «cuatro núcleos rotos» pero el bucle recorre cinco; (b) el `|| fail=1` del paso 1 se evalúa sobre la tubería `run_cbmc_step.sh | grep`, y como el script usa `set -o pipefail` el código 1 de `run_cbmc_step.sh` (algún `FAIL`/`ERROR`) sí se propaga; (c) la línea `bash -c 'exit 0'` no hace nada.
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
