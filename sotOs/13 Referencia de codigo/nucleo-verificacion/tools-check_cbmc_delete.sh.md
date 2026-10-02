---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/check_cbmc_delete.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/check_cbmc_delete.sh

**Propósito del archivo:** L1 dirigido para `k_delete` ([[cbmc_delete.c]]): sobre la cadena A > B > C, borrar cualquiera la reubica correctamente y un `k_revoke` posterior sigue alcanzando a los descendientes. El núcleo tal cual debe verificar; `MUT_DELETE_ORPHANS` debe ser RECHAZADO. Tarda segundos. (El paso inductivo de [[tools-check_cbmc.sh]] no puede mostrar este defecto: requiere tres capacidades y con cuatro no terminó.)

**Argumentos:** ninguno; `CBMC` por entorno (por defecto `$HOME/.local/opt/cbmc/usr/bin/cbmc`, luego `cbmc` del PATH; sale 2 con `no cbmc`).
**Qué hace:** desde `core/` corre `cbmc cbmc_delete.c kern.c arena.c` con `-DARENA_MAX=2 -DMEM_PAGES=2 -DMAX_CAPS=4 -DMAX_SLEEP=1 -DMAX_RUNQ=1 -DMAX_MBOX=1 -DMAX_CPU=2 --object-bits 12 --unwind 6 --unwinding-assertions --bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --sat-solver cadical` con `timeout 900`. Dos corridas: sin mutante exige `VERIFICATION SUCCESSFUL` (`OK · k_delete: the chain is reparented for every victim`); con `-DMUT_DELETE_ORPHANS` exige `VERIFICATION FAILED` (`OK · MUT_DELETE_ORPHANS rejected`).
**Código de salida:** 0 si ambas coinciden con lo esperado; 1 si no.
**Qué defecto detecta:** reubicación incorrecta de hijos en `k_delete` y un harness sin dientes.

## Funciones

### `run`
`run() { ... "$@" }`  ·  `check_cbmc_delete.sh:9`

**Qué hace:** ejecuta CBMC con los parámetros fijos de arriba más los argumentos extra (`"$@"`, p. ej. `-DMUT_DELETE_ORPHANS`), capturando stdout y stderr (`2>&1`).
**Devuelve:** la salida de CBMC (el llamador busca `VERIFICATION SUCCESSFUL/FAILED` con `grep`).

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
