---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/run_gate_sotk.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/run_gate_sotk.sh

**Propósito del archivo:** compatibilidad con hábitos antiguos: los gates ahora arrancan `build/`, que ES el build de sotKernel (sotKernel es el predeterminado), así que este script solo ejecuta el gate tal cual.

**Argumentos:** `run_gate_sotk.sh tools/<nombre>-gate.sh [args...]`.
**Qué hace:** calcula la raíz del repo (dos niveles sobre el script), toma el primer argumento como gate, hace `cd` a la raíz y `exec bash <gate> <args>`; el código de salida es el del gate.
**Qué comprueba:** nada propio.
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
