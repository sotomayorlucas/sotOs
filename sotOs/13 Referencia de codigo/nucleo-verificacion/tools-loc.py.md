---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/loc.py
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/loc.py

**Propósito del archivo:** `tcb-loc`: cuenta las líneas de Ring 0 con las que se mide el presupuesto del TCB (tope del proyecto: 10000, ver `docs/tcb-budget.md`). La regla está fijada en el código para que el número no se pueda discutir: líneas no vacías y sin comentario de C y ensamblador bajo `core/`, excluyendo `test_*` y `cbmc_*` (arneses de verificación, no kernel). Los encabezados cuentan; los comentarios y las líneas en blanco no; una línea con código Y comentario cuenta una vez.

**Argumentos:** `loc.py [--budget N] [-v]`. `--budget N` (por defecto 0 = sin límite); `-v` lista las líneas por archivo.
**Qué comprueba:** `TCB (Ring 0) = N lines [/ budget M]`; sale con 1 solo si se dio `--budget` y se supera.
**Qué defecto detecta:** el crecimiento del TCB por encima del presupuesto. Los archivos considerados son `.c`, `.h`, `.S`, `.s` bajo `core/` (recursivo) cuyo nombre no empieza por `test_` ni `cbmc_`.

## Funciones

### `count`
`def count(path)`  ·  `loc.py:10`

**Qué hace:** lee el archivo; reemplaza cada comentario `/* ... */` (incluso multilínea, con `re.S`) por tantos saltos de línea como tenía; recorre las líneas, y en cada una borra el comentario de fin de línea (`//...` si el sufijo es `.c`/`.h`; `#...` o `;...` en cualquier otro caso, es decir ensamblador) y cuenta la línea si queda algo que no sea blanco.
**Parámetros:** `path` — un `pathlib.Path`.
**Devuelve:** número de líneas de código.
**Notas:** en los `.S`, todo lo que sigue a `#` se descarta, así que las directivas `#include`/`#define` del preprocesador no se cuentan; el recorte de `//` también tocaría un `//` dentro de una cadena C (no verificado si ocurre en `core/`).
**La usa:** el cuerpo del script (nivel de módulo).

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
