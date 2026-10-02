---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/doc_coverage.py
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/doc_coverage.py

**Propósito del archivo:** verificador de cobertura de la referencia de código del vault: toda función definida en un archivo fuente debe tener una sección `### `nombre`` en su nota bajo `sotOs/13 Referencia de codigo/`. Corre en el host (Python 3), sin dependencias.

**Argumentos:** `doc_coverage.py [--list] [archivos relativos a sotkernel/ ...]` (sin archivos: todo `.c/.h/.S` bajo `core/`, `include/`, `libsot/`, `rt/`, `root/`). `--list` solo imprime cada archivo con su número de funciones y los nombres, sin mirar las notas.
**Qué comprueba:** para cada fuente extrae el conjunto de funciones y busca el literal ``### `nombre` `` en la nota correspondiente (`core/a/b.c` → `a-b.c.md`; otros árboles conservan el primer directorio: `include/sot/ipc.h` → `include-sot-ipc.h.md`), encontrada en cualquier carpeta del vault.
**Salida y código:** una línea por archivo (`ok`, `NO NOTE` o `MISSING n` + nombres) y `TOTAL n functions, m without a section`; sale con 1 si falta alguna sección (o falta la nota).
**Qué defecto detecta:** funciones sin documentar o notas inexistentes. No verifica la calidad ni la exactitud del texto, ni cubre Python/shell.

## Estructuras y constantes
- `ROOT`: directorio `sotkernel/` (dos niveles sobre el script). `VAULT`: `<repo>/sotOs/13 Referencia de codigo`.
- `KEYWORDS`: palabras que parecen llamada seguida de `{` pero no son funciones (`if`, `for`, `while`, `switch`, `return`, `sizeof`, `do`, `else`, `defined`, `__attribute__`, `_Static_assert`, `typeof`, `__typeof__`, `asm`, `__asm__`, `_Alignof`).

## Funciones

### `strip_c`
`def strip_c(t)`  ·  `doc_coverage.py:16`

**Qué hace:** recorre el texto `t` y elimina comentarios `//` (hasta el salto de línea) y `/* */` (los reemplaza por tantos `\n` como contenían, para conservar el número de líneas), y vacía el contenido de literales de cadena y de carácter (deja `""`/`''`, saltando escapes `\x`).
**Devuelve:** el texto limpio como `str`.
**La usa:** `c_functions`.

### `c_functions`
`def c_functions(path)`  ·  `doc_coverage.py:35`

**Qué hace:** (1) con regex sobre el texto crudo (continuaciones `\`+salto unidas) toma todas las macros tipo función `#define NOMBRE(`; (2) limpia con `strip_c`, borra las líneas de preprocesador (con continuaciones) y recorre el texto contando llaves; cada `{` a profundidad 0 precedido por `)` cuenta como cuerpo de función: retrocede hasta el `(` correspondiente y toma el identificador anterior si no está en `KEYWORDS`.
**Devuelve:** lista de nombres (macros y funciones, con posibles repetidos).
**Notas:** declaraciones sin cuerpo (`uint8_t nondet_u8(void);`) no cuentan; la condición `or True` en la línea de macros hace que se acepten también nombres que empiezan con `_`.
**La usa:** `main`.

### `asm_functions`
`def asm_functions(path)`  ·  `doc_coverage.py:68`

**Qué hace:** por línea, toma los nombres de `.globl nombre` y las etiquetas en columna 0 (`nombre:`) que no empiezan por `.L`.
**Devuelve:** lista de nombres.
**La usa:** `main` (para `.S`).

### `note_name`
`def note_name(rel)`  ·  `doc_coverage.py:78`

**Qué hace:** parte la ruta relativa por `/`, quita el primer componente si es `core`, une con `-` y agrega `.md`.
**Devuelve:** nombre del archivo de nota.

### `find_note`
`def find_note(name)`  ·  `doc_coverage.py:85`

**Qué hace:** recorre `VAULT` con `os.walk` y devuelve la ruta del primer archivo con ese nombre; `None` si no hay.

### `sources`
`def sources(args)`  ·  `doc_coverage.py:91`

**Qué hace:** si `args` no está vacío lo devuelve tal cual; si no, junta los `.c/.h/.S` bajo `core`, `include`, `libsot`, `rt`, `root` y los devuelve ordenados, relativos a `ROOT`.

### `main`
`def main()`  ·  `doc_coverage.py:102`

**Qué hace:** ver «Salida y código» arriba. Por archivo usa `asm_functions` o `c_functions`, deduplica y ordena, localiza la nota, calcula los nombres sin sección y acumula totales. Con `--list` imprime y no calcula faltantes.
**Estado que toca:** solo lectura de archivos; imprime por `stdout`; `sys.exit(1)` si hay faltantes.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
