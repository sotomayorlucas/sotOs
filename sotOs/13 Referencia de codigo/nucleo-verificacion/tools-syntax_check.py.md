---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/syntax_check.py
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/syntax_check.py

**Propósito del archivo:** compila en modo `-fsyntax-only` los archivos indicados con EXACTAMENTE los flags del árbol de build (leídos de la base de datos de compilación de ninja), sin tocar sus salidas. Útil para validar un cambio sin disparar una recompilación. Script lineal sin funciones.

**Argumentos:** `syntax_check.py <build-dir> archivo...`.
**Qué hace:** `ninja -C <build-dir> -t compdb` → JSON; indexa las entradas por ruta real. Por cada archivo pedido busca sus comandos (puede haber varios); si no hay, imprime `NO COMMAND <archivo>` y sigue (no cuenta como fallo). Reconstruye la línea con `shlex`, quitándole `-o <x>`, `-MD`, `-MMD`, `-MT <x>`, `-MF <x>`, agrega `-fsyntax-only` y la ejecuta en el directorio de la entrada.
**Salida y código:** `ok   <archivo>` o `FAIL <archivo>` más hasta 1500 caracteres de las líneas de `stderr` que contienen `error`; sale con 1 si alguno falló.
**Qué defecto detecta:** errores de compilación (sintaxis, tipos, `-Werror`) en archivos del árbol real sin generar objetos.
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
