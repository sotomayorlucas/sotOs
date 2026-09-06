# Estilo del código propio

Convención adoptada por [ADR-0008](../decisions/0008-repository-structure-and-style.md).
El alcance adoptado comprende los 43 archivos C y headers propios de sotShell,
incluido el núcleo del editor, más sus pruebas C: 60 archivos en total. El resto
del árbol se incorpora por módulos revisados; esta cobertura no se extiende al
orquestador, LucAs ni a dependencias importadas.

## C

- Tabulaciones de ocho columnas para bloques; continuación de cuatro columnas.
- Tipo de retorno en una línea propia al definir funciones; llaves de funciones
  en una línea propia y llaves de controles junto a la condición.
- Una sentencia por línea. Evitar comprimir controles y retornos en una línea.
- Nombres `snake_case`, macros en mayúsculas y unidades visibles cuando ayuden.
- Ochenta columnas como orientación. Mantener literales de logs, comandos,
  ensamblador, tablas y datos cuando partirlos entorpezca su revisión.
- C11 para el código C. Las extensiones existentes requieren una razón y una
  toolchain compatible; el formateador no convierte el dialecto del programa.

La configuración usa el motor C/C++ de clang-format. Su campo `Standard: c++11`
es una opción de análisis del formateador, no una instrucción de compilar C como
C++. No se ordenan includes, reformulan comentarios ni parten literales de
cadenas automáticamente. El formato tampoco inserta llaves ni cambia lógica.
La variante toma la orientación de KNF; no pretende implementar toda la guía
de NetBSD con un preset automático.

## Instalar y comprobar el formato

Versión exacta: **clang-format 18.1.8**, declarada en
[`requirements-format.txt`](../../tools/repo/requirements-format.txt).
Preparación explícita en Linux/WSL, aislada del Python del sistema:

```sh
python3 -m venv tmp/format-venv
tmp/format-venv/bin/python -m pip install -r tools/repo/requirements-format.txt
just format-check
just format
```

La instalación descarga el paquete. El chequeo y el formato no descargan nada.
También se puede indicar una instalación existente con `CLANG_FORMAT` o
`python3 tools/repo/format.py --clang-format /ruta/clang-format --check`.
Una versión distinta falla antes de escribir fuentes.

[`format-scope.txt`](../../tools/repo/format-scope.txt) es la lista explícita de
adopción. `just format` sólo escribe esos archivos. El script rechaza imports,
rutas redirigidas y archivos fuera de la lista; no recorre dependencias. Para
seleccionar un subconjunto, usar rutas relativas a la raíz:

```sh
python3 tools/repo/format.py --write src/sotshell/history.c
```

Antes de ampliar la lista: separar la mudanza del formato, conservar un baseline,
revisar macros/asm/inicializadores y compilar el módulo real con sus tests. Los
tests que dependan del texto de una función deben adaptarse antes de formatearla.
No aplicar formato global a imports, fuentes generadas ni fixtures literales.

## Interfaces y comentarios

Los headers declaran contratos compartidos y son autocontenidos. Los detalles
privados quedan junto al módulo. Preferir estado privado a un nuevo `extern`
improvisado en un consumidor; declarar quién posee cada recurso, unidades,
rangos, duración de préstamos y convención de errores.

Comentarios técnicos revisados en inglés. El encabezado describe propósito,
estado e interfaz; los internos explican precondiciones, orden, ownership,
concurrencia y razones que el código no vuelve evidentes. No borrar una razón de
seguridad para acortar un archivo. Verificar lo que hace el código antes de
reescribir un comentario. Bitácoras y relatos de hitos pasan a documentación o
evidencia conservada, sin adjudicarles vigencia por moverlos.

No cambiar durante una limpieza ABI, opcodes, layout persistente, identidades de
procesos, autoridad de capabilities ni marcadores consumidos. Los bugs que
aparezcan se registran y reciben un cambio funcional identificable.

## Otros lenguajes

Python y shell usan cuatro espacios; CMake, YAML y JSON, dos. Las reglas de
EditorConfig se aplican por lenguaje y, para el piloto C, por rutas adoptadas.
Los scripts Python usan la biblioteca estándar cuando basta. Los tests host
compilan módulos productivos completos y sustituyen sólo fronteras externas
cuando sea necesario. Guías en español; papers en el idioma canónico de cada
publicación, sin copias editables divergentes.

Las pruebas C del piloto necesitan los runtimes ASan/UBSan del compilador host.
Bootstrap declara `libasan` y `libubsan` en Fedora; en Debian/Ubuntu se usan los
runtimes asociados al GCC instalado. Un runtime ausente es un fallo del entorno,
no se omite silenciosamente la instrumentación.
