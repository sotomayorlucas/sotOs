# Inventario del repositorio

`inventory.py` clasifica los archivos seguidos por Git y los nuevos no
ignorados. `layout.json` declara componentes, imports, familias de destino y
raíces locales permitidas. No mueve, elimina ni formatea archivos.

```sh
python3 tools/repo/inventory.py --check
python3 tools/repo/inventory.py --json > evidence/repository-inventory.json
python3 tools/repo/inventory.py --json --references src/sotshell/main.c
python3 tests/host/repository/test_inventory.py
```

`--check` falla ante clasificación faltante, rutas no portables, colisiones por
mayúsculas/Unicode, archivos de entrada ausentes, ancestros que sean symlinks
o elementos locales desconocidos en la raíz. Un fallo solicita revisión; no
autoriza un borrado. `--references` busca menciones literales de una ruta en
las entradas de texto. No descubre referencias construidas dinámicamente ni
dependencias semánticas: el build y sus generadores aún deben revisarse al mover.

Los enlaces se registran sin seguirlos. No se recorre `external/`, `projects/`,
`build/` ni `evidence/`: Git proporciona las entradas y sólo se lista la raíz
local. Por eso una captura o una dependencia materializada no se convierte en
código propio a formatear ni en documentación activa a comprobar.

Las categorías indican tratamiento y destino propuesto, no prueban procedencia
o licencia. `upstream-unverified` y `binary-or-generated-review` identifican
entradas que requieren manifiesto antes de una mudanza. Las bibliotecas
empaquetadas con un probe guest permanecen distintas de su fuente C local.

Para añadir un componente se actualiza `layout.json` y se revisa el inventario.
Para añadir una excepción de clasificación se añade un caso al test. Los
scripts funcionan con la biblioteca estándar de Python y Git en Linux y Windows.

## Formato del piloto C

`format.py` usa `format-scope.txt`, la clasificación del inventario y la versión
exacta de clang-format declarada en `requirements-format.txt`. No deduce el
alcance a partir de un recorrido global. `just format-check` es de sólo lectura;
`just format` aplica el resultado. Instalación y reglas:
[guía de estilo](../../docs/development/style.md).

[`test_format.py`](../../tests/host/repository/test_format.py) comprueba rechazo de imports/rutas ajenas, redirects y fallos
de herramienta antes de escribir. Las pruebas del módulo productivo viven en
`tests/host/sotshell/` y se ejecutan con `just test-sotshell-unit`.
