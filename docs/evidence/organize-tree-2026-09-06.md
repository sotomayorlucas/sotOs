# Organización de pruebas host y retirada de temporales

Fecha: 2026-09-06. Tramo de organización del
[plan de limpieza](../plans/repository-cleanup.md), posterior al refactor de
sotnano. Se conservan los cambios locales anteriores y los 32 traslados de
documentación, capturas y paper ya preparados.

## Árbol y entradas

Se trasladan **37 pruebas Python** de `tools/` y `tools/repo/` a estas carpetas:

| Carpeta | Pruebas | Responsabilidad |
| --- | ---: | --- |
| `tests/host/source/` | 18 | Contratos C, fixtures y estructura de gates |
| `tests/host/evidence/` | 6 | Reportes y capturas retenidos |
| `tests/host/repository/` | 5 | Inventario, formato, documentación y marcadores |
| `tests/host/serial/` | 4 | Framing y verificadores serial/SSH |
| `tests/host/fingerprints/` | 3 | Parsers IP, TCP y TLS |
| `tests/host/packaging/` | 1 | Empaquetado de sysroot |

Las implementaciones de herramientas y los gates que arrancan el sistema
conservan sus rutas. Las recetas `just test-*` mantienen sus nombres; se
actualizan sus rutas, las llamadas de los certificados ejecutables y los
enlaces actuales. Los tests resuelven explícitamente la raíz y los imports de
la herramienta productiva, sin depender de ser vecinos en `tools/`.

Los nuevos índices de [tests](../../tests/README.md),
[tests host](../../tests/host/README.md) y [herramientas](../../tools/README.md)
explican el árbol y los comandos. El
[manifiesto de mudanza](../reference/relocations-host-tests-2026-09-06.json)
registra cada ruta anterior, destino y hashes antes/después. Las menciones en
los reportes de refactor fechados y los snapshots siguen identificando el
árbol de aquella ejecución; no se copian sus PASS a esta entrega.

## Retirada y recuperación

Se archivan **115 archivos temporales** de refactors cerrados: drivers, scripts
de extracción/comprobación, listas de casos, punteros a bundles y copias C
previas. Suman **389.539 bytes**. Cada entrada del ZIP se vuelve a leer y
comparar con el manifiesto antes de borrar su archivo suelto. Se retira sólo
la lista exacta y sólo si sus bytes siguen coincidiendo con los archivados.

El archivo de recuperación es
`evidence/organize-tree-20260906T175139Z/retired-temporaries.zip`, acompañado de
`retired-temporaries.json`. No se debe descomprimir encima del árbol actual:
seleccionar una entrada por su ruta y compararla antes de recuperar. Los scripts
históricos pueden depender de otras entradas del ZIP o de sus bundles originales.
Sus copias de evidencia continúan disponibles.

También se eliminan **16 archivos de bytecode Python** regenerable
(217.865 bytes) de `tools/` y `tests/`, y sus **ocho carpetas de caché vacías**.
El manifiesto conserva ruta, tamaño y hash. No se recorren enlaces hacia
dependencias. Al terminar, `tmp/` contiene sólo `format-venv/` y `pdfs/`.

`tmp/format-venv/` permanece porque contiene el formateador fijado. También se
conservan `tmp/pdfs/`, `output/`, publicaciones versionadas, evidencia, fuentes
guest, dependencias, imágenes y archivos de configuración local. No se usa
una regla global de borrar logs, binarios o todo `tmp/`.

## Comprobaciones y deuda encontrada

Se ejecutaron las 37 pruebas **antes de la mudanza**: 35 pasaron y dos fallaron.
La comparación final, invocando las rutas nuevas desde un directorio temporal
ajeno al repositorio, conserva esos mismos resultados. Una comparación del AST
verifica que las definiciones de funciones y clases mantienen sus cuerpos;
se permite sólo actualizar las rutas literales trasladadas. No se eliminan
aserciones ni se sustituyen verificadores por stubs para obtener verde.

Los dos fallos previos están fuera de la selección de `just test`:

- `test_leak_gates_kvm_preflight.py` sigue buscando una invocación literal
  `timeout ... qemu-system-x86_64`; `ls-churn-oom-gate.sh` usa el supervisor.
  El test debe comprobar la frontera de lanzamiento vigente y su salida
  BLOCKED, en vez de depender de ese texto anterior.
- `test_t3_recon_artifact.py` espera siete divergencias estructurales. El CSV
  retenido tiene una, con 18 variaciones benignas y 11 coincidencias exactas.
  Hace falta reconciliar test, reporte y procedencia del corpus; cambiar el
  número esperado por sí solo no validaría el experimento.

La primera ejecución después de mover encontró además un import de `run` que
antes funcionaba por compartir carpeta con el script productivo. Se corrigió
la ruta de import del test de evidencia SSH y se conservó el intento fallido.
El caso vuelve a pasar; el código productivo del combo permanece intacto.

La batería general posterior da **50/50 suites host aprobadas**. El chequeo
de formato conserva 60 archivos sin diferencias; el inventario devuelve cero
problemas de clasificación/rutas y cero raíces locales desconocidas. Los dos
fallos adicionales descritos arriba permanecen visibles fuera de esa selección.

Esta entrega no ejecuta un nuevo boot QEMU ni modifica código C o imágenes del
sistema operativo. R4 avanza en la organización de tests; la migración de gates,
fixtures, bibliotecas y carpetas restantes sigue en el plan. R6 conserva su
aceptación integral pendiente de evidencia serial, documentada en su propio
reporte.

## Identificación del lote

Bundle: `evidence/organize-tree-20260906T175139Z/`.
Base Git: `89d950f98858a410f548abc806d2fda71fc36ee5` con modificaciones locales.
El snapshot previo conserva **2.042 archivos** y cada entrada se verifica por
hash. El manifiesto del lote final distingue esta mudanza del trabajo anterior;
el índice conserva los movimientos anteriores sin restauraciones globales.

| Archivo | SHA-256 |
| --- | --- |
| Snapshot `source.zip` | `3913f18444a9ba69e29065c375ef6572fe45c0a912750203244e03c7e07a609f` |
| Temporales `retired-temporaries.zip` | `a36d6f697b7c1927dd75f6119fa479f862bb0f7c44617cc0f35eb38bb76b6dd6` |

Se retienen las fuentes previas, scripts de mudanza, logs antes/después,
comprobación de definiciones y manifiestos. `final-checks.json` registra las
comprobaciones finales y las retiradas efectivas; `lot.zip` guarda las fuentes
del tramo y `lot-manifest.json` registra también las rutas que desaparecen.
