# Herramientas de build

`demo_scenario.py` genera el prefijo de la demo headless a partir de
[`demo-scenarios.json`](../../src/sotshell/demo-scenarios.json). La selección
afecta sólo a ese proceso de build y funciona con LEAN y FULL:

```sh
python3 tools/build/demo_scenario.py list
SOTOS_DEMO_SCENARIO=bbsh just build
just build
```

El último comando, sin la variable en su entorno, reconstruye el catálogo
normal. No se guarda la selección en CMakeCache ni se editan fuentes. Para un
escenario personalizado basta el nombre declarado en el manifiesto; un nombre
desconocido detiene el build antes de escribir una configuración nueva.

| Escenario | Prefijo | Consumidor |
| --- | --- | --- |
| `default` | Ninguno | Build normal |
| `bbsh` | `bbsh` | Gates de shell y ls-churn |
| `mmap-leak` | `leak-probe`, `mcap-probe` | Gate de mmap |
| `vspace-churn` | `vspace-churn` | Gate del vspace de orch |
| `soak` | `soak` | Runner de endurance |
| `ubench` | `ubench` | Runner de bare metal |
| `fidelity` | Una línea de probes | Comparación Alpine/sotOs |

`command fidelity` imprime esa línea para el lado Alpine; el mismo manifiesto
genera los bytes enviados al guest. No hay dos copias editables de la batería.
La referencia histórica en `tests/host/sotshell/legacy-prefixes.json` es un
fixture de migración: se capturó ejecutando los antiguos transformadores y no
debe regenerarse automáticamente desde el nuevo manifiesto.

## Archivos y dependencias

El target `sotshell-demo-config` ejecuta el generador en cada build. Produce
`demo-prefix.inc` y `demo-config.json` junto al ejecutable de sotShell, sin
reescribir archivos cuyos bytes ya coinciden. El compilador consume el include;
Ninja y Make recompilan el catálogo cuando cambia el prefijo. Cambiar LEAN/FULL
sigue siendo responsabilidad de la opción CMake existente.

Después de empaquetar correctamente el disco, el target `sotfs-img` copia la
configuración a `build/images/DEMO.json`. La configuración del build puede
cambiar después: ese archivo acompaña a la imagen que se empaquetó. Identifica
escenario, perfil y prefijo; no es un hash del disco, una atestación ni un PASS
de ejecución. Una imagen antigua o suministrada con `SKIP_BUILD=1` puede no
tenerlo; sus resultados siguen dependiendo de las pruebas y hashes del runner.

El layout de seL4 llega al módulo por `projects/sotOs`; CMake resuelve primero
el directorio real para localizar el generador. Se comprueba esa ruta mediante
un symlink real en las pruebas host, además de compilar el target productivo.

```sh
just test-sotshell-unit
```

La suite cubre equivalencia con los siete consumidores, cambios incrementales,
ausencia de selección persistida, fallos antes de sobrescribir resultados y
preservación de UTF-8/comillas/barras/trigraphs en las cadenas C. El generador
no ejecuta los comandos del manifiesto.

Un build especializado deja su ejecutable e imagen especializados hasta el
siguiente build normal. Como cualquier build del proyecto, no se deben ejecutar
dos compilaciones con configuraciones distintas sobre la misma carpeta. La
consolidación de runners y su gestión de procesos/evidencias sigue en R4.
