# sotShell

Consola nativa del operador. Recibe capabilities de endpoints y de dos registros
UART; consulta al orquestador mediante IPC. Los comandos que lanzan un programa
Linux lo hacen dentro de un sotBox, con la política indicada por cada handler.

| Archivo | Responsabilidad actual |
| --- | --- |
| `main.c` | Inicialización, selección de modo, despacho de otros dominios y shutdown; todavía requiere descomposición |
| `execute.c`, `execute.h` | Preparación de líneas, redirecciones soportadas, reconstrucción de argv y reentrada acotada al despacho |
| `commands_services.c`, `commands_services.h` | Registro de `systemctl`/`cron`, argumentos y comunicación con sus endpoints prestados |
| `commands_files.c`, `commands_files.h` | Comandos de archivos, resolución de rutas y propiedad del directorio actual del operador |
| `console.c`, `console.h` | Capabilities UART prestadas, entrada serial/teclado, latch F12, readline y salida al framebuffer |
| `demo.c`, `demo.h` | Catálogo del guion headless y selección LEAN/FULL; sin IPC ni ejecución |
| `demo-scenarios.json`, `demo-config.cmake` | Prefijos por escenario y generación dentro del build |
| `readline.c`, `readline.h` | Edición de línea, secuencias ANSI e integración de historial/completion |
| `history.c`, `history.h` | Historial en RAM y cursor de navegación; devuelve copias al llamador |
| `completion.c`, `completion.h` | Comandos sugeridos y consulta de rutas al VFS |
| `parser.c`, `parser.h` | Tokenización y representación de comandos/redirecciones |
| `glob.c`, `glob.h` | Expansión de patrones consultando el VFS |
| `sotnano.c`, `sotnano.h` | Gap buffer, movimiento, render, búsqueda y edición/undo |
| `sotnano_session.c` | Sesión del editor: carga/guardado por IPC, teclas y estado de guardado |

## Contrato de ejecución y comandos de servicios

`main.c` entrega cada línea a `sotshell_execute()` con un callback de despacho.
El ejecutor conserva el almacenamiento del parser hasta que retorna el callback;
éste no puede retener la línea. La entrada del parser para glob se configura con
`sotshell_parser_init()` y su endpoint queda privado. Los comandos ajenos al
módulo de servicios o archivos siguen despachándose en `main.c`.

`sotshell_services_dispatch()` devuelve si reconoció el nombre y entrega el
resultado del handler por separado. Así un contador positivo, un error negativo
y un comando desconocido siguen siendo resultados distintos. El módulo conserva
los dos endpoints delegados, incluidos cero y el badge de cron, sin crear ni
revocar capabilities. Comparte el parseo de acción/nombre, con los límites
existentes de 15 y 63 bytes y nombres que conservan el resto de la línea.

El transporte de estos servicios sigue siendo de **diez palabras MR**: opcode,
argumento/padding y ocho palabras para el nombre. No equivale a copiar sus
structs C contiguamente. Cada handler conserva también su orden de validación:
`systemctl` comprueba la acción antes que la disponibilidad; `cron`, al revés.

La extracción no amplía la sintaxis implementada: pipelines ejecutan sólo el
primer comando; las redirecciones de cat/tail/grep usan CAT seguido de INSTALL;
`>>` sigue reemplazando y `tail >` copia ese payload. La reconstrucción elimina
comillas y puede reinterpretar operadores; una segunda reconstrucción se corta
con resultado 1. Los errores de parseo conservan el fallback de línea original.
Estos límites tienen pruebas de regresión y requieren cambios funcionales
separados. El listado utilizado por glob sigue limitado por el reply de VFS.

## Contrato de archivos y directorio actual

`commands_files.c` reúne `ls`/`dir`, `cd`, `pwd`, `cat`, `install`, `mkdir`,
`rm`, `tail`, `grep` y `bininstall`. Su dispatcher separa reconocimiento y
resultado, como el de servicios. Recibe el endpoint para cada llamada; no lo
retiene ni administra capabilities. Las llamadas son síncronas y serializadas.

El directorio actual empieza en `/` y es privado. `sotshell_files_cwd()` presta
una vista de sólo lectura para los dos prompts y para el lanzamiento de comandos
reales; un `cd` posterior modifica su contenido. No se exporta un buffer mutable.
`cd` conserva la resolución léxica de `.`, `..`, barras repetidas y espacios
externos, y sigue aceptando rutas inexistentes sin consultar stat.

Los comportamientos de rutas existentes siguen siendo distintos: `ls`/`dir`,
`cat`, `mkdir`, `rm` y `tail` resuelven contra cwd; `install` y `grep` conservan
el argumento crudo. `bininstall` recibe nombres del binstore o rutas absolutas
de sotFS, y el destino instalado sombrea la entrada de sólo lectura al lanzar
procesos. Redirecciones, glob y editor mantienen sus contratos propios.

`cat` continúa un encabezado de 512 bytes con READ_AT; un error de continuación
conserva la salida parcial y el retorno 0. `tail` y `grep` sólo procesan hasta
511 bytes del primer CAT. `tail` selecciona las últimas cinco líneas de ese
fragmento; `grep` sin coincidencias devuelve 0. El listado muestra como máximo
16 entradas y `install` trunca contenido a 255 bytes. El parseo de `bininstall`
todavía interpreta el sobrante de un origen mayor de 63 bytes como destino.
Son límites funcionales conservados, no garantías de semántica POSIX.

Las pruebas host compilan el módulo completo con ASan/UBSan y verifican el
payload IPC, padding, longitudes de respuesta, lecturas por chunks, rutas,
truncación, errores y salida. El ensayo comparativo en la consola nativa queda
registrado en el [reporte del lote](../../docs/evidence/refactor-files-2026-09-06.md).

## Contrato del transporte y del editor

`sotshell_console_init()` se llama una vez al arrancar. El módulo guarda las
capabilities recibidas; no las crea, revoca ni amplía. UART usa dos grants de
un solo puerto: DATA y LSR. Los seis probes de autoridad son negativos; una
lectura positiva de DATA consumiría entrada pendiente.

UART tiene prioridad sobre el teclado. El teclado y el tee al framebuffer se
habilitan juntos; los cambios de modo limpian el latch F12. Consultar el latch
no lo consume. El tee mantiene el retorno del writer serial y transmite bloques
de hasta 64 bytes, preservando los 16 primeros registros de mensaje durante
cada llamada para no destruir argumentos que un comando haya preparado.

La sesión del editor usa ese transporte y el protocolo productivo de archivos.
Mantiene el orden de chunks, truncate en el primer write, escritura de archivos
vacíos y permanencia en el editor tras un fallo al guardar durante la salida.
Su único punto de entrada sigue siendo `sotnano_run()`.

Las pruebas host compilan estos módulos completos con ASan/UBSan y los headers
IPC de producción. Sustituyen las fronteras seL4, stdio e input para comprobar
UART ausente/parcial, errores de lectura, prioridad, F12, chunks/padding y
conservación de registros; también carga/guardado, fallo/reintento, archivos
vacíos, ENOENT y undo de pegado. No prueban el render del servidor gráfico.

## Contrato del guion

`sotshell_demo_count()` incluye los slots deshabilitados. El bucle consulta
`sotshell_demo_command(i)`: `NULL` significa omitir ese slot o índice fuera de
rango. Las cadenas pertenecen al módulo y viven todo el proceso. Conservar sus
bytes, orden y slots mantiene comandos y numeración de progreso entre builds.
`SOTOS_DEMO_FULL` se define desde CMake sólo al habilitar FULL.

El catálogo describe qué intentar. Los resultados pertenecen al ejecutor y a
los gates; terminar el guion no demuestra que cada escenario haya pasado. El
banner histórico de cierre y su conteo de fallos aún necesitan una revisión
funcional separada: el bucle cuenta retornos negativos, aunque algunos handlers
devuelven errores positivos, y el banner enumera escenarios omitidos en LEAN.

Restricciones de orden y exclusión del catálogo base:

- Las pruebas rápidas de memoria/ABI preceden a las gráficas. El widget factory
  permanece como último cliente Wayland del guion; no introducir un reemplazo
  que dependa de cosecharlo por fuerza.
- Los cuatro benchmarks permanecen consecutivos. La evidencia temprana,
  validate y soak preceden a la cola lenta de compilación y persistencia.
- `bbsh` capturaría el arranque headless en una sesión interactiva. `bbsh-auto`
  conserva la selección según teclado. `quit` cerraría la ventana de comandos
  IPC que la consola necesita después del guion.
- `protnone` provoca faults deliberados incompatibles con gates que esperan
  cero faults en el mismo boot. `wine`, `egress-dns` y `egress-probe` siguen como
  pruebas manuales/aisladas; esta extracción no revalida sus limitaciones.
- El servicio canary guest no se añade al guion: competiría por el listener de
  puerto 80 con el responder del orquestador.

Los siete consumidores históricos seleccionan ahora un escenario de build, por
ejemplo `SOTOS_DEMO_SCENARIO=bbsh just build`. El prefijo generado se antepone al
catálogo base y conserva la numeración que antes producía la inserción temporal.
Las herramientas ya no dependen del nombre ni del formato de la tabla privada.
La selección no se persiste en CMakeCache: un build posterior sin esa variable
vuelve al catálogo base. [Contrato del generador y metadatos](../../tools/build/README.md).

## Validación y estilo

```sh
just test-sotshell-unit
just format-check
```

Además de transporte/editor, las pruebas compilan `demo.c` en ambos perfiles y
`history.c` completos, con
AddressSanitizer/UndefinedBehaviorSanitizer. Cubren orden, exclusiones, equivalencia
con los siete prefijos históricos, cambios incrementales Ninja/Make, navegación,
duplicados, wraparound y límites de buffers. No extraen
funciones con regex ni simulan que una prueba host es un arranque FULL.

El alcance de [estilo](../../docs/development/style.md) abarca catálogo, historial,
transporte, sesión del editor, ejecución de líneas y comandos de servicios/archivos;
el resto conserva su formato hasta su lote.
El [plan](../../docs/plans/repository-cleanup.md)
y su [estado](../../docs/status/repository-cleanup.md) registran las extracciones
pendientes de IPC de otros dominios, comandos y ejecución.
