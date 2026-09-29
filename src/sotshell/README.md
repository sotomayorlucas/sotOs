# sotShell

Consola nativa del operador. Recibe capabilities de endpoints y de dos registros
UART; consulta al orquestador mediante IPC. Los comandos que lanzan un programa
Linux lo hacen dentro de un sotBox, con la política indicada por cada handler.

| Archivo | Responsabilidad actual |
| --- | --- |
| `main.c` | Inicialización, selección de modo y bucles de consola/demo |
| `command_catalog.c`, `command_catalog.h` | Nombres, alias, dueño, uso y descripción compartidos por despacho, ayuda y Tab |
| `dispatch.c`, `dispatch.h` | Router por dominio, ayuda y acciones locales de pantalla/editor |
| `execute.c`, `execute.h` | Preparación de líneas, redirecciones soportadas, reconstrucción de argv y reentrada acotada al despacho |
| `commands_services.c`, `commands_services.h` | Registro de `systemctl`/`cron`, argumentos y comunicación con sus endpoints prestados |
| `commands_files.c`, `commands_files.h` | Comandos de archivos, resolución de rutas y propiedad del directorio actual del operador |
| `commands_process.c`, `commands_process.h` | Estado de procesos, promociones, pledge, Python/TCC y ejecución por BusyBox |
| `commands_fixtures.c`, `commands_fixtures.h` | Lanzamientos de fixtures: binario, argv, tier, confianza y límites de campañas |
| `commands_network.c`, `commands_network.h` | Flujos, tabla DNS y perfiles de respuesta sintética |
| `commands_observe.c`, `commands_observe.h` | Anomalías, trazas, monitor en vivo, incidentes, captura de heap y TPM |
| `commands_system.c`, `commands_system.h` | Apagado, simreboot, verificación, benchmarks, sotctl y cargas delegadas al orquestador |
| `spawn.c`, `spawn.h` | Transporte del request completo de spawn; cada llamador define la política y los argumentos |
| `console.c`, `console.h` | Capabilities UART prestadas, entrada serial/teclado, latch F12, readline y salida al framebuffer |
| `demo.c`, `demo.h` | Catálogo del guion headless y selección LEAN/FULL; sin IPC ni ejecución |
| `demo-scenarios.json`, `demo-config.cmake` | Prefijos por escenario y generación dentro del build |
| `readline.c`, `readline.h` | Edición de línea, secuencias ANSI e integración de historial/completion |
| `history.c`, `history.h` | Historial en RAM y cursor de navegación; devuelve copias al llamador |
| `completion.c`, `completion.h` | Comandos sugeridos y consulta de rutas al VFS |
| `parser.c`, `parser.h` | Tokenización y representación de comandos/redirecciones |
| `glob.c`, `glob.h` | Expansión de patrones consultando el VFS |
| `sotnano.c`, `sotnano.h` | Contratos públicos, movimiento, búsqueda, clipboard y edición/undo |
| `sotnano_buffer.c` | Gap buffer de capacidad fija y correspondencia entre offsets y líneas; sin I/O ni asignación |
| `sotnano_terminal.c` | Render ANSI, prompt de búsqueda y consulta de tamaño de terminal |
| `sotnano_internal.h` | Helpers compartidos del editor; no es API de la consola ni protocolo IPC |
| `sotnano_session.c` | Sesión del editor: carga/guardado por IPC, teclas y estado de guardado |

## Contrato de ejecución y comandos de servicios

`main.c` entrega cada línea a `sotshell_execute()` con un callback de despacho.
El ejecutor conserva el almacenamiento del parser hasta que retorna el callback;
éste no puede retener la línea. La entrada del parser para glob se configura con
`sotshell_parser_init()` y su endpoint queda privado. El router conserva el
primer token de hasta 31 bytes y entrega el resto de la línea al módulo dueño.
Los dispatchers separan reconocimiento y retorno: no reconocer un nombre no
hace IPC ni modifica el resultado. `dispatch.c` selecciona el dominio mediante
el catálogo común; los módulos conservan sus interfaces y reglas de argumentos.

## Catálogo, ayuda y autocompletado

`command_catalog.c` es la fuente de los 116 nombres y alias nativos. Cada
descriptor declara grupo, nombre, argumentos y descripción; los handlers usan
IDs internos de `command_catalog.h`. Estos IDs no forman parte de IPC ni de
datos persistidos. Las vistas devueltas son inmutables y viven todo el proceso.
Una búsqueda desconocida o un ID inválido no produce efectos externos.

`help` lista todos los nombres por grupo; `help <comando>` muestra el uso y la
descripción. Tab consulta el mismo catálogo y muestra todos los candidatos,
con líneas de hasta 78 columnas. Agregar un comando requiere su ID, descriptor
y handler: no otra lista para ayuda o completion. El corpus congelado verifica
que no se pierda ninguno de los nombres anteriores.

La búsqueda conserva los prefijos históricos de `python` e `inject-script`;
el handler sigue validando separadores y argumentos antes de aceptarlos. Ayuda
y Tab sólo ofrecen los nombres canónicos. Un comando desconocido sigue usando
el fallback de BusyBox. Tab conserva también su comportamiento histórico en
palabras posteriores que no empiezan por `/`.

Completion recibe un buffer terminado en NUL, su capacidad, longitud y cursor.
Rechaza estados incoherentes antes de leer candidatos o hacer IPC. Sólo una
coincidencia única modifica buffer, longitud y cursor; varias coincidencias
imprimen candidatos y conservan la línea. Las rutas absolutas consultan el
directorio padre al VFS; sus nombres son campos acotados, incluso si no traen
terminador. Los límites del listado siguen siendo los del protocolo.

El [reporte del catálogo](../../docs/evidence/refactor-catalog-2026-09-06.md)
conserva 276 comparaciones del router completo, además de los corpus de módulos,
y documenta por separado la ampliación de ayuda/Tab y la corrección de límites
del cursor. No se regeneran esas referencias al ejecutar las pruebas.

## Comandos de servicios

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

## Parser, glob y edición de línea

El parser comparte un reconocedor de operadores entre el inicio del token y
el recorrido de una palabra. La expansión de glob tiene un helper propio; las
redirecciones comparten validación de destino. El resultado y todas sus cadenas
pertenecen al `parsed_pipeline` del llamador. No se debe copiar el struct y usar
sus punteros como si apuntaran al almacenamiento nuevo. Un error deja un
resultado parcial que el ejecutor descarta.

Las reglas históricas quedan explícitas en `parser.h`: las comillas se eliminan,
se concatenan fragmentos, desaparecen palabras vacías entre comillas y una
comilla sin cerrar consume hasta el final. Los comodines se expanden incluso
si estaban entre comillas. `2>` comparte el destino de stdout; se aceptan
segmentos vacíos de pipeline. Un token largo se divide a los 127 bytes y una
expansión puede conservar una lista parcial al agotar tokens o pool. La línea
reconstruida no vuelve a escapar operadores ni comillas.

`glob_match()` reconoce `*` y `?` con un cursor de retroceso y espacio de pila
constante. `glob_expand()` consulta sólo un directorio, conserva el orden del
reply y devuelve rutas dentro del buffer prestado. Patrones relativos consultan
`/tmp`, independientemente del cwd; sólo se compara el último componente. Sin
coincidencias que quepan se devuelve el patrón literal. El listado sigue
limitado a 16 entradas, sin paginación. Los nombres del protocolo se copian a
un buffer terminado en NUL antes de compararlos, sin leer fuera de sus 32 bytes.

Readline mantiene buffer, capacidad, longitud y cursor en un estado local a
cada llamada. Historial, movimiento CSI, borrado e inserción tienen operaciones
privadas; la función pública coordina el polling y los estados de escape.
Los parámetros numéricos CSI se ignoran: una flecha se aplica una vez. Insertar
reinicia la navegación del historial; borrar conserva la navegación existente.
El redibujado aún usa `sotos> `, distinto del prompt con cwd de main.

Se conserva el retorno al llenar el buffer, aunque todavía no se haya recibido
Enter: los bytes pendientes pueden entrar en la siguiente llamada. Es un límite
funcional del comportamiento anterior, cubierto por el corpus; no una garantía
de que la consola espere siempre una confirmación antes de ejecutar.

`legacy-input.json` conserva 548 trazas anteriores del conjunto real, incluyendo
85.995 pares patrón/nombre. La prueba añade nombres VFS sin terminador y un
patrón con 64 estrellas alternadas para el matcher sin recursión. El
[reporte de entrada](../../docs/evidence/refactor-input-2026-09-06.md) registra
la equivalencia, la corrección de lectura y los ensayos de teclado en QEMU.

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

## Procesos, fixtures y transporte de spawn

Las llamadas nativas son síncronas. El llamador conserva el endpoint y el
request; no se crean ni amplían capabilities. Los módulos se ejecutan en el
único hilo de la consola y reutilizan buffers privados: no son reentrantes.
`sotshell_spawn()` transmite todas las palabras del request inicializado,
incluido el padding, y devuelve el label de respuesta. Esa respuesta no es
el código de salida del hijo ni demuestra que haya pasado una prueba.

Cada lanzamiento declara binario, argv, tier, confianza y pledge. Los 35
fixtures de un solo lanzamiento están en una tabla; churn (250), soak (300),
vspace-churn (30) y udp-send conservan sus flujos propios. Churn/soak cortan
al fallar un lanzamiento; vspace-churn continúa. Los 27 comandos sin payload
de `commands_system.c` delegan la carga al orquestador; conservan su retorno
0 incluso si el label recibido es positivo.

El contrato actual conserva particularidades que requieren cambios funcionales:

- `kill` informa que no está implementado. `clear`, incluso con argumentos,
  limpia la pantalla; para volver a Tier-0 se usa `promote <pid> 0`.
- `run` envía sólo argv[0] e ignora argumentos adicionales. TCC divide por
  espacios, inyecta `/usr/include`, `/usr/lib` y `-static`, y retira ese último
  flag al encontrar `-run`.
- `inject-script` consulta CAT para comprobar existencia y lanza Python en modo
  archivo. Una ruta raíz se traduce a `/tmp`; una ya prefijada con `/tmp/`
  se conserva. No transmite el contenido leído como código `-c`.
- El prefijo `python` también reconoce nombres como `python-extra`. Sólo la
  variante inline entre comillas llega a `cmd_python`; el fallback usa la línea
  original. `shell` busca `--trusted` como subcadena, no como flag exacto.
- BusyBox recibe `cd '<cwd>' 2>/dev/null; <línea>`. La interpolación histórica
  no escapa comillas simples dentro de cwd.
- `sotctl persona set` selecciona por la primera letra: `a` envía 0, `d`
  envía 1 y lo demás envía 2. Por eso `auto` todavía envía 0; el corpus
  conserva esta diferencia entre el nombre esperado y el parser actual.

## Red y observación

Red conserva el empaquetado de IPv4/puerto y los límites del protocolo. El
parser IPv4 exige cuatro números pero todavía no valida cada octeto contra
255. DNS lookup observa la tabla canary recibida; no hace una consulta externa.

Observación convierte los replies en texto y no decide la política del guest.
`watch` conserva live+framebuffer y agrega el bit de salida COM1 en consola
serial. Quiet permanece apagado por la regresión de SSH observada bajo KVM.
F12 se consulta antes y después de leer; salir deshabilita el drenaje en vivo.
Las páginas de payload/graph conservan la confianza histórica en la longitud
del reply del orquestador; esta separación no agrega validación de peers.

Los tests compilan los módulos completos con los headers IPC productivos y
ASan/UBSan. Las fronteras IPC/input son deterministas. Los corpus
`legacy-fixtures.json`, `legacy-domains.json` y `legacy-system.json` fijan 276
trazas de requests, salida y retornos obtenidas antes de simplificar/formatear.
No se regeneran al ejecutar tests: un cambio funcional debe justificar cada
diferencia y conservar la referencia anterior. La evidencia de extracción y
los ensayos guest se documentan en el
[reporte de comandos](../../docs/evidence/refactor-shell-2026-09-06.md).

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

## Núcleo del editor

El buffer contiene hasta 8.192 bytes; el hueco representa también el cursor.
Inicializarlo restablece posiciones, sin borrar el almacenamiento. Las lecturas
usan offsets lógicos válidos y la serialización copia bytes contados, sin NUL.
Las coordenadas son líneas y columnas de bytes, no celdas Unicode. Sólo `\n`
inicia una línea; tabs y otros bytes de control conservan su salida literal.

El render reserva dos filas para título/estado, cuenta las líneas una vez por
cuadro y recorre las filas visibles en orden. Recorta líneas largas con `>`.
La consulta ANSI acepta 4–200 filas y 20–400 columnas, con fallback 24×80.
Los parámetros decimales demasiado largos se saturan antes de desbordar `int`;
el mismo helper protege las secuencias CSI de la sesión. La consulta conserva
el plazo de 20.000 polls inactivos consecutivos: entrada continua puede
prolongarla y fragmentos malformados no reinician los acumuladores numéricos.

Clipboard, búsqueda y undo tienen almacenamiento privado para un solo editor
activo. Entrar en una sesión reinicia undo; clipboard y búsqueda conservan su
duración de proceso. Cortar copia la línea sin su newline y elimina ambos si
existe newline. Pegar siempre intenta añadir un newline, incluso con clipboard
vacío, y puede insertar parcialmente al alcanzar la capacidad.

Undo conserva ocho snapshots completos, descarta el más antiguo al llenarse
y no mantiene redo. El primer intento de edición abre un lote, incluso si el
buffer lleno impide insertar. Enter inicia otro lote salvo durante bracketed
paste; movimiento/búsqueda/guardado cierran el lote desde la sesión. Restaurar
marca el buffer modificado aunque coincida con el último archivo guardado.
Los helpers directos de movimiento/cut/uncut no toman snapshots.

La búsqueda comienza después del cursor y luego recorre el prefijo terminado
un byte después de éste; no encuentra coincidencias que crucen ese límite.
Cancelar, confirmar una búsqueda vacía o no encontrarla conserva la posición.
Moverse horizontalmente usa sólo el signo del desplazamiento; una línea corta
no conserva la columna preferida al mover verticalmente.

`legacy-editor.json` congela 202 trazas anteriores de estado y salida ANSI.
Incluye un modelo independiente de texto plano con 12.000 operaciones sobre
el gap buffer. La sesión añade carga/guardado por el IPC productivo, errores,
búsqueda, undo y parámetros CSI largos. El
[reporte del editor](../../docs/evidence/refactor-editor-2026-09-06.md) conserva
los ensayos interactivos de ambos binarios y distingue el resultado del combo.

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

El alcance de [estilo](../../docs/development/style.md) abarca los 43 archivos
C y headers propios de sotShell, incluido el núcleo del editor, y sus pruebas
C: 60 archivos en total.
El [plan](../../docs/plans/repository-cleanup.md)
y su [estado](../../docs/status/repository-cleanup.md) registran lo que falta
del piloto y la adopción posterior en otros componentes del sistema.
