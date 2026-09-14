# Plan de refactorización y orden del repositorio

**Estado:** en ejecución; inventario, navegación y piloto R2 implementados;
escenarios, ocho consumidores del runner común y 37 pruebas host organizadas
en R4. R6 separa
catálogo, transporte, sesión del editor, ejecución, spawn y comandos por dominio;
main conserva arranque y bucles; despacho, ayuda y Tab comparten el catálogo
de comandos. Parser, glob, readline y núcleo del editor tienen helpers y
contratos revisados; el combo LEAN del tercer tramo R7 verifica la aceptación
del piloto C con el sotShell registrado y el rootserver nuevo.
R7 inicia, por autorización explícita del propietario, la frontera independiente
de archivos del operador, conservando entonces pendiente la aceptación de R6.
Su segundo tramo separa la selección de imágenes y la instalación de binarios,
con préstamos y prioridades de los almacenes explícitos.
El tercer tramo extrae 27 comandos a módulos por dominio, unifica los dos
despachos y encapsula los pools; main queda entonces en 4.129 líneas.
El cuarto encapsula peticiones diferidas; el quinto separa eventos de procd y
el registro de anomalías, unificando su lectura. Main queda en 3.461 líneas.
R3 incorpora 32 traslados
documentales.
**Fecha del inventario:** 2026-09-05.
**Objetivo:** que sotOs sea fácil de leer, recorrer, modificar y revisar con la
disciplina de un árbol de sistema operativo mantenido durante años.
**Decisión asociada:** [ADR-0008](../decisions/0008-repository-structure-and-style.md).

La ejecución fue autorizada después de presentar este plan. El progreso se
registra en [estado de la limpieza](../status/repository-cleanup.md). El
mantenimiento previo conserva sus cambios y su
[registro de evidencia](../evidence/maintenance-closure-2026-09-05.md).

## 1. Qué significa llegar a un árbol bonito

Un lector debe poder seguir una operación desde la interfaz hasta su efecto,
identificar quién posee cada recurso y encontrar la prueba que protege ese
comportamiento. Cada directorio debe tener una función reconocible; cada
documento, una autoridad y un estado claros. El formato uniforme ayuda a que
esas propiedades se vean.

De NetBSD tomamos como referencia el tratamiento de interfaces, declaraciones,
comentarios y estilo C; el proyecto publica su [guía de estilo vigente](https://raw.githubusercontent.com/NetBSD/src/trunk/share/misc/style).
De MINIX tomamos la claridad con que su documentación distingue kernel,
servidores, drivers y aplicaciones ([arquitectura](https://wiki.minix3.org/doku.php?id=developersguide:overviewofminixarchitecture),
[guía de desarrollo](https://wiki.minix3.org/doku.php?id=developersguide:start)).
La propuesta aplica esas ideas al diseño real de sotOs. Una biblioteca enlazada
en orch seguirá documentada como biblioteca, aunque su función sea servir un
filesystem o una red.

## 2. Diagnóstico del árbol actual

Inventario de `git ls-files`, leído contra el árbol de trabajo sobre la base
`3422f6fbdb15f15cb26f55f1c10e341eaee61a4f`. Las longitudes son líneas físicas,
incluidos blancos y comentarios. Los archivos nuevos sin seguimiento y los
artefactos ignorados no entran en los conteos de Git. Es una fotografía para
priorizar lectura, no una medición automática de calidad.

| Observación | Medición o ejemplo | Trabajo que indica |
| --- | --- | --- |
| Archivos versionados | 1.919 | Inventario por responsabilidad, origen y tipo de artefacto |
| Entrada del orquestador | `src/orch/main.c`: 6.406 líneas | Separar IPC, sesiones, bombeo de eventos y escenarios |
| Entrada de la consola | `src/sotshell/main.c`: 5.837 líneas | Separar transporte, registro de comandos y comandos por dominio |
| ABI de red y filesystem | `handlers_net.c`: 3.982; `handlers_fs.c`: 3.416 | Extraer subsistemas coherentes y contratos privados |
| Backend sotFS | `backends_sotfs.c`: 2.582 líneas | Distinguir resolución, sesión, overlay y transporte |
| Diario de problemas | `docs/known-gaps.md`: 5.611 líneas | Separar estado vigente de investigación archivada |
| Entrada documental | `README.md`: 580; `ONBOARDING.md`: 374 líneas | Reducir duplicación y construir recorridos por audiencia |
| Automatización | `justfile`: 1.868 líneas; 172 archivos directamente en `tools/` | Una interfaz de comandos breve y implementaciones agrupadas |
| Pruebas y cargas | 104 directorios bajo `src/test/`; 50 `.bin`/`.o`/`.a` versionados allí | Separar tests, programas guest, ports y entradas binarias necesarias |
| Publicaciones | Paper reconciliado, dos borradores archivados y nueve artículos LaTeX de componentes/verificación | Un catálogo y una fuente editable por publicación |

También se observaron puntos concretos que deben entrar en la limpieza:

- `orch/main.c` todavía abre con una descripción de futuros hitos T2/T3/T6 y
  contiene escenarios de demos junto al despacho privilegiado.
- Hay declaraciones `extern` locales en `.c`, incluso dentro de funciones,
  que eluden una declaración compartida verificable por el compilador.
- `handlers_fs.c` contiene consola, salida SSH y terminal además de operaciones
  de archivos. Los límites actuales de archivo no describen toda su función.
- Algunos tests host extraen funciones C mediante expresiones regulares. Un
  cambio de formato puede romper el instrumento aunque preserve el programa.
- `.editorconfig` establece tabulación general sin excepciones para Python y
  shell; se debe fijar una convención por lenguaje antes de automatizarla.
- `src/bearssl` y `src/net-synth/sntrup761` contienen código importado. Su
  longitud o estilo no justifican reformatearlo como código propio.
- El índice de `docs/papers/` aún apunta al borrador anterior; `formal/README.md`
  cita ADR-0004 para una decisión Isabelle que el índice identifica como 0005.
- El árbol local tiene salidas, logs y nombres anómalos fuera del inventario
  versionado. Se deben clasificar con rutas exactas; no eliminarlos por patrón.

El inventario detallado de esta lectura queda localmente en
`evidence/refactor-inventory-2026-09-05.json`. La primera entrega lo convertirá
en un inventario repetible con clasificación explícita de código importado.

## 3. Condición de inicio y límites

Antes de refactorizar los mecanismos afectados se cierra su frente de mantenimiento: framing serial,
investigación del timeout histórico y ensayos de fixtures bajo arranques FULL
deben tener resultado y alcance documentados. Lo que no pueda demostrarse se
mantiene abierto hasta una decisión explícita sobre su tratamiento; el
emprolijamiento no convierte esos estados en PASS. La selección de tags sigue
siendo una decisión de publicación del propietario.

La continuación solicitada el 2026-09-05 se ejecuta con un tratamiento acotado de
R0: sus pendientes conservan ID, evidencia y condición de cierre, mientras avanza
un piloto independiente de estilo y extracción de datos en sotShell. Su catálogo
headless se separa con comparación exacta de ambos perfiles y adaptación de los
consumidores. No se intervienen memoria, autoridad, framing ni replay para
justificar esta entrega. Las extracciones de esos mecanismos esperan su propio
diagnóstico y baseline. El inventario, recuperación e índices siguen disponibles.

La base de trabajo debe conservar las correcciones actuales, los archivos
nuevos necesarios, configuración, manifiesto de dependencias y evidencias.
Se prepara un punto de restauración identificable antes de iniciar los lotes.
No se limpia el árbol descartando cambios locales ni mediante `git clean`.

Durante esta tarea se preservan:

- ABI Linux, ABI nativa, opcodes IPC, layouts wire y formatos persistentes.
- Propiedad y vida de capabilities, arenas, reply caps, DMA y recursos de sesión.
- Identidades distintas de proceso, PID visible, ranura y conexión.
- Orden de inicialización, publicación y recuperación; límites de confianza.
- Semántica de veredictos, marcadores consumidos y evidencia histórica.
- Licencias, procedencia y cambios locales sobre componentes importados.

Extraer un servicio a otro proceso, reemplazar el transporte de logging,
cambiar la implementación de memoria o diseñar un framework nuevo son cambios
de arquitectura funcional. Necesitan sus propios contratos y validaciones;
no se incorporan ocultos en una limpieza de nombres o carpetas.

## 4. Árbol de destino

Éste es un destino gradual. Se crean directorios cuando exista contenido que
los justifique. Los nombres de ejecutables, targets y rutas guest se mantienen
estables durante las mudanzas de fuentes.

```text
/
├── README.md                  # presentación breve y rutas de lectura
├── CONTRIBUTING.md            # flujo de trabajo y comandos de validación
├── LICENSE, CHANGELOG.md, deps.lock
├── CMakeLists.txt, justfile, bootstrap.sh   # entradas estables y breves
├── cmake/                     # integración seL4, targets y empaquetado
├── conf/                      # perfiles LEAN/FULL y configuración de plataforma
├── src/
│   ├── boot/root/             # root task y arranque
│   ├── servers/               # ejecutables privilegiados reales
│   │   ├── orch/
│   │   ├── procd/, sto/, anomaly/, net-synth/
│   │   └── sotinit/, sotcron/, wayland-compositor/
│   ├── lib/                   # bibliotecas con contrato explícito
│   │   ├── lucas/, sotfs/, sotnet/, sotguard/, sottrace/
│   │   └── libsot/, sotabi/, sotcrt/, sotlibc/, sotos/, vdso/
│   ├── bin/sotshell/, bin/sotctl/
│   └── drivers/               # implementación de dispositivos y sus adaptadores
├── include/                   # interfaces compartidas deliberadamente
├── tests/
│   ├── host/                  # pruebas C/Python sin arrancar sotOs
│   ├── guest/                 # programas de prueba y demos con fuentes
│   ├── integration/           # gates que arrancan el sistema
│   ├── fixtures/              # datos y entradas de pruebas, con manifiesto
│   └── support/               # adaptadores de test, sin duplicar lógica productiva
├── tools/
│   ├── build/, run/, debug/   # herramientas del desarrollador
│   ├── evidence/, eval/       # captura, análisis y campañas
│   └── docs/                  # render y comprobaciones documentales
├── bench/                     # workloads, protocolo y análisis de rendimiento
├── ports/                     # recetas/manifiestos de software guest importado
├── vendor/                    # código importado versionado, licencia y procedencia
├── external/                  # dependencias materializadas desde deps.lock
├── patches/                   # parches sobre upstream, con orden y justificación
├── deploy/                    # configuración operativa y despliegue
├── docs/
│   ├── README.md              # índice principal por audiencia
│   ├── architecture/, development/, reference/, operations/
│   ├── decisions/, plans/
│   ├── status/                # estado vigente y problemas con ID estable
│   ├── evidence/              # reportes, manifiestos y localizadores
│   ├── papers/                # catálogo de publicaciones
│   │   ├── overview/          # paper principal reconciliado
│   │   ├── system/, verification/, common/
│   │   └── archive/           # fuentes históricas y entregas inmutables
│   └── assets/                # figuras y capturas citadas
├── formal/                    # modelos, pruebas y sus límites
├── output/                    # PDF y entregables generados
├── evidence/                  # capturas locales de ejecuciones, con retención propia
└── build/, tmp/               # salidas regenerables y temporales
```

`src/drivers/` describe responsabilidad de código, no aislamiento por proceso.
Los drivers actualmente enlazados en orch/sotFS conservarán ese despliegue.
La separación de archivos tampoco cambia por sí misma el tamaño de la TCB.

Los enlaces `kernel`, `init-build.sh` y `projects/*` son parte de la integración
seL4 creada por bootstrap. Se documentan como infraestructura materializada y
se preservan hasta demostrar una alternativa desde checkout limpio. No se
renombran por simetría visual.

### Mapa de migración

| Ubicación actual | Destino o tratamiento | Condición |
| --- | --- | --- |
| `src/orch`, `src/root` | `src/servers/orch`, `src/boot/root` | Primero extraer responsabilidades dentro de sus rutas actuales |
| Servicios ejecutables de `src/` | `src/servers/` | Documentar qué bibliotecas comparte cada ejecutable |
| Bibliotecas y ABI en `src/` | `src/lib/` | Mantener API, enlace y macros públicas |
| `include/<componente>` y headers locales | API compartida en `include/`; privados junto al módulo | Quitar exports sólo tras inventariar consumidores |
| `src/test/*` | `tests/guest`, `tests/fixtures` o `ports` según origen | Conservar nombres y contenido del CPIO y rutas guest |
| `src/bench` | `bench/` | Mantener protocolo, configuración y referencias de resultados |
| `tools/test_*`, dos tests C de `tests/` | `tests/host` | Compilar la implementación real; adaptar descubrimiento |
| Gates de `tools/` y `scripts/` | `tests/integration` | Wrappers temporales para comandos publicados |
| Helpers de `scripts/`, `demo.sh` | `tools/build`, `tools/run` u otra función concreta | Una implementación por comando; entradas existentes siguen funcionando |
| `src/bearssl`, SNTRUP y otros imports | `vendor/` o receta de `ports/`, según inventario | Conservar licencia, revisión, patches y bytes importados |
| `docs/paper*` | Catálogo único en `docs/papers` | Preservar reconciliación y no fusionar artículos distintos |
| `captures/`, `docs/captures/` | `docs/assets` más herramientas de captura | Manifiesto de original, derivado, fuente y hash |
| `CINE.md`, `DEMO.md`, `ONBOARDING.md`, `timeline.txt`, `sottrace.dot` | Guía operativa, guía de desarrollo o archivo histórico según contenido | Entrada o redirección desde la ubicación publicada |
| `output/`, `tmp/`, logs y nombres locales anómalos | Clasificación y retención explícita | Ruta resuelta, procedencia y copia preservada antes de retirar algo |

## 5. Convenciones de código y comentarios

Se propone una variante pequeña y escrita de KNF para C propio: tabulaciones de
8 columnas, continuación consistente, tipo de retorno en su línea en las
definiciones, nombres `snake_case`, macros en mayúsculas y bloques legibles.
80 columnas será una orientación; tablas, URLs, ensamblador y datos pueden
necesitar excepciones. Se conserva el dialecto C11 y los usos justificados de
extensiones. El detalle y las excepciones se fijan en `docs/development/style.md`.

El formateador tendrá versión fijada y configuración explícita; no se asumirá
que existe un preset `NetBSD` que implementa toda la guía. Se probará primero
con macros, bloques condicionales, inicializadores, asm y código de protocolos.
Python usará cuatro espacios; shell y CMake tendrán reglas propias. Se
excluyen vendor, dependencias, fuentes generadas y fixtures literales.

Reglas de legibilidad y contratos:

- Una función expresa una operación. Se revisan funciones largas o con muchas
  salidas por su complejidad real; no se trocean en helpers sin significado
  para cumplir un contador. Objetivo orientativo: archivos de 200–800 líneas,
  entradas `main` de 150–400 y funciones que se puedan revisar de una vez.
- Los headers compartidos declaran una interfaz autocontenida. Se eliminan
  prototipos `extern` improvisados en consumidores y dependencias transitivas.
- El estado mutable tiene dueño y ciclo de vida. Se agrupa por subsistema
  antes de alterar estructuras; no se convierte `lucas_state_t` en un nuevo
  objeto gigante con nombre distinto.
- Ownership, unidades, rangos y espacios de identidad quedan explícitos.
  No se renumeran opcodes ni se cambia el layout wire para mejorar nombres.
- Los errores se propagan con una convención por frontera; el cleanup tiene
  un orden documentado y verificable. Se conservan caminos negativos.
- Se reduce duplicación real de política, resolución y liberación después de
  comparar los casos. Similitud textual no implica semántica equivalente.

Comentarios técnicos nuevos o revisados en inglés, para mantener un vocabulario
común con APIs y dependencias. Se revisan por módulo, conservando la intención
de los comentarios existentes. Guías en español y publicaciones con el idioma
canónico de cada artículo; no se mantienen traducciones divergentes a mano.

Cada módulo empieza con propósito, responsabilidades, propietario del estado,
interfaz principal y referencia a sus invariantes. Los comentarios internos
explican precondiciones, orden, fallos, barreras de memoria o decisiones que el
código no hace evidentes. Deben conservarse especialmente las razones de
seguridad: por ejemplo, los dos puertos UART separados concedidos a sotShell.

El relato de hitos (`PR 4`, `T3 will...`, `v0.7`, letras griegas sin definición),
bitácoras de depuración y mediciones extensas pasan a ADR, nota de diseño o
evidencia con enlace estable. Un comentario de comportamiento se verifica antes
de reescribirlo. Los TODO vigentes llevan ID, condición de resolución y alcance;
el código muerto se retira sólo tras comprobar configs y consumidores. Los
textos de logs que consumen gates se tratan como interfaz durante esta tarea.

## 6. Entregas y dependencias

Cada lote puede dividirse en PR pequeños. Un PR tiene un propósito principal:
movimiento, formato, documentación o cambio interno. La historia permite
revisar y revertir cada clase por separado. Los PR puramente mecánicos pueden
tener muchos archivos; los de lógica deben permitir revisar un contrato completo.

| Lote | Trabajo concreto | Depende de | Criterio de salida |
| --- | --- | --- | --- |
| R0 | Cerrar mantenimiento y registrar baseline de código, perfiles y evidencia | Pendientes previos | Estado de cada pendiente explícito; gates base reproducibles en su entorno |
| R1 | Inventario de componentes, imports, binarios, outputs y referencias; política de retención | R0 | Todo archivo propio tiene clase y destino; ningún borrado por patrón |
| R2 | Guía de estilo, herramientas fijadas y pruebas estables frente a formato | R1 | Piloto C sin cambios funcionales; tests compilan módulos reales |
| R3 | Índice documental, estado vigente y catálogo del paper | R1 | Un recorrido por audiencia y una fuente editable por publicación |
| R4 | Agrupar herramientas y tests; runner común de QEMU y evidencia | R2 | Mismos comandos, timeouts, puertos y veredictos; procesos propios y logs preservados |
| R5 | Clasificar fixtures/ports e independizar empaquetado de rutas fuente | R4 | Imágenes guest equivalentes por contenido/ruta; LEAN/FULL conservados |
| R6 | Piloto completo de refactor en sotShell | R2, R4 | Comandos, ayuda, errores, interactivo y watch conservados |
| R7 | Descomponer orch | R6 | `main` queda en arranque/bucle/dispatch; mismas capabilities y transiciones |
| R8 | Descomponer LucAs por dominios | R7 | ABI y caminos negativos conservados; tests por frontera |
| R9 | Revisar root, sotFS, red, trazas, bibliotecas, servicios y gráficos restantes | R8, con lotes independientes cuando no compartan archivos | Cada componente tiene estado, interfaces y lectura documentados |
| R10 | Mover los componentes al árbol destino y reducir build/justfile | R5–R9 | Checkout limpio compila; headers/targets y wrappers resuelven correctamente |
| R11 | Completar documentación, papers, figuras y referencias históricas | R3, R10 | Links y bibliografía válidos, PDF inspeccionados, evidencia conservada |
| R12 | Revisión final de coherencia y controles preventivos | R11 | Checklist de finalización cumplido y nuevo baseline registrado |

R3 puede avanzar junto con preparación de herramientas después de R0; sus
mudanzas finales esperan el mapa de R10. No se formatea ni mueve un archivo que
otra entrega esté modificando. Si aparece un bug, se registra y corrige en una
entrega funcional separada antes de continuar con el módulo afectado.

### R6: sotShell como piloto

Conservar `parser.c`, `readline`, `history` y sus interfaces útiles. Extraer de
`main.c` transporte serial/framebuffer, cliente IPC, tabla de comandos y grupos
de comandos de procesos, filesystem, red, observación y demos. Una tabla
explícita alimenta despacho y ayuda. `main` inicializa contexto y ejecuta el
bucle; no concentra las implementaciones. El patrón se evalúa aquí antes de
llevarlo al orquestador. El catálogo común, el router y completion ya están
implementados y cubiertos por referencias anteriores y pruebas de límites.
Parser, glob y readline ya tienen responsabilidades internas y contratos
revisados con corpus anterior. El núcleo del editor también está separado en
buffer, edición y terminal, con la sesión IPC como frontera propia. Los 43
archivos C/headers de sotShell tienen estilo adoptado. La implementación del
piloto está revisada. El ensayo del editor fue INCONCLUSIVE; la aceptación
LEAN queda verificada por el combo con cadena cruda y LIVE completos del
[tercer tramo R7](../evidence/refactor-orch-demos-2026-09-06.md), que mantiene
el mismo sotShell y reconstruye el rootserver.

### R7: orquestador

Separar, inicialmente dentro de `src/orch/`, despacho IPC y validación de
principales, gestión de sesiones SSH, selección/carga de programas, bombeo de
red y procd, interfaz de consola y escenarios demo. Mantener `arena`,
`spawn`, `fork`, `execve` y reap con contratos comunes de ciclo de vida.
Los escenarios no añaden caminos especiales a la política privilegiada.
Los adaptadores de drivers conservan su dueño y sus grants existentes.

Primer tramo: `operator_fs.c` concentra selección de backend, decodificación
de peticiones y respuestas de siete operaciones de archivos del operador.
`main.c` mantiene recepción, comprobaciones y capacidades del endpoint actual.
La continuación fue autorizada expresamente después de consolidar los lotes
previos; ese primer tramo no declaró superada la aceptación de R6 ni el framing serial.
La equivalencia de esta frontera se mide con corpus propio y con imágenes
reconstruidas. El segundo tramo incorpora `program_image.c`: conserva búsqueda,
buffers y errores, y retira de main el almacenamiento transitorio y la lectura
para `bininstall`. La validación ELF y la copia de segmentos siguen en sus
loaders. El staging también pertenece a execve/intérprete; se documentan esos
préstamos sin atribuir exclusividad a la cola heavy-exec.

El cuarto tramo encapsula las peticiones diferidas en `deferred_launch.c`:
submisión completa, snapshots privados, metadatos y una función de consumo.
Main queda en 3.745 líneas. Se documentan las políticas existentes de cola,
rechazo y reintento; el préstamo de staging aún no es una reserva.
[Contrato y evidencia](../evidence/refactor-orch-launch-2026-09-13.md).

El quinto tramo separa el consumidor de eventos de procd y el registro de
anomalías, con estado privado y lectura cronológica compartida. Conserva el
punto de poll, presupuesto de eventos, espejo WAL y aviso best-effort a init.
[Evidencia](../evidence/refactor-orch-events-2026-09-14.md).

Siguiente frontera: sesiones SSH y bombas de red. Antes de separar sus
handlers hay que fijar dueño y cancelación del estado de conexión y del foco.
La reserva de staging y la unificación del rechazo de argumentos quedan como
correcciones funcionales separadas, con expectativas nuevas.

El lote de comandos deja `demo/dispatch.c` como único catálogo de opcodes y
dueño del contexto de validación; los handlers reciben ese contexto. El pool
de lanzamientos conserva dueño por slot y reap único. Las peculiaridades de
limpieza del indicador de egress y del entorno Wine quedan caracterizadas,
sin mezclarlas con la extracción. La evidencia está en el
[tercer tramo de R7](../evidence/refactor-orch-demos-2026-09-06.md).

### R8: LucAs

Extraer de `handlers_fs.c` consola/TTY/salida SSH y servicios de FDs; organizar
VFS, resolución de rutas, backends y overlay por responsabilidad. Dividir red
en sockets comunes, AF_UNIX/SCM_RIGHTS, TCP/UDP e interacción con poll, sin
copiar la gestión de FDs. Separar en proceso espera/salida, señales y wrappers
ABI; en memoria, mapeos/reservas, lazy regions y contabilidad. Conservar el
dispatcher como mapa explícito de syscalls y el loader como frontera propia.

Antes de dividir `state.h`, mapear quién lee/escribe cada familia de campos.
Extraer estructuras privadas gradualmente sin alterar layouts compartidos ni
reintroducir confusión entre `proc_id`, PID visible, slot y conexión.

### R9: cobertura completa del código propio

| Familia | Revisión pendiente de esta tarea |
| --- | --- |
| Root y arranque | Delegación de autoridad, orden de bootstrap y catálogo de imágenes |
| sotFS/STO | Graph, WAL/replay, sesión, persistencia y límites del backend de bloque |
| sotNet/net-synth | Transporte, wire codecs, perfiles, TLS/SSH y separación de criptografía importada |
| procd/sotinit/sotcron/anomaly | Ciclos de vida, eventos, timers, tablas y manejo de fallos |
| sotguard/sottrace | Contratos de eventos, política, emisión y herramientas de evidencia |
| libsot/sotabi/sotcrt/sotlibc/sotos/vDSO | API, inicialización, memoria, código específico de x86 y ownership |
| Wayland y consola gráfica | Protocolo, render, input, buffers y adaptación de dispositivos |
| Guest, benchmarks, ports y formal | Origen, reproducción, integración, límites de cada prueba y modelo |

Las revisiones de esta tabla no presuponen que todo componente necesite ser
dividido. Un módulo pequeño, coherente y documentado puede quedar como está.

## 7. Documentación y paper

El README dará propósito, estado verificable, arranque breve y enlaces. El
onboarding enseñará el recorrido de desarrollo. La arquitectura describirá
componentes, procesos y fronteras; la referencia contendrá ABI, IPC y formatos;
operaciones tendrá despliegue, demos, diagnóstico y recuperación. Cada módulo
de código tendrá un README breve con orden de lectura y tests pertinentes.

`known-gaps.md` pasa a ser índice de problemas vigentes con ID estable, síntoma,
estado, evidencia y condición de cierre. Su cuerpo histórico se conserva en
archivo; el historial ya cerrado no se mantiene como instrucciones actuales.
Los enlaces externos o citados conservarán redirección, ancla o entrada en un
mapa de migración. No se actualizarán resultados históricos para hacerlos
parecer mediciones del nuevo árbol.

Para publicaciones:

1. `docs/papers/README.md` enumera el paper principal y los nueve artículos,
   con alcance, idioma, estado, fuente editable y comando de compilación.
2. El reconciliado actual es la fuente del paper principal. Se organiza por
   secciones en Markdown y se genera LaTeX/PDF desde esa fuente; el `.tex`
   generado no pasa a ser otro original que editar a mano.
3. Los nueve artículos que ya tienen fuentes LaTeX las conservan, con recursos
   comunes y bibliografía compartida cuando corresponda. Un artículo no se
   convierte en copia de una sección del principal sin una decisión editorial.
4. Cada afirmación empírica importante enlaza a un identificador de evidencia,
   entorno, fecha y límites. Se conservan las distinciones entre modelo formal,
   implementación, resultado histórico y ejecución nueva.
5. Figuras y tablas declaran fuente/generador. Los PDF de trabajo van a
   `output/`; los PDF versionados que constituyan entregas históricas se
   preservan como tales, con manifiesto y hash, antes de cambiar su ubicación.
6. Cada build usa dependencias declaradas, comprueba referencias y bibliografía,
   y termina con inspección visual de todas las páginas. No se habilita una
   descarga silenciosa como requisito oculto para compilar.

El informe de estado del 2026-09-05 es una entrega fechada distinta del paper.
Se conserva junto con su fuente LaTeX y evidencia, sin volverlo otra fuente de
estado vivo. Los modelos de `formal/` tendrán comandos, herramientas y alcance
actualizados; reorganizar fuentes no extiende una prueba al sistema entero.

## 8. Validación de cada tipo de cambio

| Cambio | Validación necesaria |
| --- | --- |
| Documentación y enlaces | Comprobar enlaces, IDs, referencias de gates y conservación de fuentes; render si cambia PDF |
| Formato/comentarios C | Diff mecánico, build afectado y tests existentes; inspección de macros y asm; logs literales conservados |
| Movimiento de fuentes | Includes, targets, reglas de generación, flags/perfiles y contenido del empaquetado; build limpio |
| Runner y parsers | Casos de eco, truncado, intercalado, timeout, cleanup y proceso ajeno; corpus retenido sin cambiar hashes |
| Extracción de memoria/proceso | Tests host de producción y gates guest de wait/reap/mmap/canary/pledge, con escenarios negativos |
| Extracción de red/VFS/consola | Gates correspondientes y combo SSH real con sesión, contención y LIVE correlacionados |
| Publicaciones | Build del principal y de nueve artículos, referencias resueltas y revisión de todas las páginas |

El piso disponible incluye los tests host nuevos y los gates de documentación,
50 ciclos de reclaim, pruebas de fixtures y combo en la PC del viaje. La tanda
de cierre añadirá los resultados de los pendientes previos. Los comandos
actuales se obtienen de `justfile`; cualquier comando nuevo del plan se
documentará como disponible sólo después de implementarlo.

La CI actual ejecuta build y pruebas host, sin boot KVM. Se conserva esa
distinción: los gates guest corren en el equipo KVM y guardan un bundle antes
de integrar cambios que los afecten. Un runner KVM automatizado puede ser una
mejora posterior con infraestructura explícita. No se disimula la falta de
KVM como un test pasado.

Se comparan invariantes, contratos y métricas apropiadas; PID, TSC, build-id y
aleatoriedad impiden usar igualdad textual o binaria indiscriminada. No se
eliminan fallos de una comparación mediante normalización. Cada regresión
observada se investiga antes de continuar, conservando el log de ese intento.

## 9. Migración, recuperación y controles de mantenimiento

Cada mudanza tiene un mapa origen/destino y una búsqueda de consumidores en
CMake, justfile, scripts, docs, generadores, pruebas y herramientas de análisis.
Se mueve primero sin reformatear. Se actualizan las referencias activas y se
mantienen wrappers o enlaces documentales en rutas publicadas; se retiran sólo
cuando el inventario confirme que dejaron de ser necesarios.

En Windows se verifican colisiones por mayúsculas/minúsculas, caracteres no
portables, symlinks y finales de línea. Toda retirada local usa rutas resueltas
confinadas al repositorio y un manifiesto de lo preservado. `evidence/` no se
considera basura regenerable aunque esté ignorado. La limpieza de `build/` o
`tmp/` tiene política propia y nunca se extiende a las capturas por proximidad.

La recuperación consiste en revertir el lote fallido sobre su baseline,
restaurar la configuración de ese lote y repetir su gate. Los cambios del
usuario y las correcciones funcionales ya integradas quedan fuera de ese
revert. Los commits exclusivos de formato podrán registrarse en
`.git-blame-ignore-revs` una vez que existan sus hashes reales.

Controles a implementar en R12: formato de código propio con versión fijada,
headers/exports coherentes, rutas portables, detección de artefactos inesperados,
índice de gates, enlaces documentales y build de publicaciones. Se aprovecha
la infraestructura existente; no se añade un linter por cada regla subjetiva.

## 10. Cuándo se considera terminada

- Cada componente propio tiene ubicación, propósito, interfaces y tests
  reconocibles; todo import tiene origen y licencia.
- Las entradas de orch y sotShell expresan la composición y el bucle. Los
  dominios extraídos tienen contratos claros y no se ocultan en `misc.c`.
- El árbol propio cumple el estilo acordado; excepciones y código generado
  están delimitados. Los comentarios describen el comportamiento vigente y
  conservan las invariantes necesarias para modificarlo.
- No hay implementaciones duplicadas de comandos por mudanzas, prototipos
  improvisados en consumidores ni rutas activas rotas.
- README, onboarding, arquitectura, estado, runbook y papers tienen funciones
  distintas y referencias compatibles. Cada publicación tiene un original.
- Un checkout limpio, con dependencias declaradas, compila los perfiles
  soportados sin reparaciones manuales en `build.ninja`.
- Los tests y gates requeridos pasan en sus entornos; las métricas de proceso,
  memoria y contención conservan su alcance. La evidencia identifica el nuevo
  código y configuración; los experimentos viejos siguen identificables.
- El árbol de trabajo queda libre de artefactos accidentales, conservando
  entregables y evidencia según su política. El orden se puede mantener con
  comandos documentados y una revisión normal de cada cambio.

R1 ya dispone de inventario repetible, clasificación y búsqueda de referencias.
R2 dispone de una guía y formateador fijado, con el catálogo de demos y el
historial de sotShell como piloto. R4 sustituye las inserciones temporales por
escenarios de build con equivalencia comprobada; ocho gates comparten ahora
supervisión, cierre de procesos y retención de evidencia. Las 37 pruebas Python
dispersas se agrupan bajo `tests/host/`, con recetas y resultados conservados.
Su adopción restante y las mudanzas de herramientas operativas siguen pendientes.
R6 ya separa transporte, ejecución, spawn y comandos de todos los dominios.
Despacho, ayuda y completion comparten los nombres y alias; parser, glob y
readline tienen contratos y pruebas del conjunto real. El núcleo del editor
separa buffer, edición y terminal y completa la revisión C del piloto. Su
aceptación LEAN se verifica con el combo del tercer tramo R7. R7 empieza
con archivos del operador y baseline independiente, por autorización posterior
del propietario. El estado y la validación de cada
lote están en el registro de ejecución.
