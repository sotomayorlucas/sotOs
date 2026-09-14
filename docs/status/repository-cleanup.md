# Ejecución del plan de limpieza

Fecha de inicio: 2026-09-05. El propietario autorizó ejecutar el
[plan](../plans/repository-cleanup.md); [ADR-0008](../decisions/0008-repository-structure-and-style.md)
queda aceptado. Aceptación y finalización son estados diferentes.

Última entrega: [eventos de procd y registro de anomalías](../evidence/refactor-orch-events-2026-09-14.md).
Estado del consumidor privado y lectura del registro compartida entre sotctl
IPC y snapshot. Main queda en 3.461 líneas; build, 51/51 suites, 171 referencias
nuevas y cinco intercambios QEMU por imagen aprobados. Estilo: 94 archivos.
Se conservan los límites de entrega y la evidencia serial incompleta.
Pausa solicitada por el propietario después de commit y push.

Entrega anterior: [peticiones diferidas de orch](../evidence/refactor-orch-launch-2026-09-13.md).
Cinco familias de lanzamiento pasan a estado privado y peticiones completas;
el bucle idle conserva un solo punto de consumo. Main queda en 3.745 líneas.
Build completo, 51/51 suites, 150 referencias nuevas y Python trusted en
QEMU antes/después aprobados. Formato: 89 archivos. Quedan documentados los
límites de staging, vectores y errores SSH; no se ejecutó un combo nuevo.

Entrega anterior: [escenarios y despacho común de orch](../evidence/refactor-orch-demos-2026-09-06.md).
Los 27 comandos pasan a módulos por dominio y comparten un despacho. El
contexto de validación tiene dueño privado y Wine recibe su selección por
parámetro. Main baja de 6.055 a **4.129 líneas: 1.926 menos (31,8 %)**.
Build completo, 51/51 suites, 393 referencias nuevas, diez comandos QEMU por
imagen y 25 cargas equivalentes. **Combo PASS** con la imagen nueva y el
sotShell registrado: SSH, cadena cruda y LIVE correlacionados, faults rc=0.
Esto verifica la aceptación LEAN pendiente del piloto C; el framing serial
y la campaña FULL siguen abiertos. Se actualiza también el gate público del
pool para ejecutar módulos productivos bajo sanitizers.

Entrega anterior: [carga e instalación de programas](../evidence/refactor-orch-image-2026-09-06.md).
`program_image.c` reúne búsqueda, buffer pequeño y lectura para `bininstall`;
main baja de 6.166 a 6.055 líneas. Se explicitan los préstamos compartidos con
execve e intérprete. Build completo, 51/51 suites, 158 referencias nuevas y
15 comandos QEMU equivalentes, incluidas las cuatro fuentes y Python de
24.430.960 bytes. El combo del rootserver nuevo conserva INCONCLUSIVE.
Siguen pendientes las peticiones diferidas y sesiones, especialmente la
retención/reencolado del staging en heavy-exec.

Entrega anterior: [consolidación y archivos del operador en orch](../evidence/refactor-orch-fs-2026-09-06.md).
Los cambios anteriores se consolidan en nueve commits. Un décimo repara el
enlace del fixture guest de sotnano descubierto por el build completo.
R7 empieza por siete operaciones de archivos en `operator_fs.c`, con contrato
compartido entre backends y consola. Main baja de 6.406 a 6.166 líneas;
295 referencias host exactas, 51/51 suites y 52 intercambios QEMU iguales por
imagen. El combo nuevo sigue INCONCLUSIVE por cadena cruda y LIVE incompletos.
La autorización explícita permite esta frontera independiente sin cerrar R6.

Entrega anterior: [organización de pruebas y temporales](../evidence/organize-tree-2026-09-06.md).
Se agrupan 37 pruebas Python bajo `tests/host/`, manteniendo sus recetas
`just test-*`, y se registran las rutas anteriores. Los temporales de trabajos
cerrados se archivan con hashes antes de retirarlos; fuentes, entregables y
evidencia conservan su política. Ese avance de R4 no cerró R0.

Entrega C anterior: [núcleo de sotnano](../evidence/refactor-editor-2026-09-06.md).
Buffer, edición y terminal quedan separados de la sesión IPC. La búsqueda y
el recorrido de líneas se comparten; los parámetros ANSI largos se saturan
sin overflow. Build y 50/50 suites host aprobados, incluidas 17 pruebas de
sotShell, con 202 referencias del editor y 32 intercambios QEMU por binario
de observaciones iguales. Los 43 archivos C/headers de sotShell tienen estilo
adoptado. El combo nuevo es INCONCLUSIVE por cadena cruda y LIVE incompletos;
los PASS anteriores conservan sus hashes. Main sigue en 316 líneas.
R6 completa la revisión C, con aceptación integral pendiente del combo serial.
R3 conserva los 32 traslados previos
y mantiene pendientes otras familias del repositorio.

## Estado de las entregas

| Lote | Estado | Resultado o siguiente condición |
| --- | --- | --- |
| R0 | Abierto; tratamiento acotado para continuar | [Pendientes funcionales](current.md#pendientes-abiertos) conservados; piloto independiente con baseline propio |
| R1 | Preparación implementada | Inventario repetible, categorías/destinos, comprobación de rutas y política de retención |
| R2 | Piloto implementado y validado | Guía C, clang-format 18.1.8, alcance explícito, catálogo e historial con pruebas de módulos reales |
| R3 | Navegación y primera migración implementadas | Guías en development/operations, capturas en assets y paper principal/archivo en papers; 32 traslados con manifiesto |
| R4 | Ocho consumidores del runner y 37 pruebas host organizadas | Recetas de tests conservadas; gates operativos y otros consumidores todavía pendientes de mudanza; dos tests adicionales con deuda previa registrada |
| R5 | Pendiente | Clasificación completa de fixtures/ports y empaquetado |
| R6 | Piloto C validado en LEAN | Main en 316 líneas; comandos, entrada y editor separados, 43 archivos C/headers con estilo; combo PASS con el sotShell registrado y rootserver nuevo |
| R7 | Cinco fronteras implementadas y validadas; pausa solicitada | Se suman eventos de procd y registro compartido; main en 3.461 líneas. Siguen staging, sesiones SSH, red y despacho restante. Combo PASS histórico conserva sus hashes |
| R8–R12 | Pendientes | Mantener dependencias y criterios de salida del plan |

La continuación solicitada permite el piloto independiente descrito en el
plan. R0 sigue abierto: los resultados de formato y catálogo no cierran un
problema de memoria, disco, serial o fixtures. El primer lote preparó inventario
y documentación; el segundo modifica sólo el catálogo, el estilo del historial
y sus herramientas de validación/consumidores. El tercero sustituye las
inserciones temporales de esos consumidores por configuración del build.

## Recuperación

Snapshot local previo a estas ediciones:
`evidence/cleanup-baseline-20260905T053353Z/`.

- 1.939 entradas de trabajo, seguidas por Git o nuevas no ignoradas.
- Archivo `workspace.zip`: 66.690.640 bytes.
- SHA-256: `91fb1bcf7e371fa294a19622834a1df47b06a990cf546a27cf153e3cd46b588c`.
- Cada archivo del ZIP se volvió a leer y comparar con su hash del manifiesto.
- También conserva HEAD, índice, diff binario, estado Git, `deps.lock`,
  configuración CMake y procedencia de las imágenes.
- Dependencias, build y capturas de ejecución no se duplican en el ZIP; siguen
  en sus ubicaciones con las políticas de retención de la tarea anterior.

El snapshot no autoriza una restauración masiva sobre cambios posteriores.
Comparar el manifiesto, identificar el lote a deshacer y restaurar sólo sus
archivos. Dos carpetas vacías de nombres anómalos se retiraron después de
resolver sus rutas, comprobar que estaban dentro de esta raíz y verificar que
no contenían entradas. Sus nombres exactos quedan en
`removed-empty-directories.json`, junto al snapshot.

## Inventario y documentación

`tools/repo/inventory.py` usa el índice y las entradas no ignoradas de Git.
Clasifica tests host, probes guest, paquetes, bibliotecas empaquetadas, fuentes
importadas, componentes, herramientas, documentación y evidencia. Revisa
colisiones de nombres y entradas locales inesperadas sin recorrer symlinks de
dependencias. `layout.json` registra la política; cero entradas sin categoría
no significa que todas las licencias/orígenes estén ya auditados.

La búsqueda opcional de referencias localiza consumidores textuales para
preparar mudanzas. Los lints de citas de gates y de cifras de syscalls usan
ahora la enumeración documental por Git, incluyendo borradores nuevos y
excluyendo las copias locales de evidencia/output/build. Esto evita recorrer
dependencias ajenas y volver a validar copias del mismo documento.

El README pasó de 580 a 90 líneas. Su contenido anterior se conserva, byte por
byte, en [el archivo de la descripción extensa](../archive/README-2026-09-05.md.txt),
con SHA-256 `4623f32f58cdb8000455ff43fce93beb089ae8edc88d1c6347cad15e224a2b5f`.
Ese archivo es una fuente histórica sin render; sus rutas relativas corresponden
a la raíz original. `.gitattributes` preserva sus bytes al añadirlo a Git.

El índice, onboarding y catálogo apuntan al estado y paper canónicos.
`formal/README.md` identifica los modelos y decisiones existentes sin declarar
una ejecución nueva de TLC o Isabelle. El cuerpo del paper, los nueve artículos,
sus PDF y el informe fechado mantienen sus fuentes y evidencias.

## Verificación de esta entrega

Comandos de comprobación:

```sh
just repo-check
just test-repo-inventory
just test
git diff --check
```

El inventario tiene regresiones de clasificación, entradas nuevas/ausentes,
rutas inseguras, exclusión de caches y symlinks hacia contenido ajeno. La
comprobación Linux incluye el caso de symlink real. Resultados de esta entrega:

- `just test`: **47/47 suites host aprobadas**, incluidos los siete casos del
  inventario y los lints documentales actualizados.
- `repo-check`: cero entradas sin clasificación o problemas de rutas y cero
  raíces locales desconocidas.
- Once documentos revisados y 82 destinos de enlaces locales existentes.
- `git diff --check`: sin errores de whitespace.
- Log local: `evidence/cleanup-host-tests.log`.

Esta entrega cambia herramientas host, convenciones y documentación. No se
reconstruyó ni arrancó otra imagen guest para adjudicarle resultados nuevos.

## Segundo lote: piloto C y catálogo de sotShell

Punto de recuperación: `evidence/refactor-r2-20260905T122439Z/`.
Conserva 1.947 archivos del árbol de trabajo, manifiesto de hashes, HEAD, estado
y diff. Se verificó cada entrada del ZIP contra el manifiesto. SHA-256 del ZIP:
`1a53d00db93585e57cb7e3d5a0a69d49f40c2daa569eb44e8be05ea3c1fe86e3`.

Cambios:

- `src/sotshell/main.c` pasa de **5.837 a 5.499 líneas**. El catálogo está en
  `demo.c` (155 líneas), detrás de `demo.h`; el bucle conserva comandos, orden,
  selección interactiva, conteo y marcadores. El módulo no tiene dependencias
  de seL4 ni ejecuta comandos.
- Comentarios del catálogo revisados por contrato y orden, con restricciones
  en [el mapa de sotShell](../../src/sotshell/README.md). Los comentarios
  anteriores permanecen íntegros en el snapshot. El historial conserva sus
  tokens preprocesados; su header ahora describe correctamente el retorno `0`
  y el borrador vacío al avanzar después de la entrada más reciente.
- [Guía de estilo](../development/style.md), configuración y versión exacta
  del formateador; seis archivos adoptados. El chequeo se añade a la CI, sin
  afirmar una ejecución remota. Bootstrap incorpora los runtimes de sanitizers
  en Fedora y soporte para venv en Debian/Ubuntu.
- Siete consumidores del guion actualizados. El cleanup de `bbsh-gate.sh`
  retira sólo su línea temporal y preserva el resto del archivo; antes intentaba
  restaurar todo desde Git. La prueba comprueba el round-trip exacto sobre una
  copia, sin arrancar ese gate ni borrar su disco.

Verificación:

| Comprobación | Resultado |
| --- | --- |
| Catálogo compilado LEAN, antes/después | 97 slots, 38 activos; igualdad byte por byte |
| Catálogo compilado FULL, antes/después | 97 slots activos; igualdad byte por byte |
| Siete transformaciones históricas | 14 combinaciones de herramienta/perfil preservan catálogo tras el prefijo esperado |
| Historial | Contratos de navegación, duplicados, wraparound y límites; pasan también sobre la implementación original |
| Instrumentación C | AddressSanitizer y UndefinedBehaviorSanitizer en módulos completos |
| Formato | Seis archivos, cero diferencias al volver a comprobar |
| Batería host | **49/49 suites aprobadas** |
| Build afectado | `ninja -C build sotOs-shell` compila y enlaza el ejecutable |

Los dumps incluyen slots `NULL`, longitudes y bytes de cada cadena. Sus hashes
idénticos antes/después son:

- LEAN: `99f581e1cdcc55571811950334e6a0e1af76dbb327918564382d4ba2ceaed560`.
- FULL: `6e32d9aec928a973693935e7ae0437f5e080825ac7e3047db122db61a1493138`.

La comparación y su script se conservan junto al snapshot (`comparison.json`,
`verify-extraction.py` y dumps). Logs: `evidence/refactor-r2-host-tests.log` y
`evidence/refactor-r2-build.log`. Se compiló el ejecutable; no se reempaquetó el
disco ni se ejecutó un nuevo combo o campaña FULL. Para llevar el ejecutable a
la imagen se necesita el build normal, que actualiza su entrada en el binstore.

La traza aportada por el propietario deja visible un problema independiente en
la evaluación del guion: algunos handlers devuelven errores positivos que el
contador `ret < 0` no recoge, y el banner enumera pruebas omitidas en LEAN. El
contrato existente se conserva en esta extracción; su corrección corresponde
a una entrega funcional antes de separar el ejecutor.

Al cerrar el segundo lote se programó reemplazar las inserciones temporales de
R4 por configuración de escenarios con pruebas de equivalencia. Después, separar transporte/cliente
IPC y registro de comandos de sotShell con gates de consola y combo. La revisión
del WAL y de las otras anomalías de la traza mantiene su seguimiento funcional.

## Tercer lote: escenarios de build sin edición de fuentes

Punto de recuperación: `evidence/refactor-r4-20260905T125517Z/`.
Conserva 1.959 archivos previos al lote, manifiesto de hashes, HEAD, estado y
diff. Se verificó cada entrada del ZIP. SHA-256 de `workspace.zip`:
`5ebb3ae486eaa661ace5c8935d8ba32ed7f12573a9224e11f3dbbb6923bb4a12`.

Los siete gates de shell, ls-churn, mmap, vspace, endurance, bare metal y
fidelity seleccionan ahora un escenario mediante
`SOTOS_DEMO_SCENARIO=nombre just build`. Se retiraron las inserciones Perl y
las restauraciones de archivos C. Los comandos, perfiles, timeouts, puertos y
criterios de resultado de cada consumidor mantienen su contrato anterior.

El [manifiesto](../../src/sotshell/demo-scenarios.json) declara seis prefijos y
el escenario `default`. El [generador](../../tools/build/README.md) escribe
un include y metadatos dentro del build; Ninja y Make detectan los cambios y
conservan los archivos sin diferencias. La selección no se guarda en la cache:
el siguiente build sin la variable recupera el catálogo normal. Fidelity toma
la misma cadena para Alpine y para el guest.

CMake resuelve el origen real del módulo antes de localizar el generador: el
build productivo accede mediante `projects/sotOs -> src`. Este caso reveló un
error de rutas durante la validación, se corrigió y quedó cubierto con un
symlink real en las pruebas. La excepción de `.gitignore` mantiene visibles
las nuevas fuentes de `tools/build/`.

El empaquetado incorpora `build/images/DEMO.json` después de sus pasos de
construcción del disco. Ese archivo identifica escenario y perfil; no acredita
una ejecución ni el contenido completo de una imagen. La documentación explica
también el caso de artefactos previos y de `SKIP_BUILD=1`.

Verificación:

| Comprobación | Resultado |
| --- | --- |
| Referencia histórica | Los siete transformadores anteriores se ejecutaron sobre el snapshot; prefijos y hashes conservados como fixture independiente |
| Catálogos compilados | 14 combinaciones consumidor/perfil equivalentes; hashes del catálogo base LEAN/FULL conservados |
| Build incremental | Ninja y Make: default → bbsh → mmap-leak → default; archivo y binario sin recompilar cuando no cambian los bytes |
| Selección inválida | Build fallido sin sobrescribir include, metadatos ni ejecutable válidos |
| Cadenas generadas | UTF-8, comillas, barras, trigraphs y controles conservados al compilar C |
| Instrumentación | Módulos reales con AddressSanitizer y UndefinedBehaviorSanitizer |
| Batería host | **49/49 suites aprobadas** |
| Higiene | Formato, inventario, citas documentales, sintaxis de los siete scripts y whitespace aprobados |
| Build seL4 | Ejecutable compilado con default, bbsh y restauración final a default LEAN |
| Ensayo guest | Un arranque bbsh en KVM sobre copia privada del disco: comando ejecutado, salida limpia y continuación del catálogo base |

El ensayo conserva configuración, log del empaquetador, serial crudo y hashes
en `guest/`, dentro del punto de recuperación. Veredicto del ensayo: **PASS**.
SHA-256 del serial:
`b5bccc435634ae7ffbeab8d2336b673b122faa5afb432dea6ffafa9f46e39583`.
El disco original conserva su SHA-256 antes y después:
`9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`.
El cierre por SIGTERM al terminar las comprobaciones pertenece al harness.

Logs del lote: `evidence/refactor-r4-host-tests.log`,
`evidence/refactor-r4-module-tests.log`, `evidence/refactor-r4-build.log`,
`evidence/refactor-r4-bbsh-build.log` y `evidence/refactor-r4-restore-build.log`.
El bundle incluye los scripts de captura y ensayo, `lot-manifest.json` y
`lot.patch`, que separan estas ediciones de los cambios locales anteriores.

Se recompiló y restauró el ejecutable por defecto; el disco original no se
reempaquetó. No se ejecutaron los siete gates completos ni una campaña de
arranques FULL. El runner común, aislamiento de salidas y gestión uniforme de
procesos siguen pendientes en R4. Antes de separar el ejecutor de sotShell
sigue pendiente corregir su interpretación de retornos y su banner LEAN.

## Cuarto lote: supervisión y evidencia de cuatro gates

Punto de recuperación: `evidence/refactor-r4-runner-20260905T151955Z/`.
Se verificaron las 1.965 entradas del ZIP contra su manifiesto. SHA-256:
`090c807fd5eb5cd2396b491e3f85569c6e82b62e683e69df3de770827bd96d44`.

Los comandos publicados de bbsh, ls-churn, mmap-leak y orch-vspace siguen en
sus rutas. El [runner común](../../tools/run/README.md) posee la carpeta de
ejecución, un lock cooperativo del build, los procesos que crea y el registro
final. Los scripts mantienen cargas, opciones, tiempos y reglas de evaluación.
La referencia `tests/host/gate_runtime/legacy-runtime.json` conserva los argv
y hashes de las evaluaciones anteriores al lote, capturados desde el snapshot.

Cada ejecución conserva build, serial crudo, salida del gate y registros de
terminación con hashes. Una carpeta existente se rechaza. Antes de reconstruir,
el disco anterior se archiva como `previous-sotfs.img`, sin restaurarlo luego
sobre una imagen nueva. Ese archivo conserva unos 528 MiB por ejecución y no
se elimina automáticamente. El build nuevo sigue usando `build/images/`.

El supervisor cierra únicamente su grupo de procesos, con SIGTERM, espera
acotada, SIGKILL si hace falta y recolección del hijo. Los códigos del gate se
conservan; el supervisor no adjudica un PASS. El lock coordina los cuatro gates
migrados y no las compilaciones manuales ni el resto de runners.

### Verificación

| Comprobación | Resultado |
| --- | --- |
| Referencia histórica | Argumentos de QEMU, timeout y evaluaciones de los cuatro gates conservados |
| Ciclo de vida | 11 pruebas con procesos reales: salida binaria, códigos, descendientes, SIGTERM ignorado, deadline, señal exterior, FIFO, lock y fallos |
| Conservación | Directorio previo intacto; fallo de build retiene el disco anterior y el log; consola ajena bloquea los cuatro gates antes de tocar el disco |
| Batería host final | **50/50 suites aprobadas** |
| Ensayo real | Gate público bbsh, KVM, carga y timeout de 140 s sin cambios: **PASS** |

El primer intento guest falló antes de lanzar QEMU porque el filesystem Windows
de WSL no admite FIFOs. Se conserva en `guest/`. La corrección coloca IPC temporal
en un directorio exclusivo de `/tmp` de Linux y deja los archivos regulares de
evidencia en la ubicación elegida. La regresión host simula un destino que rechaza
FIFOs, y el segundo ensayo sobre el mismo disco Windows pasó.

El ensayo aprobado vive en `guest-linux-fifo/`. Se compiló el ejecutable bbsh y
se preparó una copia privada del disco con el empaquetador productivo. En un
árbol temporal, `just build` sólo colocó esas imágenes ya preparadas; no fue una
nueva ejecución completa de CMake/empaquetado. La entrada pública del gate,
supervisores, argumentos, comandos enviados, esperas y evaluaciones fueron los
productivos. La shell arrancó primero, pasó los checks del canary y salió.
El supervisor registró el timeout esperado de QEMU como 124; el gate terminó 0.

SHA-256 del serial aprobado:
`d891c8e88da42e0c2068ecd3e6ba9ba062556137dace93c670908bd34b525d57`.
El disco original, antes/después, y la copia archivada coinciden en:
`9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`.
El ejecutable volvió a default LEAN al terminar; el disco original no se
reempaquetó. Los mensajes iniciales de copia de caps no detuvieron el arranque:
root contempla candidatos de delegación que no se pueden copiar y continúa.

Logs finales: `evidence/refactor-r4-runner-host-final.log` y
`evidence/refactor-r4-runner-restore-build.log`. El bundle conserva también el
intento inicial, scripts del ensayo, fixture histórico, diff y manifiesto del
lote. No se adjudica ejecución guest a los otros tres gates ni una campaña FULL.

Siguiente tramo de R4: adoptar el ciclo común en endurance, fidelity y bare
metal, respetando sus campañas, afinidad y entorno; después, abordar combo y
los demás gates y mover implementaciones con wrappers de compatibilidad.

## Quinto lote: campañas bajo el supervisor común

Punto de recuperación: `evidence/refactor-r4-campaigns-20260905T161857Z/`.
Contiene 1.972 archivos previos al lote, todos verificados contra el manifiesto.
SHA-256 de `workspace.zip`:
`a2e55e533b2a7023a04e0caf9fb5943719cc4f5c1c10a52bb3e3ea730c200791`.

Endurance, fidelity y bare metal adoptan el [runner](../../tools/run/README.md):
ya son siete consumidores. Se conservan los comandos publicados, escenarios,
argumentos de VM y políticas de evaluación. El fixture histórico
`tests/host/gate_runtime/legacy-campaigns.json`, extraído del snapshot anterior,
fija los argv y hashes de las secciones de evaluación; no se regeneró desde
las implementaciones nuevas.

Endurance conserva su bucle y deadline por arranque. Cada QEMU, serial comprimido
y reporte de drift tiene una ruta propia. El reporte ya no pisa el archivo
global de `soak.sh`; las invocaciones independientes conservan su destino de
siempre. `EVID_ROOT` y el patrón `v1.5-*` siguen funcionando. Los hashes del
bundle incluyen los subdirectorios y excluyen symlinks.

El churn SSH/TLS tiene supervisión propia. Una prueba con clientes que ignoran
SIGTERM detectó que GNU timeout creaba otro grupo y escapaba al cierre del
supervisor. `--foreground` mantiene esos clientes en el grupo supervisado sin
cambiar sus plazos de 8/30 segundos. El cierre normal y la interrupción exterior
se comprueban con procesos reales.

Fidelity conserva la cache `build/fp-ref.txt` y guarda una copia de la referencia
anterior junto a la captura nueva. Bare metal mantiene afinidad con `taskset`;
su fase endurance tiene carpeta propia y comparte el lock del padre. La entrada
pública autentica antes de supervisar; el cuerpo conserva la sesión de terminal
para el timestamp de `sudo`, usando un grupo propio para las señales. Los
rechazos por WSL y aislamiento siguen antes de cualquier ajuste del host.

### Verificación

- 20 pruebas del runtime y las campañas aprobadas: procesos, deadlines,
  señales, descendientes, bloqueo, cache, retención, afinidad y campaña anidada.
- Batería host final: **50/50 suites aprobadas**. El intento previo quedó
  conservado en `evidence/refactor-r4-campaigns-host.log`; la ejecución completa
  aprobada está en `evidence/refactor-r4-campaigns-host-final.log`.
- Las pruebas host de bare metal usan fixtures para privilegios y sysfs;
  verifican que se solicita restaurar SMT sin cambiar hardware real. Los casos
  de varios arranques usan un reloj de fixture: un límite corto de tiempo real
  había fallado bajo carga al ejecutar los parsers en una sola CPU fijada.
- Formato: seis archivos del piloto sin diferencias. Inventario: 1.975 entradas,
  cero problemas de clasificación/rutas. Sintaxis de nueve scripts y whitespace
  comprobados. El script público bare metal sigue rechazando esta WSL con 2.
- Ejecutable seL4 compilado con escenario soak y restaurado a default LEAN.

El ensayo real `guest-lifecycle/` ejecutó la entrada pública de endurance en
KVM sobre una copia privada del disco. Se reutilizaron kernel/rootserver y se
reemplazó sólo la entrada de sotShell con el empaquetador productivo; no fue un
build completo. El repo temporal tiene un commit vacío para el harness; el
`report.json` exterior registra el HEAD del origen y los hashes de los scripts.

Hubo tres arranques truncados de QEMU en 31 segundos, con presupuesto de 10 s
por arranque. Se conservaron 10.391, 14.330 y 13.248 bytes de serial crudo, sus
archivos comprimidos, hashes de entrada y terminación. Los tres procesos
terminaron y el runtime temporal se retiró. Las comprobaciones del ciclo dieron
**PASS**; la campaña informó **FAIL**, correctamente, porque ningún arranque
completó el soak y no se midió drift. Esto no acredita endurance de 24 horas,
fidelity, benchmark nativo ni una campaña FULL.

El disco original conserva el mismo SHA-256 antes/después:
`9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`.
La evidencia incluye logs de build, host, rechazo WSL, el ensayo con QEMU,
scripts reproducibles, `lot.patch` y `lot-manifest.json` para separar este lote
de los cambios locales anteriores.

Se mantienen límites funcionales anteriores: endurance no incorpora los logs
inconclusos al veredicto agregado; bare metal puede terminar 0 después de una
fase fallida, y fidelity puede continuar tras un fallo de captura. El supervisor
registra el código recibido y no refuerza esas garantías. Estas correcciones
requieren cambios funcionales y evidencia propia; R0 sigue abierto.

Siguiente tramo: combo y los consumidores restantes; después, mover
implementaciones a sus carpetas de destino manteniendo las entradas publicadas.

## Sexto lote: combo, cancelación y evidencia en vivo

Fecha: **2026-09-06**. Base limpia y publicada:
`89d950f98858a410f548abc806d2fda71fc36ee5`. Punto de recuperación:
`evidence/refactor-r4-combo-20260906T035520Z/`. El `source.zip` conserva las
1.975 entradas del commit, con manifiesto SHA-256. Hash del ZIP:
`61ba05728102809f4c853746628b7ca6ba7515944d8f783129923efe16f5f605`.

Combo es el octavo consumidor del supervisor. La entrada publicada sigue en
`tools/demo-combo-gate.py`, ejecuta `just run-demo`, envía `watch` y corre
`tools/demo-ssh.sh attack`. Comparte el bloqueo con los gates Bash y utiliza
`OwnedProcess` para el host, el ataque y los verificadores. Se retiró su
implementación duplicada del cierre por grupos.

Las esperas atienden señales durante arranque, ataque, chequeos y observación.
Al cancelar se cierran los procesos propios, se conserva incluso la salida
parcial del verificador y el supervisor registra 130/143. Los resultados
PASS/FAIL/INCONCLUSIVE mantienen las expresiones anteriores y la correlación
LIVE sigue requiriendo un evento crudo de esa sesión. El fixture histórico
`legacy-combo.json` fija esos segmentos del commit base mediante hashes de
fuente, independientes de cambios de representación del AST entre versiones
de Python. Los plazos siguen siendo 180/25/125/30 s para arranque, watch, ataque
y cada verificador; la gracia de cierre interior sigue siendo 8 s.

Las ventanas reciben `LIVE_PATHS` como antes. Los logs se escriben en Linux y
se copian al bundle al terminar. `--out` elige una carpeta nueva y tiene prioridad
sobre `SOTOS_GATE_OUT`; el destino por defecto ahora es `evidence/gates/combo-*`.
`--live-dir` también exige una carpeta nueva. Estos rechazos incluyen carpetas
vacías y evitan mezclar corridas. Los crudos en vivo se conservan; sólo se retira
el runtime IPC. El registro nuevo identifica imágenes, comandos, PID y retornos.

El driver SSH conserva su carga y el plazo de 90 s. Usa `timeout --foreground`
para que SSH permanezca en el grupo supervisado. Su test antiguo reemplazaba
timeout por un script que sólo retiraba el primer argumento; ahora ejecuta el
timeout real y mantiene simulado el transporte. Las campañas anteriores también
tenían una dependencia accidental de `/dev/kvm` en sus pruebas host: el fixture
ahora sustituye esas comprobaciones concretas, incluyendo la negación, mientras
los scripts productivos conservan intactas sus precondiciones de KVM.

### Verificación

- 28 pruebas del runtime: 11 de supervisión, nueve de campañas y ocho de combo.
  Los subcasos de combo cubren PASS/FAIL/INCONCLUSIVE y cancelación en cuatro
  fases; los procesos y verificadores son reales, la VM y el peer SSH son fixtures.
- Batería completa: **50/50 suites host aprobadas**, registrada en
  `evidence/refactor-r4-combo-host-final.log`. El primer intento general conserva
  el fallo del mock antiguo de timeout en `evidence/refactor-r4-combo-host.log`.
- Formato: seis archivos del piloto sin diferencias. Inventario: 1.978 entradas,
  cero problemas de clasificación/rutas. El cuerpo guest de sotShell y las
  imágenes originales no se modificaron en este lote.
- Ensayo real del comando público: **DEMO COMBO: PASS** en esta PC con KVM,
  prompt, watch, cliente SSH, cadena de credenciales/sesión/ruta aislada y LIVE
  correlacionados. Ataque, verificador operador y scan de faults retornaron 0.

El ensayo de `guest/` reutilizó kernel/rootserver y preparó una copia privada
del disco, reemplazando sólo la entrada binstore del ejecutable default LEAN
ya compilado mediante el empaquetador productivo. Se usaron el justfile, driver,
supervisores y verificadores reales; no fue una nueva compilación completa.
`validation.json` registra los hashes y el alcance; `run/report.json` retiene
las observaciones del combo. El cierre se verificó sin QEMU remanente.

SHA-256 del serial operador:
`707898036ef693787795b080b82e6fc75f9ae174b7eabc892bc9a7785e6c3fdc`.
SHA-256 del cliente:
`53deffb758b6bc521f1f78fb1d6e7dda93075749436435c4f932b4d4eb0b096a`.
El disco original conserva el mismo hash antes/después:
`9a764dd478549e89ed7a1004e4360489c7f0f73650d12d2eadfdcf52e1cfd6a5`.
La confirmación visual de las dos ventanas sigue siendo la del usuario del
2026-09-05. Este ensayo no afirma autenticación de emisores del serial, una
campaña FULL ni cierre de los pendientes de R0.

La evidencia local conserva los intentos de tests, las fuentes exactas del
ensayo verificadas contra sus hashes en `guest/executed-sources/`, el script
de preparación, fixture histórico, diff y manifiesto del lote. R4 sigue abierto:
faltan otros consumidores y las mudanzas de implementaciones con wrappers de
compatibilidad. R6 mantiene pendiente la separación de transporte y despacho.
