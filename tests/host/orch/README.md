# Pruebas del orquestador

`python3 tests/host/orch/run_tests.py` compila `src/orch/operator_fs.c` con C11,
warnings como errores, optimización, AddressSanitizer y UndefinedBehaviorSanitizer.
Se puede invocar por ruta absoluta desde otro directorio. La receta
`just test-orch-unit` forma parte de `just test`.

`operator_fs_test.c` modela únicamente los message registers, la respuesta de
seL4, los accesores de los backends y la emisión de trazas. Las estructuras
de petición y respuesta proceden de los headers de producción. El fixture
verifica una única respuesta por operación reconocida, lectura acotada de
MRs, orden de escrituras, trazas después del reply y ausencia de efectos para
operaciones ajenas.

`legacy-operator-fs.json` conserva 295 resultados del código anterior a la
extracción, agrupados en ocho pruebas. Cada hash cubre todos los bytes del
reply, argumentos y contenido entregados a los backends, trazas y mensajes.
Se capturaron las ramas y helpers sin cambios desde `src/orch/main.c` en
`01402d5bb81770b9581ffb8c1eb69e0bdce4a199`; el manifiesto incluye hashes del
original y de la extracción usada para generar la referencia. Scripts, logs
y binario de referencia quedan en el bundle de evidencia del lote.

Los casos de `WRITE_AT` con `len > 256` observan el valor reenviado, pero el
stub sólo lee el buffer disponible. No prueban que esa entrada sea segura en
el backend real. Las peculiaridades de rutas y errores están documentadas en
[el módulo](../../../src/orch/README.md#frontera-de-archivos-del-operador).

Una corrección funcional futura debe explicar qué referencias cambia y añadir
una comprobación del comportamiento deseado. No regenerar los hashes desde
el código nuevo para hacer pasar una regresión.

## Carga e instalación de programas

`ProgramImagesTest` compila `program_image.c` con los mismos flags y sanitizers.
`program_image_test.c` sustituye los almacenes, la reserva de staging y la
búsqueda CPIO. Registra orden, capacidad, cantidad leída, procedencia del buffer
y digest del contenido. No reemplaza los parsers ni la validación ELF para
atribuirles un resultado; éstos se ejercitan en el build y el ensayo guest.

`legacy-program-image.json` contiene 158 referencias obtenidas del resolver
y el cuerpo de instalación de `main.c` en
`b6ae306261baaae049405e1c81f13b80be4225dc`. Los cinco grupos comprueban rutas,
prioridad, límites, instalación y préstamos. Incluyen 2 MiB, 28 MiB, un byte
a cada lado, fallos de staging, CPIO vacío, outputs intactos al fallar y
lecturas cortas con las dos políticas diferentes de carga e instalación.

Los casos de reutilización conservan un puntero y comprueban que una carga
posterior cambia los bytes del buffer, mientras que el préstamo CPIO permanece
inmutable. Otro caso escribe mediante un usuario externo del staging: hace
visible la propiedad compartida, sin afirmar aislamiento entre consumidores.

## Comandos demo y almacenamiento de procesos

`DemoCommandsTest` compila los ocho módulos C de `src/orch/demo/`, el pool
productivo y los entornos de lanzamiento. `demo_test.c` sustituye carga,
spawn, servicios externos, respuesta IPC y reap. El modelo de `lucas_state_t`
contiene únicamente los campos observados por los launchers: no representa
el layout del huésped ni acredita reclamación de capabilities reales.

Las **393 referencias** de `legacy-demos.json` proceden de los cuerpos y el
switch de `main.c` en `8b23e22342addac05ce0c8c880932a1546559182`. Se comparan
todos los bytes de argv/envp/scripts, orden de carga y fallback, tier, trust,
pledge, respuestas y llamadas al fault loop. Hay fallos en las primeras tres
cargas y spawns, agotamiento, reutilización tras reap y los 27 comandos
reentrando mientras MAP_FIXED, PROT_NONE o validate mantienen slots ocupados.
Las operaciones desconocidas y anteriores al bootstrap tienen casos propios.

El test directo del pool comprueba identidad del dueño por contenido, ausencia
de sobrescritura de una caja viva, tres slots, agotamiento y limpieza del
estado reutilizado. La secuencia Wine conserva sus cuatro modos y caracteriza
el entorno estático que retiene la reducción de trazas entre comandos.

`just gate-pool-reentry` ejecuta los dos grupos de propiedad/reentrada de esta
batería. Sustituye el grep que dependía de la ubicación del helper en main;
conserva el bloqueo público si hay un QEMU del operador. No acredita el doble
lanzamiento cronometrado de Doom dentro de una VM.


## Lanzamientos diferidos

`DeferredLaunchTest` enlaza `deferred_launch.c`, `launch_pool.c` y
`launch_env.c` productivos con servicios deterministas. Sus cinco grupos
comparan 150 trazas contra los cuerpos extraídos de `main.c` en
`7d6aeaf00ee35484b3dd5a7207dd4da42d448dcb`, registrados en
`legacy-deferred-launch.json`. Cada caso corre en un proceso nuevo bajo
ASan/UBSan; no ejecuta binarios huéspedes ni tráfico externo.

Se observan copias de argv/envp, sesión, UID, foco, política al consumir,
orden idle, reemplazo, FIFO y vuelta de cola, límite de cuatro entradas,
propietarios vivos, fallos de carga/spawn, retry de arena y CRLF al slot 0.
Los límites de bytes y cantidad de entradas incluyen casos a ambos lados.
Un caso sobrescribe deliberadamente la imagen entre reintentos para dejar
visible que es un préstamo. No prueba una reserva ni el límite de cuatro
millones de reintentos, que se conserva mediante auditoría de código.
El modelo de estado observa metadatos; no simula el layout ni las capabilities
de seL4. El ensayo QEMU separado sólo acredita Python desde consola trusted.

El cuarto tramo deja 996 referencias en 25 grupos.


## Eventos de procd y registro de anomalías

`ProcessEventsTest` enlaza los dos módulos nuevos y el publisher/drainer
productivo de `src/procd/event_ring.c`. El fixture sustituye notificaciones,
NBSend, traducción de PID y escritura WAL. `legacy-events.json` conserva
171 referencias obtenidas de los cuerpos y respuesta IPC de `main.c` en
`20a2c145c405428ee8f1ee9f0f4b02bcd9ee6672`, bajo ASan/UBSan.

Los 54 casos de registro incluyen vacío, capacidad 16, sobrescritura, secuencia
65.535/65.536/65.537, límites de snapshot, destino NULL, lectura repetida,
traducción actualizada y bytes completos de la respuesta. Los 117 casos del
consumidor incluyen presupuesto de 16, retraso 512/513/1.025, binding repetido,
header aún sin inicializar, señales ausentes, WAL desactivado, versión impar,
slot libre, límite de tabla, error de escritura y endpoint init ausente.
Sólo se normalizan las dos direcciones del diagnóstico de resolución SHM;
el resto de los bytes se compara, incluido padding y orden de servicios.

La batería completa de orch suma **1.167 referencias en 30 grupos**. No prueba
escritura SHM concurrente, durabilidad del WAL ni entrega de NBSend. El ensayo
QEMU separado verifica consultas anomaly-log, glibc y Python trusted.
