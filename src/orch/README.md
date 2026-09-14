# Orquestador

Proceso nativo que posee recursos de seL4, crea procesos y atiende los bucles
de consola, servicios y fallos de los huéspedes. El protocolo fuera del
fault endpoint está en [orch/proto.h](../../include/orch/proto.h).

## Mapa del código

| Archivos | Responsabilidad |
| --- | --- |
| `main.c` | Arranque, recepción y despacho principal; aún contiene sesiones SSH, bombas de eventos y comandos pendientes de separación |
| `operator_fs.c`, `operator_fs.h` | Siete operaciones de archivos de la consola, rutas a los backends, marshalling y respuesta IPC |
| `procd_events.c`, `procd_events.h` | Notificación y cursor de eventos de procd; espejo WAL y aviso de salida a sotinit |
| `anomaly_log.c`, `orch/anomaly_log.h` | Registro privado de anomalías; snapshot cronológico compartido por sotctl y respuesta IPC |
| `program_image.c`, `program_image.h` | Selección de fuente y préstamo de bytes de programas; instalación en el almacén escribible |
| `demo/`, `demo.h` | Despacho único de 27 comandos; escenarios de compatibilidad, paquetes, red, Python, gráficos, memoria y Wine |
| `deferred_launch.c`, `deferred_launch.h` | Peticiones privadas de Doom, Python, apt, APK y heavy-exec; snapshots y consumo en un paso idle |
| `launch_pool.c`, `launch_pool.h` | Tres cajas compartidas por comandos y lanzamientos diferidos; rechazo de dueño vivo y agotamiento |
| `launch_env.c`, `launch_env.h` | Entornos inmutables de Python para demos y consola de confianza |
| `bootstrap.c`, `arena.c` | Recursos delegados y entorno de asignación |
| `spawn.c`, `spawn_native.c`, `sotbox_table.c` | Creación y registro de procesos |
| `fork.c`, `execve.c`, `fault_loop.c` | Ciclo de vida y atención de fallos/syscalls del huésped |
| `procd_client.c`, `sotguard_pump.c` | Clientes de procd y bombeo de observaciones |
| `console_fb.c`, `fb_blit.c`, `virtio_input.c`, `virtio_mouse.c`, `keymap.c` | Consola gráfica y entrada |

La separación restante se guía por el [plan R7](../../docs/plans/repository-cleanup.md#r7-orquestador).
No se debe transportar estado de sesión mediante nuevas variables globales
para simplificar una extracción: primero hay que identificar su dueño y vida útil.

## Frontera de archivos del operador

`orch_operator_fs_dispatch()` se llama en la ventana de comandos del endpoint
que ya recibió la consola nativa. Su llamador mantiene la recepción y las
comprobaciones existentes. El módulo no autentica principales, crea grants ni
recibe en otro endpoint. Una operación reconocida consume las palabras
disponibles, completa el resto con ceros y envía una respuesta. Una operación
desconocida devuelve cero sin efectos, para continuar el despacho.

Cada petición y respuesta vive en el stack del handler. Los backends reciben
préstamos válidos durante la llamada; no deben retener esos buffers. Las
respuestas completas se inicializan a cero, incluido su padding. Las trazas
de lecturas y escrituras conservan su posición después del reply, con slot -1
y PID 0 para el operador.

El contrato de los accesores está en
[lucas/operator_fs.h](../../include/lucas/operator_fs.h). El tipo de entrada
de directorio se comparte entre productor y consumidor; el formato IPC sigue
definido por `orch/proto.h`.

| Operación | Ruta / resultado conservado |
| --- | --- |
| `LS` | sotFS para `/tmp`, sysroot para `/usr` y `/lib`, árbol estático para el resto; completa `/` sin duplicar nombres. Un error produce una lista vacía |
| `CAT` | Mismas rutas; ante `ENOENT` estático intenta sotFS. Si también falla, conserva el error estático |
| `INSTALL` | sotFS, contenido limitado a 256 bytes; label 0/1 y código en MR0 |
| `WRITE_AT` | sotFS; conserva offset, longitud y truncado. Error negativo en el label, respuesta sin palabras |
| `READ_AT` | sysroot para `/usr` y `/lib`; sotFS para el resto. Máximo 512 bytes, sin fallback al árbol estático |
| `MKDIR`, `RM` | Rutas internas de sotFS, label 0/1 y código en MR0 |

Hay comportamientos anteriores que requieren correcciones separadas: la
conversión de rutas de `MKDIR`/`RM` también quita el prefijo de `/tmpfile`;
`WRITE_AT` confía en que el cliente nativo limite `len` al buffer de 256 bytes;
`READ_AT` no continúa archivos del backend estático. El refactor los caracteriza,
sin declarar segura una longitud superior al buffer. `RM` tampoco implementa
la eliminación de directorios.

## Bytes de programas y propiedad

`orch_program_load()` resuelve una ruta absoluta en el grafo sotFS, o un
nombre en los almacenes de binarios. No valida ELF ni crea procesos. La
validación y copia de segmentos siguen en `sotbox_spawn_into()` y los loaders
nativos. Una resolución fallida devuelve -1 sin modificar los tres outputs.

| Fuente | Regla de búsqueda | Propiedad de los bytes |
| --- | --- | --- |
| Ruta absoluta | Lectura sotFS de hasta 2 MiB; sin fallback | Buffer privado reutilizable de `program_image.c` |
| `rwbinstore` | Primera opción para nombres; un fallo permite probar el almacén de sólo lectura | Buffer privado hasta 2 MiB; staging compartido por encima |
| `binstore` | Segunda opción; una entrada existente con lectura incompleta o sin buffer termina en error | Los mismos buffers reutilizables |
| CPIO | Sólo si no existe entrada positiva en `binstore` | Préstamo inmutable dentro del archivo enlazado, válido durante la vida del proceso |

El buffer pequeño puede quedar sobrescrito por cualquier intento de carga o
instalación posterior, aunque falle. El staging de 28 MiB pertenece a `spawn.c`
y también lo utilizan `execve.c` y el intérprete en `lucas_l1.c`. Pedirlo no
reserva su uso exclusivo; los consumidores deben terminar de usar los bytes
antes de otra escritura. No se debe liberar ninguno de esos préstamos.

`orch_program_install()` comparte la selección de buffer, pero conserva otra
política: sólo lee rutas absolutas sotFS o nombres de `binstore`. No copia
desde `rwbinstore` ni CPIO. Conserva las lecturas cortas positivas y devuelve
por separado el resultado de lectura y el estado de escritura. No se convierte
en una operación de validación ELF o actualización atómica.

El trabajo pendiente sobre ciclo de vida incluye el préstamo de imagen en `deferred_launch.c`: el camino de
heavy-exec conserva un puntero de staging y puede reencolarlo si el pool está
ocupado. Esa retención procede de `execve`, fuera del nuevo resolver; el
contrato documentado no acredita una reserva exclusiva para esa cola.

## Comandos y vida útil de las cajas

Los dos endpoints llaman a `orch_demo_dispatch()`. El llamador conserva la
recepción y autorización; en el endpoint principal también entrega el estado
de bootstrap. Una operación ajena devuelve `false` sin efectos. Una operación
reconocida posee su respuesta: algunos escenarios contestan antes de lanzar,
otros después del spawn. Un reply exitoso no demuestra éxito del huésped.

`demo/dispatch.c` posee un contexto privado con cuatro estados y sus marcas
de uso. Los handlers reciben un préstamo explícito de ese contexto. El slot 0
también serializa los comandos que usan el pool común; PROT_NONE utiliza el 1.
Los helpers de un dominio permanecen privados a su módulo. El selector PE de
Wine se pasa por parámetro, sin configurar una variable global alrededor de
cada llamada. La lista de opcodes se define una sola vez.

`launch_pool.c` posee las otras tres cajas y los nombres de sus dueños. Una
caja viva se identifica por `seL4_objects_owned`; sólo el reap normal libera
sus recursos. El préstamo de una caja libre no la reserva: el llamador debe
consumirlo con un spawn antes de otra adquisición. El nombre del dueño debe
vivir tanto como el proceso. Los handlers no destruyen recursos por su cuenta.

Esta extracción conserva dos peculiaridades anteriores, cubiertas por los
casos negativos: algunas salidas tempranas de Python dejan activo
`g_egress_trusted_active`, y el entorno estático de Wine retiene el nivel de
trazas reducido después de CRT/GUI. Deben corregirse como cambios funcionales
con expectativas nuevas. Los scripts de red siguen requiriendo conectividad;
las aplicaciones GTK interactivas pueden mantener abierto el fault loop.

## Comprobación

Desde la raíz del repositorio:

```sh
just test-orch-unit
just test
ninja -C build sotOs-shell rootserver_image
```

La prueba host compila el módulo productivo con los headers IPC reales;
sustituye únicamente seL4, los accesores de backend y la emisión de trazas.
Las 295 referencias incluyen respuestas byte por byte, rutas, errores, pedidos
cortos, límites, orden de eventos y ausencia de efectos en operaciones ajenas.
Los tests de imágenes añaden 158 referencias para prioridad de fuentes,
fallback, límites de buffers, fallos, instalación y préstamos sobrescritos.
No sustituyen el ensayo de la imagen reconstruida en QEMU ni la aceptación
integral del combo. Consultar los registros de
[archivos del operador](../../docs/evidence/refactor-orch-fs-2026-09-06.md) y
[carga de programas](../../docs/evidence/refactor-orch-image-2026-09-06.md).
Los comandos añaden 393 referencias y siete grupos: **846 referencias en
20 grupos** para las fronteras extraídas de orch. La comparación en QEMU y
el alcance del combo se registran en
[comandos demo](../../docs/evidence/refactor-orch-demos-2026-09-06.md).


## Peticiones diferidas

`execve.c` entrega una petición completa mediante `orch_launch_request_*()`.
`deferred_launch.c` posee los flags, los snapshots de strings, las sesiones y
la cola. Sus instancias son estáticas: los vectores apuntan a sus propios
arrays y no deben copiarse ni trasladarse. `orch_launch_image_t` puede ser
local al llamador; los bytes de su imagen siguen siendo prestados.

El fault loop llama una vez a `orch_launch_poll()` durante cada paso idle,
en orden Doom, Python, apt, APK y heavy-exec. Se limpia el indicador antes de
intentar cada lanzamiento para permitir su reencolado. La política de consola
se consulta al consumir; el módulo no recibe IPC ni entra en otro fault loop.
El pool común y el reap conservan la propiedad de los recursos de procesos.

| Petición | Admisión y capacidad de strings | Comportamiento conservado |
| --- | --- | --- |
| Doom | Coalesce hasta el próximo consumo | Una caja viva o falta de imagen consume la petición |
| Python | Última petición; 64 KiB y 15 argumentos | Rechaza exceso; un vector vacío inicia Python sin argumentos |
| apt | Última petición; 16 KiB y 15 argumentos | Un fallo de empaquetado deja vector vacío, pero no cancela el lanzamiento |
| APK | FIFO de cuatro snapshots; 256 bytes y 15 argumentos por entrada | Cola llena descarta la nueva; exceso de bytes/slots trunca; vector vacío usa `apk` |
| heavy-exec | Última petición; argv 16 KiB/15 entradas y envp 16 KiB/31 entradas | Errores de empaquetado dejan vectores vacíos; imagen prestada incluso durante reintentos |

Las capacidades incluyen terminadores NUL. APK conserva la entrada si no hay
caja libre, pero la consume antes de cargar/spawn; un fallo posterior no la
reintenta. Heavy-exec reintenta únicamente el error de arena `-2`, con el
contador acumulativo anterior, que no se reinicia al completar una petición.
Una caja común indisponible consume su indicador pendiente. Estos detalles
son deuda funcional caracterizada, no garantías de entrega.

Siguen pendientes una reserva de staging o imagen propia para heavy-exec,
una política uniforme de rechazo de vectores y correlación de errores SSH
con su sesión: el emisor heredado todavía escribe al slot 0. No se modifica
esa semántica dentro de esta extracción. La evidencia y el alcance del ensayo
están en el [cuarto tramo R7](../../docs/evidence/refactor-orch-launch-2026-09-13.md).


## Eventos de procesos y registro de anomalías

`orch_procd_events_bind()` recibe la notificación y un préstamo de la región
SHM de procd durante el bootstrap. El consumidor posee su cursor y el puntero
resuelto al ring; no crea mappings ni cambia los lectores de syscalls. El
binding invalida el puntero al ring, conservando cursor y contador como antes.
La vista compartida `g_procd_shm_ro` permanece disponible para sus lectores
actuales; esta extracción no modifica el camino rápido ni el replay.

`orch_procd_events_poll()` permanece antes de la recepción principal: usa
registros IPC y no debe pisar un mensaje que el despacho ya haya recibido.
Una notificación consume como máximo 16 eventos. Cada evento se agrega al
registro, intenta reflejar el estado actual de su proceso en el WAL y, si
corresponde, intenta notificar la salida a sotinit. El estado de WAL y el
endpoint de sotinit se entregan por parámetro.

El módulo conserva límites relevantes: un lote con remanente no se rearma
por sí mismo; el ring aplica su política anterior de descarte por retraso;
la tabla SHM proviene del productor delegado y no se incorpora un validador
nuevo de sus offsets. El espejo conserva ocho intentos de lectura y puede
omitir un proceso ocupado/libre; no acredita sincronización concurrente ni
recupera el estado exacto que existía al publicarse el evento. `NBSend` puede
descartar el aviso y su log confirma el intento, no una recepción. El fallback
sin ring imprime un marcador identificado como `NTF-only`, no un evento leído.

`anomaly_log.c` mantiene las últimas 16 entradas y una secuencia de 16 bits
que vuelve a cero. `orch_anomaly_log_snapshot()` copia sin consumir, desde la
entrada más antigua y traduce el PID al consultar. Se preserva la atribución
recibida, incluido el uso histórico del slot en eventos de procd. La respuesta
IPC se construye con ese mismo snapshot e inicializa a cero todo el mensaje,
incluidos padding y entradas sin usar. El hook WAL conserva PID cero.

[Validación del quinto tramo R7](../../docs/evidence/refactor-orch-events-2026-09-14.md).
