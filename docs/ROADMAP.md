# Hoja de versiones

"Clementina" es el nombre de la serie 1. Qué promete no cambiar está en
[COMPATIBILITY.md](COMPATIBILITY.md).

| Versión | Objetivo | Estado |
|---|---|---|
| **v0.1** | Consolidación, historial, documentación y reproducibilidad | hecha |
| **v0.1.1** | Track 0: contratos IPC y cápsulas | hecha |
| **v0.2** | nanoVM gobernada por Mercury y escritorio interactivo | hecha |
| **v0.3** | Persistencia, recuperación y auditoría reproducible | hecha, con lo que quedó afuera anotado abajo |
| **v0.4** | Segundo protocolo detrás de Mercury (DNP3) | hecha, con lo que quedó afuera anotado abajo |
| **v0.5** | Portabilidad RISC-V (`rv64gc`) | hecha sobre QEMU, con lo que quedó afuera anotado abajo |
| **v0.6** | sotDB dentro de `sotfs`: evidencia transaccional y autenticada por hashes | hecha, con lo que quedó afuera anotado abajo |
| **v0.7** | Verificación acotada: lo que se pueda comprobar con herramientas, dicho con su alcance | hecha, con lo que quedó afuera anotado abajo |
| **v0.8** | Contratos con estado (P-13) y un tercer protocolo (RESP) | hecha, con lo que quedó afuera anotado abajo |
| **v0.9** | Compatibilidad y escritorio: dAVE, programas de Linux de verdad, evidencia firmada | hecha, con lo que quedó afuera anotado abajo |
| **v1.0 Clementina** | Cierre: contratos congelados, estrés, auditoría y la tabla de qué está verificado | hecha |
| **v1.1** | Z Server: el mecanismo gráfico (`z_core`) separado de la política (`z_wm`) | hecha |
| **v1.2** | Perfiles: producción sin maquillaje, realismo solo en los slots señuelo | hecha, con lo que quedó afuera anotado abajo |
| **v1.3** | sotTrace, una dirección por señuelo y HTTP/1.1 estricto | hecha, con lo que quedó afuera anotado abajo |
| **v1.4** | Programas de verdad: la nanoVM como puesto desechable, Z Server v2 y un servicio de Windows sobre dAVE | hecha, con lo que quedó afuera anotado abajo |
| **v1.5** | sotWeb: el operador en un navegador, sin darle autoridad al PD que atiende a la red | hecha, con lo que quedó afuera anotado abajo |

## Qué contiene cada una

**v0.1.** El corte vertical: escritorio, consola, red → Mercury → sotBox Linux,
Shadow Twin. El árbol anterior de sotOs queda en el tag `archive/pre-clementina`.

**v0.1.1 · Track 0.** Lo que tocan todos los PDs, antes de trabajar en paralelo:
anillos de un solo escritor (P-04) y cápsulas firmadas con una clave por enlace
(P-05). Desde acá los contratos de `core/ipc_contracts/` y el formato de las
cápsulas se consideran congelados.

**v0.2 · dos carriles, y la unión.**

- *Ejecución real:* sotHyper detrás de Mercury (P-09). Toca `execution/` y
  `system/`.
- *Escritorio usable:* puntero, varias ventanas, mover; `wayland_bridge` con un
  cliente Wayland real (P-10, parte de P-07). Toca `userland/` y
  `drivers/virtio_input/`.
- *La unión (v0.2.0):* los dos carriles en un solo sistema. `mercury_gate`
  gobierna una tabla de slots (0: LucAs, 1: nanoVM de sotHyper), cada uno con
  su puerto, su clave y su atenuación; la nanoVM entra al escritorio con red y
  con ventanas (`wayland_bridge` corre en su VMM); `sotsh` y el lanzador
  manejan los dos.

Lo que v0.2 **no** hizo y sigue abierto: más LucAs (P-03, que por el principio
1 de más abajo ya no es prioridad), un reloj para el slot de la nanoVM, Shadow
Twin para una nanoVM, y GTK o SDL (faltan interfaces en el compositor). Está en
[OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-09 y P-10.

Durante v0.2 `wayland_bridge` corrió primero sobre un slot gráfico de LucAs,
con nueve llamadas al sistema que el slot de red no tenía. Contradecía el
principio 1 y se conservó a sabiendas, marcado como andamio, hasta que el
puente pudo correr sobre sotHyper. Con la unión se borró entero; LucAs atiende
otra vez 17 llamadas (`tests/check_lucas_syscalls.py`).

**v0.3 · persistencia y auditoría.** Lo que entró (v0.3.0):

- *sotFS* como PD sobre virtio-blk (P-11): una bitácora de solo agregar con
  WAL y CRC64, donde `mercury_gate` persiste sus eventos y los `.mrepro`, y un
  almacén de blobs verificado por SHA-256. `sotsh` la lee (`fs …`).
- *Shadow Twin* (P-06): watchdog por muestra con reinicio automático del
  gemelo, y un `.mrepro` persistido por cada hallazgo.
- *Deception*: tablas de señuelos por slot y métricas por clase.
- *Deuda de v0.2*: un cupo de conexiones por slot en `net_stack` y en el gate.

Lo que el plan de v0.3 nombraba y **no** entró: comparar las respuestas del
slot real con las del gemelo, minimizar los hallazgos, y usar sotFS para
cargar la imagen de un slot (hoy sigue embebida). Tampoco entró nada que
autentique lo persistido. Está en [OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-06 y
P-11. Tocó `core/sotfs/`, `mercury/gate/`, `mercury/shadow_twin/`,
`drivers/net_stack/` y `system/`.

**v0.4 · segundo protocolo.** DNP3 sobre TCP detrás de Mercury, para mostrar
que la frontera no está hecha a medida de Modbus. Lo que entró (v0.4.0):

- *Un contrato para DNP3*, de pedidos y de respuestas, de un fragmento por
  trama: sincronía, longitud, control de enlace, direcciones, cabecera de
  transporte, control de aplicación, código de función e IIN. **`comic` no
  cambió**: lo que el lenguaje no puede expresar (el CRC-16 de la cabecera y
  de cada bloque, y el corte en bloques) lo hace una etapa de unas cien
  líneas escrita a mano, delante del reconocedor generado
  (`mercury/dnp3/dnp3_link.c`). Qué valida cada parte está en
  [ARCHITECTURE.md](ARCHITECTURE.md), sección 3.9.
- *Un protocolo por slot.* `gate.c` no nombra ninguno: cada fila de su tabla
  apunta a un descriptor (`mercury/gate/proto.h`). Hay un tercer slot, el 2,
  que habla DNP3 por `:20000`; los otros dos siguen en Modbus/TCP.
- *Atenuación propia de DNP3*, de una tabla de funciones: en solo lectura
  pasan `READ` y `CONFIRM` y se corta todo lo demás. Y señuelos con sus CRC,
  validados por el contrato de salida.
- *Un legado real*: opendnp3 2.0.1 sin modificar, como proceso Linux sobre
  LucAs, que sigue atendiendo 17 llamadas.
- *Shadow Twin audita dos slots*, cada uno con su gemelo y su contrato, y
  encuentra en DNP3 dos Tipo I y el primer Tipo II real del proyecto. Sus
  `.mrepro` se persisten en sotFS y se releen después de reiniciar.

Lo que quedó afuera **a propósito**, como insumo de P-13 y sin resolver a
mano en `gate.c`: el reensamblado de varios fragmentos, la secuencia de
seleccionar y después operar, las respuestas no solicitadas, el modo
confirmado y las tramas de gestión de la capa de enlace, y la autenticación
segura. Lo que quedó afuera **sin haberlo buscado**: los objetos DNP3 son
opacos para el contrato (no hay con qué recorrer una lista de encabezados en
`comic`); los CRC quedaron fuera del contrato; un `.mrepro` no guarda tramas
de más de 260 bytes; y la búsqueda de diferenciales fue a mano. Está en
[OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-02, P-06 y P-13, y en
[ARCHITECTURE.md](ARCHITECTURE.md), sección 6. Tocó `mercury/`,
`execution/lucas/`, `system/`, `userland/` (una ventana y unas filas más) y
`tests/`.

**v0.5 · RISC-V.** El corte vertical en `qemu_virt_riscv64` (P-08), con las
diferencias de plataforma aisladas en `system/` y `drivers/`. Es la
arquitectura donde la prueba de seL4 con MCS está más cerca
([ARCHITECTURE.md](ARCHITECTURE.md), sección 6). Lo que entró (v0.5.0):

- *Dos arquitecturas desde un árbol.* `make` y `make ARCH=riscv64`. Lo que
  depende de la máquina salió del `Makefile`, de `layout.h` y de las pruebas
  a un directorio por placa (`system/board/<placa>/`); lo que depende de la
  arquitectura en LucAs, a un archivo por arquitectura detrás de seis
  funciones. Está todo en una tabla ([ARCHITECTURE.md](ARCHITECTURE.md),
  sección 9).
- *El mismo sistema en RISC-V*: red, Mercury con sus dos contratos, los dos
  slots LucAs con sus invitados `riscv64` en las mismas 17 llamadas, Shadow
  Twin, sotFS con persistencia, el escritorio y `sotsh`. `mercury/`,
  `core/orch/`, `userland/` y los contratos no cambiaron.
- *Las mismas pruebas*, con la arquitectura como parámetro. Lo que una placa
  no tiene sale como omitido, con el motivo.
- *`check_sdf.py` compara cada SDF con su máquina* (device tree, memoria del
  kernel) y los dos SDF entre sí.

Lo que quedó afuera **porque no hay con qué**: sotHyper en RISC-V (libvmm
0.2.0 no tiene esa arquitectura y el kernel del SDK no trae la extensión H),
y con él el slot 1, el cliente Wayland real y lo que se prueba a través de
sus ventanas. Lo que quedó afuera **sin haberlo buscado**: hardware real; una
configuración del kernel que herede la prueba (la de esta placa no la hereda,
por cuatro razones); y mediciones que valgan fuera de una emulación (las que
hay son de QEMU y están dichas así). Está en
[OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-08. Tocó `system/`, `drivers/`,
`execution/lucas/` (el borde de la arquitectura, y el arreglo de una carrera
propia al cerrar conexiones), `core/sotfs/` (una espera al arrancar, por otra
carrera propia que la placa nueva dejó a la vista), el `Makefile` y `tests/`.

**v0.6 · sotDB dentro de `sotfs`.** El motor de sotDB, que hasta acá era una
biblioteca probada en el host, entra al sistema que arranca. Lo que entró
(v0.6.0):

- *Un borde mínimo entre C y Rust.* El motor se enlaza en el PD `sotfs` como
  biblioteca estática `no_std`, sin `alloc`. `core/sotdb/src/` sigue sin
  `unsafe`; el de la frontera está en un archivo, son ocho bloques y una
  prueba los cuenta. El `Db` vive en memoria estática y se abre en el lugar.
- *El disco, repartido.* `sotfs` sigue siendo el único cliente del driver de
  bloques (I15 e I16 no cambiaron, y el SDF tampoco): parte el disco en dos
  zonas fijas, la bitácora de eventos y las páginas de sotDB, y le da bloques
  al motor esperando cada respuesta del driver. Una invariante nueva, I20,
  fija cómo se planifica `sotfs` para que esa espera no demore a la frontera.
- *Los `.mrepro` y los blobs, en sotDB.* Con claves ordenadas, un manifiesto
  por blob y trozos de 1 KiB, en una transacción por artefacto. Los eventos de
  la frontera siguen en la bitácora, que es la estructura que les conviene.
- *`fs snapshot` y `fs verify`* en `sotsh`: fijar una generación, y recorrer
  el árbol entero mostrando la generación confirmada y su raíz Merkle.
- *Pruebas con el disco de verdad en contra.* QEMU muerto con una transacción
  a medio escribir, un bit cambiado en una página, un superbloque vuelto
  atrás, un disco con el formato viejo y un pánico provocado del motor, en las
  dos arquitecturas; y un lector independiente de los formatos, en Python, que
  verifica cada imagen por su cuenta.

Lo que quedó afuera **a propósito**: un PD `sotdb` propio (era el plan de la
"fase 2", más abajo; se resolvió sin agregar PDs), migrar discos del formato
anterior (se rechazan sin tocarlos), y pasar los eventos a sotDB. Lo que
quedó afuera **porque no hay con qué**: un `barrier` que el medio cumpla (no se
comprobó que el pedido de vaciado tenga efecto en el medio;
la durabilidad sigue siendo "escrito y releído igual"), y cualquier
verificación que no sea una prueba (ni Kani ni Miri están instalados). Lo que
quedó afuera **sin haberlo buscado**: detectar que el disco, o un superbloque,
volvió a un estado anterior; firmar la raíz; cargar algo desde el disco al
arrancar; y medir fuera de QEMU. Está en [OPEN_PROBLEMS.md](OPEN_PROBLEMS.md),
P-11, y en [ARCHITECTURE.md](ARCHITECTURE.md), sección 6. Tocó `core/sotdb/`,
`core/sotfs/`, `core/ipc_contracts/` (dos operaciones al final de
`sot/fs_ctl.h`), `userland/sotsh/` (dos comandos), el `Makefile` y `tests/`.

**v0.7 · verificación acotada.** Comprobar con herramientas, y decir con qué
alcance, lo que hasta acá solo tenía pruebas. Lo que entró (v0.7.0):

- *CBMC sobre el C escrito a mano de la frontera*: la etapa de enlace de DNP3,
  para todas las tramas que el formato admite; los anillos, con el otro extremo
  hostil; y las cápsulas, con su reconocedor generado.
- *Kani sobre el motor de sotDB*: leer bytes cualesquiera, qué
  cumple cada página que se acepta, la partición de nodos para cualquier
  cantidad de entradas, y el reciclado de páginas. Encontró un defecto real en
  el asignador, que está arreglado.
- *Defectos plantados* en las dos: cada arnés tiene que encontrar los suyos.
- *La época en `sot/stream.h`*: la carrera que v0.5 dejó abierta al reusar el
  lugar de una conexión está cerrada en los cinco PDs que hablan ese contrato.
- *Un slot comprometido en QEMU*: un PD hostil con las capacidades del slot 2
  ataca a la frontera, al compositor y a `sotsh`, y los demás siguen.

Lo que quedó afuera **a propósito**: que el reconocedor generado acepte
exactamente su gramática (P-02) y probar las invariantes del SDF (P-12), que no
son problemas acotados. Lo que quedó afuera **porque no hay con qué**: el orden
de la memoria en los anillos. Qué dice y qué no dice cada resultado está en
[ARCHITECTURE.md](ARCHITECTURE.md), sección 6. Tocó `core/ipc_contracts/`
(`sot/stream.h`), los cinco PDs que lo hablan, `core/sotdb/` (enganches de los
arneses y un arreglo del asignador), `third_party/`, el `Makefile` y `tests/`.

**v0.8 · contratos con estado.** Lo que entró (v0.8.0):

- *Una máquina de sesión por conexión*, acotada, que cada protocolo declara como
  una tabla y que interpreta un motor común. Sin máquinas de estado escritas a
  mano en `gate.c`, que era la condición.
- *DNP3*: un `OPERATE` pasa solo después de su `SELECT` confirmado, y el sondeo
  del enlace pertenece al contrato.
- *RESP como tercer protocolo*, en un slot nuevo sin ventana: siete comandos, de
  a un pedido, cada respuesta de la clase de su comando, solo lectura, señuelos
  y su gemelo. En `gate.c` cambió una fila de la tabla.
- *Las tablas, verificadas* con CBMC para toda secuencia de seis mensajes, y el
  lector de RESP para todo mensaje de hasta 20 bytes.

Lo que quedó afuera **a propósito**: lo que pide memoria sin una cota chica
(reensamblar), y encadenar pedidos en RESP. Lo que quedó afuera **porque no hay
con qué**: los plazos (el gate no tiene reloj). Está en
[OPEN_PROBLEMS.md](OPEN_PROBLEMS.md), P-13. Tocó `mercury/`, `system/`,
`core/orch/`, `userland/sotsh/`, `execution/lucas/guest/`, `third_party/`, el
`Makefile` y `tests/`.

**v0.9 · compatibilidad y escritorio.** Lo que entró (v0.9.0):

- *dAVE*: un ejecutable de consola de Windows ARM64 en el slot 4, con 20
  funciones congeladas y comprobadas contra el binario.
- *Programas de Linux de verdad en el escritorio*: una terminal y un visor de
  Alpine sin modificar, a la vez, cada uno con su túnel y sus regiones.
- *Evidencia firmada* que sale numerada y encadenada, y un verificador externo
  que nota un disco vuelto atrás.
- *Programas firmados* que entran por sotDB, para los slots 3 y 4.

Lo que quedó afuera **a propósito**: ventanas de Windows, x86 y la biblioteca de C
de Microsoft. Lo que quedó afuera **porque no hay con qué**: un ancla que
recuerde el contador si nadie de afuera lo vio (pide un TPM o parecido). Tocó
`execution/`, `userland/`, `core/`, `mercury/gate/`, `system/`, `tools/`,
`third_party/`, el `Makefile` y `tests/`.

**v1.0 · cierre.** Lo que entró (v1.0.0): los `sot/*.h` y el formato en disco de
sotDB, congelados y comprobados por una prueba ([COMPATIBILITY.md](COMPATIBILITY.md));
la matriz de qué corre en cada arquitectura; el estrés de reinicios de sotHyper y el
fuzzing de la etapa de enlace de DNP3 (`make stress`); y la tabla de qué tiene prueba
formal, qué verificación acotada y qué solo pruebas
([ARCHITECTURE.md](ARCHITECTURE.md), sección 6).

**v1.1 · Z Server.** Lo que entró (v1.1.0): el compositor partido en `z_core` y
`z_wm`, que no ve píxeles y se puede reiniciar con el escritorio en uso;
`z_surface_ctrl_t`, con su validación verificada contra una página que cambia en
cada lectura; captura señuelo y portapapeles por dominio en `z_core`. Está en
[userland/zserver/](../userland/zserver/README.md). Lo que quedó afuera **a
propósito**: sacar el protocolo Wayland de `z_core` (rompía un contrato
congelado). Lo que quedó afuera **porque no hay con qué**: cotas grandes en la
verificación de la escena.

**v1.2 · Dos clases de slot.** Una regla, y lo que hizo falta para cumplirla.
La regla:

- **Producción (hardening).** Cero complejidad dedicada a no ser reconocido. La
  seguridad descansa entera en las capacidades de seL4, las gramáticas
  estrictas de Mercury y la atenuación `ro`/`rw`. Que un atacante detecte que
  está confinado no es una debilidad.
- **Señuelo (deception).** Solo los slots marcados como señuelo pagan el costo
  del realismo: tiempos, huella de red, respuestas fieles al equipo. La TCB de
  producción no se toca ni crece por esto.

Lo que entró (v1.2.0): qué slot es señuelo, en una línea de `layout.h`; tres
perfiles de huella TCP/IP en `net_stack` (`linux`, `windows`, `plc`); demora
acotada de las respuestas de un señuelo, también en `net_stack`; excepciones
Modbus del equipo que aparenta, como datos de su tabla; y una prueba que mira
todo eso desde el otro extremo del cable. La captura de pantalla señuelo ya
estaba (v1.1). Está en la sección 3.16 de
[ARCHITECTURE.md](ARCHITECTURE.md). Lo que quedó afuera **a propósito**:
disfrazar lo que se ve desde adentro de un slot (sotHyper, dAVE, LucAs), y poner
la demora en el gate, que no tiene reloj. Lo que quedó afuera **porque no hay
con qué**: una dirección IP por slot, que es lo que haría falta para que un
señuelo resista una batería completa de sondas; y medir los perfiles contra
equipos reales. Lo que quedó sin decidir: que el perfil del gate sea por slot.

**v1.3 · Saber qué pasó, y un protocolo de texto.** Tres cosas, las tres para
que el sistema se pueda operar y no solo demostrar.

Lo que entró (v1.3.0):

- **sotTrace.** Un PD nuevo, `sot_trace`, que lee en solo lectura las páginas
  de eventos de la frontera, de Shadow Twin, de `z_core` y de `sotsh_orch`, y
  arma un registro único: numerado, encadenado con SHA-256 y guardado en sotDB.
  `trace tail`, `trace slot <n>`, `trace status` y `trace export` en `sotsh`. El
  paquete exportado va firmado por `sotfs` y se comprueba afuera con
  `tools/verify_forensic_bundle.py`. La frontera no cambió por esto: no sabe
  que la leen.
- **Una dirección IP por slot señuelo.** Era lo que v1.2 anotaba como "no hay
  con qué". Cada señuelo es otro host: su dirección, su puerto y el TTL de su
  perfil en todo lo que sale de ahí. Y los defectos plantados de `net_stack.c`,
  que en v1.2 se hicieron a mano, corren solos con `make test-mutants`.
- **HTTP/1.1 estricto**, en un slot nuevo (el 5, por `:8080`). Una etapa a mano
  para las líneas y las cabeceras, un contrato generado para decidir, y una
  regla: lo que se puede leer de dos maneras no pasa. Solo lectura en vivo (de
  seis métodos pasan dos). En deception, páginas señuelo, y **lo que manda
  quien cae en ellas queda entero en sotDB**, firmado en el mismo paquete.

Está en las secciones 3.16 a 3.18 de [ARCHITECTURE.md](ARCHITECTURE.md), y sus
límites, en la 6. Lo que quedó afuera **a propósito**: HTTP más grande que una
cápsula (292 bytes), TLS, y normalizar el destino, que sigue siendo defensa del
programa del slot. Lo que quedó afuera **porque no se hizo**: rotación o cupo
del registro en sotDB (se puede llenar), un gemelo de Shadow Twin para el slot
HTTP, CBMC sobre la etapa de HTTP y sobre sotTrace, una MAC por señuelo, y que
el verificador del paquete lleve memoria para avisar de un disco vuelto atrás.

**v1.4 · Programas de verdad.** Que lo que corre adentro de los slots se
parezca más a lo que alguien usaría, sin agrandar lo que hay que creer.

Lo que entró (v1.4.0):

- **La nanoVM como puesto desechable.** Más programas de Alpine sin modificar
  en el Linux del slot 1 (`nano`, `htop`, `lsof`, `ip`, `ss`), y `slot 1 reset`
  probado de punta a punta: el invitado vuelve de su imagen, sin nada de lo que
  se hizo, y el resto del sistema no se entera.
- **Z Server v2.** Tres repartos del mosaico, una división que se corre,
  promover una ventana, y cambiarle el tamaño con el teclado o arrastrando un
  borde. Todo lo decide `z_wm`, que sigue sin mapear un píxel.
- **Un servicio de Windows sobre dAVE.** `httpd.exe`, un micro-servicio HTTP
  PE32+ ARM64 con datos inicializados, reubicaciones, argumentos y entorno, en
  un slot nuevo (el 6), detrás del HTTP estricto de v1.3 y con gemelo de Shadow
  Twin. La superficie de dAVE pasó de 20 a 27 funciones, auditadas.
- **Más verificación acotada.** CBMC sobre la etapa de HTTP, su sesión y la
  lógica de sotTrace, que en v1.3 habían quedado afuera; y la escena de Z Server
  con 12 ventanas en vez de 6. Son 900 casos y 74 defectos plantados. Encontró un
  defecto chico en `trace_recent`, que se corrigió.

Está en las secciones 3.12, 3.14 y 3.15 de [ARCHITECTURE.md](ARCHITECTURE.md),
y sus límites, en la 6. Lo que quedó afuera **a propósito**: un tercer programa
con ventana en la nanoVM (se probó `wev` y no entra sin agrandar el puente);
aplicar los permisos de cada sección de un PE (el plano del sistema es
estático); y la biblioteca de C de Microsoft. Lo que quedó afuera **porque no
se hizo**: un gemelo para el slot HTTP de LucAs (el 5), minimizar y maximizar
ventanas, y que `sotsh` acepte otro pedido mientras espera la respuesta de un
slot.

**v1.5 · sotWeb.** Que lo que el operador ve y hace en su consola se pueda ver
y hacer desde un navegador, sin que el programa que atiende a la red tenga
autoridad sobre nada.

Lo que entró (v1.5.0):

- **El panel.** Una página (tres archivos dentro del ELF, cero CDN) servida por
  un PD nuevo, `sot_web`: el mapa de slots en vivo, los contadores de la
  frontera, el estado de Z Server, los registros de sotTrace con filtros, y un
  inspector de capacidades generado del SDF real.
- **Cinco acciones de un clic**, que no ejecuta el panel: atenuar un slot,
  cambiar el perfil, `slot N reset`, reiniciar `z_wm` y bajar el paquete
  forense. El panel manda un número; la orden la arma, la muestra y la anota
  `sotsh_orch`.
- **Cerrado hasta que el operador lo abre.** El token sale de `sotfs`, cambia
  en cada arranque y se ve solo en `sotsh` (`web token`). `web off` lo cierra.
- **Un puerto de gestión con cupo propio** en `net_stack`, y `zwm restart`
  también en `sotsh`.
- **Comprobado:** una invariante nueva en `check_sdf.py` (I24) con 16 defectos
  plantados; el parser con un millón de pedidos rotos y 23 defectos; la prueba
  por la red con 86 comprobaciones en las dos arquitecturas y 18 defectos más;
  y la página, en un Chrome sin cabeza, con 35.

Está en la sección 3.19 de [ARCHITECTURE.md](ARCHITECTURE.md); lo que cambia en
lo que hay que creer, en la 5; y sus límites, en la 6. Lo que quedó afuera **a
propósito**: TLS (sería meter una biblioteca de criptografía entera en el PD
que lee la red, o escribir una), usuarios y permisos, y cualquier acción que
no estuviera ya en la consola. Lo que quedó afuera **porque no se hizo**: una
interfaz de red de gestión separada de la de producción, límite de intentos,
probar la página en más de un navegador, y verificación acotada del parser del
panel.

**Lo que sigue después de 1.0**, sin fecha y en el orden en que más cambiaría lo que
se puede afirmar:

- una placa real, con la variante release del kernel;
- un ancla de hardware para el contador de evidencia (un TPM o parecido);
- una configuración del kernel con prueba, cuando la haya para MCS en AArch64;
- cargar también los contratos desde sotDB, firmados;
- que reiniciar la nanoVM con conexiones entrando sea confiable (P-09).

El problema de x7 en LucAs (P-01) sigue sin versión.

Fuera hasta nuevo aviso: el perfil deception completo (personas con estado,
red sintética). Lo que hay hoy de deception son tablas de señuelos sin estado
y, desde v1.2, la huella de red básica y la demora de los slots señuelo; desde
v1.3, una dirección por señuelo y páginas señuelo de HTTP.

## Principios de alcance (v0.2 en adelante)

Son el criterio con el que se revisa cada rama antes de integrarla. Una rama que
contradice uno de estos puntos no entra, o entra con el desvío aislado y escrito.

### 1. No subirse a la cinta de correr de las ABIs

LucAs es para servicios chicos y estáticos, donde importa que el slot sea
mínimo. La compatibilidad con software Linux sin modificar la da sotHyper, con
`wayland_bridge` para lo gráfico. No se planifica llevar LucAs a cientos de
llamadas al sistema.

Lo mismo vale para dAVE (v0.9), que es al Win32 de consola lo que LucAs a Linux:
20 funciones congeladas, para servicios hechos a su medida. Un programa de Windows
que pida más no es un motivo para que crezca.

En la práctica: si una pieza nueva necesita muchas llamadas que LucAs no tiene
(sockets Unix, `mmap` de archivos, hilos), se integra sobre sotHyper en lugar de
agrandar LucAs.

### 2. Cuidar lo que hay que poder verificar

`comic-rs` y `mercury_gate` están en el TCB de G1 y G2. No se le agrega
complejidad al lenguaje `comic` sin una razón que lo justifique frente a P-02
(verificar el reconocedor), y no se escriben más máquinas de estado de
protocolo a mano dentro de `gate.c`. Toda necesidad nueva de estado de sesión se
anota como insumo de P-13 (contratos con estado) en vez de resolverse ad hoc.

En v0.4 este principio decidió dos cosas. Los CRC de DNP3 no entraron al
lenguaje: van en una etapa aparte, chica, pura y declarada como escrita a
mano, porque un predicado de suma de control y largos calculados habrían
tocado los dos front-ends, los tres backends y la máquina virtual. Y un
protocolo nuevo entra al gate como un descriptor sin estado; si no se puede
escribir sin estado, no entra.

### 3. Pensar en salir de QEMU

El destino es hardware real y `rv64gc`, donde la verificación de MCS está más
cerca (P-08). Por eso:

- Lo específico de una máquina (direcciones físicas, offsets de virtio,
  detalles del GICv2 o del PLIC) vive en `system/` y `drivers/`. Fuera de ahí
  se rechaza o se aísla detrás de una constante de `layout.h`. Desde v0.5 hay
  dos máquinas y esto se puede comprobar: cada una tiene su directorio en
  `system/board/`, y ni el `Makefile` ni las pruebas nombran una.
- Lo específico de una arquitectura que no se puede sacar de donde está (los
  registros y la instrucción de una llamada al sistema, en LucAs y en sus
  invitados) va en un archivo por arquitectura con una interfaz común chica,
  no en `#ifdef` repartidos.
- Todo lo que toca DMA queda aislado y documentado. Hoy no hay IOMMU: un driver
  le da direcciones físicas al dispositivo y nada lo acota. En una placa con
  IOMMU/SMMU eso cambia, y el código tiene que estar en un lugar donde se pueda
  cambiar.

### 4. Auditar el TCB y el SDF en cada integración

Cada rama que agrega PDs, regiones o canales dice cómo queda el TCB en
`ARCHITECTURE.md` y lo prueba en `tests/check_sdf.py`. En particular:

- **sotHyper con Split-TCP.** El lwIP interno del VMM queda dentro del slot: si
  se compromete, no puede saltearse `mercury_gate` ni hablar con
  `virtio_net_drv` o `net_stack`. Tiene que ser una invariante comprobada, no
  una frase.
- **Puntero y `wayland_bridge`.** Lo que se agregue a `sot/input.h` y `sot/wl.h`
  mantiene un solo escritor por región (I8). Ningún cliente amplía el TCB de
  G1/G2 ni puede falsificar un marco de confianza (G3).
- **Varios slots.** Un slot nuevo no comparte nada con los que ya hay: todo
  camino entre dos slots pasa por `mercury_gate`, `sotsh_orch` o el compositor
  (I10), y la fila que se le agrega al gate coincide con el SDF (I14). Si se
  lo audita, su gemelo solo habla con `mercury_shadow` (I19).
- **Persistencia.** El disco es de `sotfs` y de nadie más (I15), y `sotfs`
  habla con el driver, con `mercury_gate` y con `sotsh_orch` (I16). Quien
  quiera persistir algo nuevo lo hace llegar por uno de esos caminos, no con
  un canal propio: así se resolvió el `.mrepro` de Shadow Twin, que persiste
  el gate. Y un reloj nuevo no puede ser `timer_driver` (I18). Desde v0.6
  `sotfs` aloja a sotDB y espera al disco mirando la cola: se lo planifica por
  debajo del driver de bloques, del gate y de la red, con presupuesto menor
  que su período (I20). Quien le agregue trabajo a `sotfs` lo hace sin romper
  eso.

### 5. Servir a dos comunidades

- **Honestidad sobre los límites**, al nivel de `ARCHITECTURE.md` §6: nada de
  humo sobre verificación formal ni sobre la seguridad del DMA.
- **Infraestructura reutilizable hacia upstream.** Los drivers y arreglos que le
  sirven a la comunidad de seL4 (`drivers/virtio_input/`, lo que surja sobre
  sDDF) se mantienen limpios, sin dependencias del resto de sotOs, y bajo
  BSD-2-Clause para poder proponerlos.

## Cómo se trabaja en paralelo

1. Un carril por directorio y por rama; los contratos compartidos no se tocan
   dentro de un carril.
2. Los PDs nuevos se prueban primero en un perfil SDF propio (un archivo
   aparte en `system/`, como `clementina_nanovm.system`) y recién después
   entran a `system/clementina.system`.
3. Nada entra a `main` sin `make test` en verde: invariantes del SDF, pruebas
   de host, `tests/langsec.sh` y el corte vertical en QEMU.

## sotDB: cómo era el plan, y qué se hizo

Un almacén clave-valor transaccional con la filosofía del resto del sistema:
núcleo mínimo y auditable (B-Tree copy-on-write, superbloque dual, punteros
Merkle), que no sabe de SQL ni de red. Avanzó en paralelo a v0.4 y v0.5 sin
tocar el sistema que arranca, y **complementa a la bitácora de sotFS, no la
reemplaza**: la bitácora sigue guardando los eventos; sotDB es para registros
que hay que buscar por clave, modificar de forma atómica y poder volver atrás.

Eran tres fases. La primera está hecha tal cual; la segunda se hizo en v0.6
**de otra forma que la planeada**, y lo que sigue dice cuál era el plan y en
qué se apartó; la tercera sigue pendiente. Los números de invariantes que cita
esta sección (I14, I15, I16) se revisaron contra `tests/check_sdf.py` al
integrar v0.6 y siguen siendo esos.

**Fase 1 · el motor, en el host.** Hecha en `core/sotdb/` (rama
`sotdb-fase1`): una biblioteca Rust `no_std` sin `unsafe`, sin `alloc` y sin
dependencias, que habla con el disco por tres primitivas (`read_page`,
`write_page`, `barrier`). Probada contra un disco hostil simulado, un modelo
de referencia, corrupción de cada página, fuzzing y defectos plantados. Nada
de eso es verificación formal. El detalle, los límites y lo que no se probó
están en [core/sotdb/README.md](../core/sotdb/README.md). Su batería corre en
`make test` desde v0.6.

**Fase 2, como se hizo (v0.6).** sotDB no es un PD: es una biblioteca dentro
de `sotfs`. De las tres salidas que el plan de abajo dejaba abiertas para "el
disco" se tomó una cuarta: `sotfs` sigue siendo el único cliente del driver y
reparte el dispositivo en dos zonas fijas. Así I15 e I16 quedan como estaban
y no aparecen PDs, canales ni regiones nuevas. Se mantiene lo que el plan
pedía: nunca en el camino caliente (el gate escribe en su anillo y no espera a
nadie) y `sotfs` no entra al TCB de G1 a G5. Lo que el plan dejaba sin
resolver sobre `barrier` se resolvió diciendo la verdad: no hay un vaciado
comprobado hasta el medio, y la durabilidad es la de la relectura
([core/sotfs/README.md](../core/sotfs/README.md)). Los eventos del gate no
pasaron a sotDB; los `.mrepro` y los blobs, sí. No hubo perfil SDF propio
porque el SDF no cambió.

**Fase 2, como estaba planeada (no se hizo así).** Sobre seL4 no hay que
reinventar aislamiento: `sotdb` sería un PD de Microkit con su propio espacio
de direcciones, conectado solo por regiones compartidas y canales. El primer
uso es guardar, indexados por clave, los eventos de `mercury_gate` y la
evidencia de Shadow Twin, que hoy van a la bitácora de sotFS y solo se pueden
leer en orden.

- **Nunca en el camino caliente.** El gate sigue escribiendo en un anillo de
  un solo escritor y avisando con una notificación; `sotdb` drena por lotes
  cuando puede. Si `sotdb` se atrasa, se cuelga o no está, el anillo se llena
  y es el gate quien descarta y cuenta, igual que hoy con sotFS. Ningún PD de
  G1 o G2 hace una llamada protegida a `sotdb` ni espera su respuesta, y
  `sotdb` no entra al TCB de G1 a G5.
- **Perfil SDF propio primero** (`system/` aparte, como se hizo con la
  nanoVM), con sus invariantes en `tests/check_sdf.py`, antes de entrar a
  `clementina.system`.
- **Problema abierto, sin resolver: el disco.** Hoy `sotfs` es el único
  cliente de `virtio_blk_drv` y eso es una invariante comprobada (I15, I16).
  Para que `sotdb` tenga dónde escribir hay, por lo menos, tres caminos: una
  partición propia con su propio cliente de bloques (dos clientes del driver,
  y hay que ver qué da sDDF para repartir un disco); un segundo disco
  virtio-blk con su driver; o montarse sobre sotFS, que hoy es de solo agregar
  y no ofrece sobrescribir un bloque, que es justo lo que el superbloque dual
  necesita. Cada uno cambia I15 e I16 de forma distinta. Tampoco está resuelto
  qué significa `barrier` en ese camino: sotFS hoy no le pide al dispositivo
  que vacíe cachés, y sotDB depende de eso.
- El borde con Microkit (el cliente de bloques, el drenado del anillo, el
  `status`) es código nuevo fuera del núcleo, y es donde va a hacer falta
  decidir C o Rust para el PD.

**Fase 3 · estado y linaje de `orch` (pendiente).** Recién cuando la fase 2
haya aguantado fallos reales: políticas, perfiles y tabla de slots del orquestador
en sotDB, con vuelta atrás por generación (cada commit es una raíz; volver a
una configuración anterior es volver a apuntar a ella) y la raíz Merkle como
identidad de una configuración.

- **La autorización la da seL4, no sotDB.** Cada cliente llega por su propio
  canal, y la identidad del canal no se puede falsificar (por debajo es el
  badge del endpoint). `sotdb` traduce canal a prefijo de claves y permisos
  con una tabla fija, como la tabla de slots del gate: por ejemplo, `orch`
  lee y escribe bajo `policy/`, el drenado del gate solo agrega bajo `ev/`.
  Lo que sotDB tiene que demostrar por su cuenta se achica a dos cosas: que
  esa traducción nunca cruza de un cliente a otro, y que el motor no corrompe
  lo guardado ante cortes. La tabla tiene que coincidir con el SDF y
  comprobarse como I14.
- Para pedidos puntuales alcanza una llamada protegida más una página
  compartida por cliente para lo que no entra en los registros del mensaje.
- Es insumo de P-11 (cargar desde disco lo que hoy está embebido) y, si la
  raíz se firma, de "autenticar lo persistido".

**Lo que no está en el plan.** Parser o lenguaje de consultas, replicación,
escritores concurrentes. Y, solo como posibilidad lejana: si alguna vez
existiera una personalidad de Windows más grande que dAVE (que no tiene Registro, y
por el principio 1 no se planifica), su Registro es un árbol clave-valor transaccional por sesión y
este motor sería el lugar natural para respaldarlo, con un prefijo por sesión.
