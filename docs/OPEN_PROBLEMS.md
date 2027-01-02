# Problemas abiertos

Problemas acotados, pensados para un trabajo práctico, una tesis de licenciatura
o un proyecto de materia (Sistemas Operativos, Ingeniería de Software, Lógica y
Computabilidad, Seguridad, del DC-FCEN-UBA). Cada uno dice por dónde empezar a
leer, qué habría que entregar y cómo se sabría que está hecho.

P-04 está cerrado y P-05 lo está en su parte principal (v0.1.1); P-09 y P-10
tienen su primera respuesta completa desde v0.2; P-06 y P-11 tienen una
primera parte hecha desde v0.3. Los seis quedan en la lista con lo que falta.
v0.4 (el segundo protocolo, DNP3) no cerró ninguno, pero les dio casos
concretos a P-02, P-06 y P-13. v0.5 hizo P-08 sobre QEMU (queda el hardware
real y sotHyper) y le cambió la forma a P-01. v0.6 le dio a P-11 un almacén
transaccional con hashes (sotDB dentro de `sotfs`) y dejó más precisas las
tres cosas que le faltan. v0.7 le puso verificación acotada a una parte de P-02 y
P-04; v0.8 hizo la parte acotada de P-13; v0.9 puso dos programas de Linux de
verdad en P-10 y resolvió la mitad de P-11 (cargar un programa firmado, y sacar
evidencia firmada). El resto no está resuelto. Los que tienen un
`TODO(clementina)` en el código lo referencian. El orden en que se piensan
encarar está en [ROADMAP.md](ROADMAP.md).

| # | Problema | Área | Tamaño |
|---|---|---|---|
| P-01 | Syscalls de Linux que seL4 interpreta como propias | SO | tesis |
| P-02 | Verificar el reconocedor generado, no probarlo | Métodos formales | tesis |
| P-03 | LucAs: de un proceso a un sistema | SO | varios TPs |
| P-04 | ~~Anillos con índices de un solo escritor~~ **cerrado en v0.1.1**; queda modelarlos | SO / concurrencia | TP |
| P-05 | ~~Cápsulas con firma y claves por slot~~ **hecho en v0.1.1**; quedan rotación y custodia, también de las dos claves de v0.9 (la que firma la evidencia y la que firma las imágenes) | Seguridad | TP |
| P-06 | Shadow Twin: ~~timeouts~~ y `.mrepro` persistidos **hechos en v0.3**; quedan minimización, proyección completa y comparar respuestas | Testing | tesis |
| P-07 | Driver virtio-gpu de sDDF al transporte nuevo; driver virtio-input upstream (teclado y puntero **hechos en v0.2**) | SO | TP |
| P-08 | Clementina en RISC-V: **hecho en v0.5 sobre QEMU `virt`**, sin el slot 1; quedan una placa real, sotHyper y una configuración del kernel que herede la prueba | SO | TP largo |
| P-09 | sotHyper detrás de Mercury: **integrado al escritorio en v0.2** como slot 1; quedan reloj, egreso gobernado, gemelo y endurecer la emulación | Virtualización | tesis |
| P-10 | `wayland_bridge`: **hecho en v0.2 sobre sotHyper**, y desde v0.9 con dos programas de Linux sin modificar (`havoc` y `swayimg`), hasta tres a la vez; falta lo que pide un toolkit (GTK/SDL) y un transporte de píxeles que rinda | Gráficos | TP largo |
| P-11 | sotFS como PD: **una bitácora con WAL y CRC64 sobre virtio-blk desde v0.3, y sotDB (transaccional, con hashes) para los artefactos desde v0.6**; desde v0.9 carga programas firmados de los slots 3 y 4 y saca evidencia firmada y numerada; quedan un ancla fuera del disco, cargar el resto, recuperar espacio y el grafo | SO / FS | tesis |
| P-12 | Probar las invariantes del SDF en vez de chequearlas | Métodos formales | TP |
| P-13 | Contratos con estado: **v0.8 hizo la parte acotada** (una máquina de sesión por conexión, como tabla); quedan el reensamblado, el tiempo y lo que puede iniciar el slot | Lenguajes | tesis |

---

## P-01 · Syscalls de Linux que seL4 interpreta como propias

**El problema.** LucAs atrapa las llamadas de un binario Linux porque seL4 no
reconoce el número: Linux lo pone en x8 y seL4 lo busca en x7. Pero x7 es un
registro cualquiera para el código Linux. Si en el momento del `svc` contiene
un valor que coincide con una llamada de seL4, el kernel la ejecuta y LucAs
nunca se entera. sotOs lo resolvía con un parche al kernel
(`seL4_TCBFlag_linuxABI`); Clementina no parchea.

**Qué se sabe.** El hijo solo tiene las capacidades mínimas de un PD de
Microkit, así que el daño es a sí mismo. La emulación deja de ser fiel.

**En RISC-V el problema es otro (v0.5).** Ahí Linux y seL4 leen el número del
mismo registro, a7, y los de seL4 son todos negativos (`sel4/syscall.h` del
SDK) mientras que los de Linux no lo son: una llamada de Linux nunca coincide
con una de seL4 y la colisión accidental no existe. Lo que queda, en las dos
arquitecturas, es la deliberada: un invitado puede poner a propósito un número
de seL4 y hacer esa llamada con sus capacidades mínimas. Caracterizar eso
(qué puede lograr un sotBox con las capacidades que Microkit le da a un PD
hijo, y si alguna llamada de depuración del kernel debug le sirve de algo) es
una parte del problema que no depende de la casualidad y que v0.5 dejó a la
vista. Está descripto en `execution/lucas/arch/riscv64/guest_cpu.h`.

**Qué hay que hacer.** Caracterizar el problema (qué valores de x7, con qué
frecuencia aparecen en binarios reales compilados con GCC y Clang) y evaluar
salidas que no toquen el kernel: reescritura binaria de los `svc`, un vCPU por
proceso (`svc` desde EL1 invitado), o proponer upstream un mecanismo general.

**Empezar por.** `execution/lucas/lucas.c` (`fault()`),
`execution/lucas/arch/` (una arquitectura por directorio), el manual de seL4
(faltas) y, para el parche original, tag `archive/pre-clementina`: `docs/hardening.md`.

**Hecho cuando.** Hay una medición sobre un corpus de binarios y un prototipo de
al menos una salida, con su costo.

## P-02 · Verificar el reconocedor generado

**El problema.** La frontera depende de que el C que emite `comic-rs` reconozca
exactamente el lenguaje de la gramática. Hoy eso se sostiene con pruebas
diferenciales entre backends del mismo autor.

**Qué hay que hacer.** Elegir un camino y recorrerlo para el contrato de
Modbus: (a) una semántica formal de comic y una prueba de que el backend la
preserva; (b) validación por traducción, contrato por contrato; (c) generar a
un lenguaje con extracción verificada. Comparar con EverParse y Vest.

**Empezar por.** `mercury/langsec/spec/COMIC-v0.md` y
`mercury/langsec/comic-rs/src/emit_c.rs`.

**Hecho cuando.** Hay una prueba mecanizada, para al menos un contrato, de que
el reconocedor acepta una entrada si y solo si la especificación la acepta.

**Lo que hay desde v0.7.** CBMC comprueba, para el contrato de las cápsulas
(`mcp1_envelope`), que el reconocedor generado no lee fuera de su entrada y que
lo que `capsule_open.c` hace con su cinta es correcto (`tests/cbmc/`). Es
seguridad de memoria y uso, no equivalencia con la gramática. El arnés sirve de
punto de partida para los demás contratos.

**Lo que agregó v0.4: validación que no está en el contrato.** DNP3 mostró
tres cosas que `comic` no puede decir, y hoy cada una está resuelta fuera del
lenguaje:

- *"Estos dos bytes son el CRC-16 de los N anteriores."* Lo comprueba
  `mercury/dnp3/dnp3_link.c`, a mano.
- *Un largo que es una cuenta sobre otro campo* (`LEN - 8`), o *"todo lo que
  queda"*. La etapa de enlace antepone un byte con ese largo y el contrato lo
  cruza con `LEN` y con el tamaño real. Funciona, pero el contrato ya no
  describe la trama del cable sino un registro derivado de ella.
- *Una lista de elementos hasta el final del mensaje* (los encabezados de
  objeto de DNP3). No se resolvió: los objetos son bytes opacos.

Son tres extensiones candidatas del lenguaje, cada una con su costo en lo que
hay que verificar. El trabajo es decidir cuáles entran (¿un predicado de suma
de control con el algoritmo como parámetro?, ¿largos como expresiones?,
¿repetición hasta fin de entrada con cota?) y con qué semántica, o demostrar
que la etapa escrita a mano y el contrato componen bien: que el registro que
juzga el reconocedor y la trama que recibe el slot dicen lo mismo. Hoy eso lo
sostiene una prueba de host contra un modelo en Python
(`tests/host/dnp3_link_test.c`, `tests/dnp3_vectors.py`).

## P-03 · LucAs: de un proceso a un sistema

LucAs atiende 17 llamadas para un proceso de un hilo
(`tests/check_lucas_syscalls.py` lee la tabla del binario y falla si cambia).
La hoja de versiones acota este problema: LucAs es para servicios chicos y no
se lo lleva a cientos de llamadas; lo pesado va a sotHyper. Quien agregue una
llamada cambia esa tabla y esa prueba a sabiendas. Dentro de ese límite, cada
ítem es un TP:

- `mmap`/`munmap` anónimo y `mprotect` sobre la región del invitado. El slot
  gráfico de v0.2 tuvo una versión mínima (`guest_shm.c`, en el historial de
  git); se borró con él.
- Hilos (`clone`, `futex`, TLS vía `tpidr_el0`).
- Señales.
- ELF estático-PIE y enlazado dinámico (el LucAs de sotOs los tenía).
- `stdin` desde la ventana del slot.
- Un timer en el slot para honrar los timeouts de `select`.
- Correr BusyBox estático.

**Empezar por.** `execution/lucas/lucas.c` (`dispatch()`) y, como referencia de
alcance, tag `archive/pre-clementina`: `src/lucas/` (x86_64, ~250 llamadas).

## P-04 · Anillos de un solo escritor (cerrado en v0.1.1)

**Hecho.** Cada anillo de `sot/ring.h` son dos regiones: la del productor
(índice de escritura y datos) y una página del consumidor (índice de lectura).
Ninguna región de un contrato sot está mapeada con escritura en dos PDs:
`tests/check_sdf.py` lo exige (invariante I8, con un defecto plantado) y
`tests/host/ring_test.c` corre cada extremo con sus permisos reales.

**Lo que queda, como TP.** Modelar el anillo bajo memoria débil, como hizo sDDF
con GenMC para sus colas serie, y probar que con `acquire`/`release` el
consumidor nunca lee datos sin publicar. Hoy eso se sostiene con pruebas.

## P-05 · Cápsulas firmadas (hecho en v0.1.1; quedan rotación y custodia)

**Hecho.** Firma Ed25519 sobre el encabezado completo de cada cápsula, una clave
por enlace, la semilla solo en el emisor, aprovisionamiento en el build con
`tools/mkkeys.c`.

**Lo que queda.**

- **Rotación en ejecución.** Cambiar una clave hoy es reconstruir la imagen.
- **Custodia.** La semilla está en claro en la imagen de arranque y en la
  memoria del emisor. ¿Arranque medido? ¿Un PD de claves que firme por los demás?
- **Qué atestigua una cápsula fuera del sistema** (guardada como evidencia):
  hace falta una identidad de la instalación, no solo del enlace.
- **Auditar la implementación**: es propia, compacta y probada contra el RFC
  8032, pero nadie la revisó contra canales laterales.

**Empezar por.** `mercury/capsules/capsule.h` y `tools/mkkeys.c`.

## P-06 · Shadow Twin completo (watchdog y `.mrepro` hechos en v0.3)

**Hecho en v0.3.**

- **Timeouts.** Cada muestra tiene un plazo; un gemelo que no la cierra se
  cuenta, se anuncia (`TIMEOUT`) y se reinicia, sin que el slot real se entere.
  El tiempo no sale del timer de sDDF (lo comparte `net_stack`, del lado no
  confiable) sino de `shadow_tick`, un PD cuyo período de planificación de MCS
  hace de reloj (`mercury/shadow_twin/tick.c`). Es una cuenta de períodos, no un
  reloj. Se prueba con un cuelgue provocado (`shadow inject stall`).
- **`.mrepro` persistidos.** Por cada hallazgo, el gate persiste en sotFS la
  entrada cruda, el veredicto del contrato, el veredicto y la respuesta del
  gemelo, el slot, la secuencia y el hash del contrato. `fs mrepro` los lee.

**Lo que queda.**

- **Un cuelgue de verdad.** No se conoce un mensaje que cuelgue a libmodbus:
  el watchdog se prueba reteniéndole al gemelo el fin de flujo. Un gemelo
  instrumentado, o un legado distinto, permitiría probarlo sin gancho. Y si lo
  que deja de contestar es `twin_slot_0` (el servidor de ABI, que es nuestro),
  hoy solo se reintenta: nadie lo reemplaza.
- **Un reloj mejor.** `shadow_tick` depende de la reposición de presupuesto de
  MCS y puede atrasarse bajo carga. ¿Faltas de timeout de MCS? ¿Un segundo
  temporizador de hardware, que en esta placa no hay?
- **Minimización.** El oráculo de MercuriOS reducía cada hallazgo antes de
  emitir el `.mrepro`. Acá se guarda la entrada tal cual. Portarlo desde el
  oráculo de MercuriOS v0.5 (`kernel/user/oracle05.rs` en ese proyecto, externo
  a este repositorio).
- **Reproducir desde el artefacto.** Hay con qué (entrada, contrato,
  veredictos) pero no hay una herramienta que tome un `.mrepro` del disco y lo
  vuelva a correr contra el contrato y el legado.
- **Hallazgos que no sean Tipo I.** Con libmodbus solo aparece el Tipo I
  (Protocol ID distinto de cero). Con opendnp3, desde v0.4, hay dos Tipo I
  (un `READ` sin encabezados de objeto; una trama con FCB en 1 y FCV en 0) y
  un Tipo II real (`COLD_RESTART`, que el contrato admite y ese legado
  contesta que no soporta). Tipo III, Tipo IV y un vencimiento real siguen
  sin un caso: esos caminos se prueban en el host.
- **Buscar en vez de probar a mano.** Los diferenciales de DNP3 salieron de
  mandarle al legado, uno por uno, una lista de tramas mal formadas pero
  plausibles escrita por una persona. El contrato ya sabe generar entradas
  (el corpus de `mercury/langsec/tests/mkcorpus.py`): falta el lazo que las
  mande al gemelo, clasifique y minimice. Hay que cuidar una cosa: lo que ese
  lazo encuentre puede ser más que una diferencia de conformidad, y entonces
  no va al árbol sino, primero, a quien mantiene ese código.
- **Auditar secuencias.** El gemelo de DNP3 se reinicia en cada muestra,
  porque una estación guarda estado entre pedidos y una muestra repetida daba
  un hallazgo falso. Así cada trama se juzga sola, y no se puede auditar un
  `SELECT` seguido de su `OPERATE`. Para eso el gemelo tendría que recibir la
  misma secuencia que el slot real, que es otra vez P-13.
- **Proyección.** Hoy los campos que leyó el legado se infieren de su
  respuesta, y la dirección de una lectura no se ve. En DNP3 se compara
  todavía menos: solo la secuencia de aplicación, que es lo único que una
  respuesta repite siempre (`mercury/shadow_twin/audit_dnp3.c`). Opciones: un gemelo
  instrumentado, o comparar el estado del mapa después de cada pedido.
- **Respuestas.** Comparar la respuesta del slot real con la del gemelo.
- **Evidencia de tramas largas.** Un `.mrepro` guarda hasta 260 bytes de
  entrada y 260 de respuesta (`sot/evidence.h`). Una trama DNP3 puede medir
  292: de una más larga no queda artefacto. Subir esas cotas es cambiar un
  contrato congelado y el tamaño de registro de sotFS.

## P-07 · Drivers hacia upstream

- El driver virtio-gpu de sDDF incluye una cabecera que el propio sDDF borró
  (commit `ff465ea2`); no compila ni en 0.7.0 ni en `main` al 2026-12-09.
  Clementina recupera la cabecera del historial en el build. Portar el driver a
  `sddf/virtio/transport` y proponerlo. De paso: el driver indexa una tabla con
  el id de pedido del cliente sin acotarlo.
- `drivers/virtio_input/` sigue el patrón de sDDF. **Hecho en v0.2:** un PD
  atiende teclado y tableta (`virtio-tablet`, posición absoluta) sobre un
  anillo, y lee de la configuración del dispositivo su nombre y el rango de
  sus ejes. **Falta:** mouse relativo (`virtio-mouse`: el compositor solo
  entiende posición absoluta), la statusq (LEDs), multitouch, y proponer una
  clase "input" upstream.
- El compositor repinta por rectángulos, pero su backend junta todo el daño en
  una sola caja antes de pedirle al driver la transferencia: dos repintados
  lejanos entre sí transfieren todo lo que hay en el medio.

## P-08 · Clementina en RISC-V (hecho en v0.5 sobre QEMU; quedan el hardware y sotHyper)

La pregunta era si el corte vertical se podía llevar a `rv64gc`, la
arquitectura donde la verificación de MCS está más avanzada y donde nació
MercuriOS, sin que el sistema se enterara.

**Lo que hay (v0.5).** `make ARCH=riscv64` construye el mismo árbol para
`qemu_virt_riscv64`, y la misma batería de pruebas corre sobre QEMU `virt`
RISC-V: arranque, red (driver virtio-net de sDDF y lwIP), Mercury con sus dos
contratos y sus cápsulas, los dos slots LucAs con sus invitados `riscv64`
dentro de las mismas 17 llamadas, Shadow Twin con sus dos gemelos y su
watchdog, sotFS con persistencia entre arranques, el escritorio (virtio-gpu,
teclado, puntero) y `sotsh`. Qué depende de la arquitectura y dónde quedó
está en [ARCHITECTURE.md](ARCHITECTURE.md), sección 9: una tabla de siete
filas. `mercury/`, `core/orch/`, `userland/` y los contratos no cambiaron.

Lo que se confirmó de lo que este problema anticipaba: los PDs nativos y
Mercury no dependían de la arquitectura (se compilaron sin tocarlos); LucAs
sí, en los registros y en la instrucción, y nada más (los números de las
llamadas son los mismos); P-01 cambia de forma; y `cxx_support.cpp` no hizo
falta tocarlo, porque la ABI de C++ que nombra es la misma en las dos.

**Lo que falta.**

- **sotHyper.** No existe en RISC-V: libvmm 0.2.0 no tiene esa arquitectura y
  el kernel del SDK para la placa no trae la extensión H. El sistema se arma
  sin el slot 1 y con él faltan el cliente Wayland real y lo que se prueba a
  través de sus ventanas. Cuando upstream lo soporte, lo que hay que hacer es
  agregar el slot al SDF de RISC-V y ver qué de `execution/sothyper/` supone
  un GIC (`TODO(clementina)` en `system/board/qemu_virt_riscv64/board.mk`).
- **Una placa de verdad.** Todo se probó en QEMU. Una placa cambia el reloj
  (el RTC goldfish es de QEMU), los dispositivos (no habrá virtio-mmio) y el
  DMA. De las placas RISC-V del SDK, cuál elegir depende del punto siguiente.
- **Una configuración que herede algo.** El kernel de esta placa no hereda la
  prueba de seL4 por cuatro razones (plataforma, coma flotante, MCS, debug:
  [ARCHITECTURE.md](ARCHITECTURE.md), sección 6). Averiguar si alguna placa
  RISC-V del SDK de Microkit se puede construir en una configuración
  verificada, o qué le falta, es trabajo que v0.5 no hizo y que dejó anotado
  como "no se pudo confirmar".
- **El driver de GPU.** En una máquina con un transporte por página el driver
  de sDDF necesita que le fijen la dirección de sus registros desde afuera
  (`drivers/virtio_gpu_regs/`). Se va con P-07 (portarlo al transporte nuevo).
- **Mediciones de verdad.** Las de la sección 9 de la arquitectura son de una
  emulación; no hay ninguna comparación entre arquitecturas que valga fuera
  de QEMU.

**Empezar por.** `system/board/` (una placa por directorio), el `Makefile`
(no nombra ninguna arquitectura: buscar `ARCH`), `tests/board.py` y
`tests/check_sdf.py` (R1, R2 y B1 a B3).

**Hecho cuando.** El corte vertical arranca en una placa RISC-V real, y está
escrito qué de la prueba de seL4 hereda ese kernel y qué no.

## P-09 · sotHyper detrás de Mercury (integrado al escritorio en v0.2)

La pregunta: Mercury valida mensajes de aplicación y una NIC virtual transporta
tramas Ethernet; ¿dónde se termina TCP para un invitado que trae su propia pila?

**Hecho.** Una respuesta: *Split-TCP dentro del VMM*. La NIC virtio del
invitado no llega a ninguna red: su otro extremo es una pila TCP local a
`sothyper_vmm_0`, que abre hacia el invitado una conexión por cada conexión que
Mercury aceptó y solo escribe en ella el contenido de cápsulas MCP1
verificadas. Consola por virtio-console hacia `sotsh`, control por `sot/ctl.h`,
sin UART ni dispositivos físicos en la VM.

Desde v0.2.0 ese slot vive en `system/clementina.system`, al lado del slot
LucAs: `mercury_gate` gobierna una tabla de slots y le enruta su propio puerto,
con su propia clave de firma, su secuencia y su atenuación. La topología la
comprueba `tests/check_sdf.py` (I1 a I14 en el escritorio, N1 a N8 en el perfil
sin pantalla), la separación dentro del gate `tests/host/gate_test.c`, y el
camino completo `tests/smoke_qemu.py` y `tests/smoke_nanovm_mercury.py`.

**Lo que queda.**

- **Un reloj para el slot** que no sea un PD compartido con el lado no
  confiable. Hoy los temporizadores de la pila local avanzan solo cuando el VMM
  corre.
- **Varios puertos y contratos por slot**, y **conexiones que nacen en el
  invitado** (egreso gobernado). Hoy cada slot tiene un puerto, hay un solo
  contrato para todos y solo tráfico entrante. Un contrato distinto por slot es
  una columna más en la tabla del gate; sesiones y estado son P-13.
- **Endurecer la emulación**: la emulación de dispositivos procesa datos del
  invitado y no está auditada; hoy se asume que el VMM es comprometible y el
  diseño no depende de él. ¿Validar antes de libvmm, o un VMM mínimo propio
  para este uso?
- **Reinicio completo** (estado del GIC virtual) y **varios vCPU**. Desde
  v0.3 hay una prueba de reinicios seguidos, que pasa si nadie abre conexiones
  mientras el invitado arranca; con conexiones entrando, el invitado nuevo
  puede quedar sin recibir tramas y la causa no está establecida
  (`execution/sothyper/README.md`, con cómo verlo en `slot 1 status`).
- **Shadow Twin para una nanoVM**: ¿qué es un gemelo desechable de un kernel?
  Hoy el slot 1 no se audita.
- ~~**Una tabla de conexiones por slot.**~~ Hecho en v0.3: cada slot tiene su
  cupo en `net_stack` y en el gate. Lo que los puertos siguen compartiendo
  (CPU de `net_stack`, fondos de lwIP, el anillo hacia el gate) no está aislado
  ni medido.
- **Medir**: no hay ninguna cifra de rendimiento.

**Empezar por.** `execution/sothyper/README.md` (diseño y límites) y
`mercury/gate/gate.c` (la tabla de slots).

## P-10 · `wayland_bridge`

El compositor habla el formato de cable de Wayland sobre anillos.

**Hecho en v0.2.** `userland/wayland_bridge/bridge.c` traduce un socket Wayland
a esos anillos (descriptor del pool, copia de píxeles en cada `commit`, mapa de
teclado xkb con descriptor). Corre en el VMM de sotHyper: dentro del invitado,
un proxy (`wl_proxy`) ofrece el socket Wayland estándar y reenvía bytes,
identificadores de descriptor y los bloques de píxeles que cambian, en tramas,
por una segunda consola virtio; `wl_tunnel.c` las valida y mantiene un espejo
de cada pool. Un cliente Wayland de socket (`wl_demo`, proceso Linux aarch64)
abre dos ventanas desde adentro de la nanoVM, con puntero y teclado, mientras
el mismo invitado atiende Modbus detrás de Mercury. La libwayland-client real
del host pasa por el puente hasta el pool (en el host, no por el túnel).

El puente se validó primero sobre un slot gráfico de LucAs, que se retiró al
cerrar v0.2.

**Hecho en v0.9.** Tres clientes por nanoVM, cada uno con su túnel, y dos
programas de Alpine sin modificar: la terminal `havoc` y el visor `swayimg`
(`tests/desktop_apps_qemu.py`). El primero que se conectó encontró un defecto
nuestro: el compositor no respetaba la versión del protocolo que pedía el cliente.

**Falta** para la meta original (una aplicación GTK o SDL sin modificar dentro
de un slot), en el orden de `userland/wayland_bridge/README.md`: las interfaces
que un toolkit exige y el compositor no tiene (`wl_output`, `wl_subcompositor`,
popups, `wl_data_device_manager`); un rootfs del invitado con esas bibliotecas;
mensajes de 4096 bytes; y un transporte de píxeles que rinda (hoy cruzan una
consola virtio y se copian cuatro veces: una ventana de memoria compartida
entre el proxy y el VMM, o dmabuf). Nada de eso se midió.

## P-11 · sotFS como PD (una bitácora sobre virtio-blk desde v0.3; sotDB adentro desde v0.6)

**Hecho en v0.3.** Un PD `sotfs` detrás del driver `virtio_blk` de sDDF, con
un formato mínimo: superbloque y una bitácora de solo agregar, con registros
tipados, CRC64 encadenado y escritura verificada por relectura
(`core/sotfs/sotfs.h`). Persiste dos de las tres cosas que antes eran RAM o
constantes de build: la bitácora de Mercury y los hallazgos de Shadow Twin
(`.mrepro`). Tiene además un almacén de blobs por nombre con SHA-256. El mismo
código corre en el host contra un archivo, con cortes y daños provocados.

Del sotFS del sotOs anterior se tomó la idea (WAL con secuencia y CRC64), no
el código: aquel era un grafo de inodos tipado con reescrituras todo-o-nada,
cuyo núcleo dependía del dispositivo de bloques.

**Hecho en v0.6.** El disco se reparte en dos zonas y la segunda es de sotDB
(`core/sotdb/`): un B-Tree copy-on-write con SHA-256 por página y superbloque
dual, en Rust sin `unsafe`, enlazado en `sotfs` por una frontera con C de ocho
bloques `unsafe`. Los `.mrepro` y los blobs (con su manifiesto, troceados)
viven ahí; los eventos siguen en la bitácora. `fs snapshot` y `fs verify`. El
"encadenar con un hash criptográfico" de abajo está hecho para esos
artefactos; el "anclar en otro lado", no.

**Lo que queda.**

**Hecho en v0.9.** Las dos preguntas del primer punto de abajo se contestaron así:
sin región nueva (la imagen viaja por los canales de control de `sotsh_orch`) y el
hash bueno es el que está firmado (`sot/image.h`). Vale para los slots 3 y 4, con
imágenes de hasta 64 KiB que se escriben con la máquina apagada. Y `fs export`
saca un `.mrepro` con la raíz de sotDB y un contador, firmado, con lo que alguien
de afuera puede notar un disco vuelto atrás.

- **Cargar desde el disco.** La tercera cosa: la imagen del invitado de cada
  slot (y los contratos) siguen embebidos en el build. Desde v0.6 el almacén
  guarda blobs de hasta 64 KiB con manifiesto (longitud y SHA-256); falta el
  camino desde ahí hasta el cargador de un slot, que hoy no existe (¿una
  región compartida de solo lectura? ¿quién decide qué hash es el bueno?), una
  forma de traer blobs más grandes que un pedido de control, y blobs de más de
  64 KiB (páginas de desborde en sotDB).
- **Autenticar la evidencia, y notar un disco vuelto atrás.** El Merkle de
  sotDB detecta un cambio parcial, pero la raíz no está firmada y no hay
  contador fuera del disco: reescribir la zona entera con hashes coherentes, o
  devolver el disco (o un solo superbloque) a un estado anterior, no se
  detecta, y hay pruebas que lo dejan asentado. ¿Firmar la raíz y un contador
  monótono con una clave que `sotfs` no tenga? ¿Dónde vive ese contador si el
  disco entero es del atacante? Y los eventos de la bitácora siguen con CRC64.
- **Durabilidad de verdad.** sotDB supone un `barrier` que el medio cumple, y
  sotOs no comprobó ni afirma que su pedido de vaciado tenga efecto en el
  medio: hoy la durabilidad es "escrito y releído igual". Hace falta un
  vaciado comprobado de punta a punta, y probar con cortes de
  energía de verdad (del anfitrión, o en hardware) y con un medio que deje
  sectores a medio escribir.
- **No bloquear el PD.** `sotfs` espera cada respuesta del driver mirando la
  cola, y mientras dura una transacción (unas veinte operaciones, 10 ms cada
  una en QEMU) no atiende otra cosa. ¿Un motor que devuelva "falta esta
  página" en lugar de llamar al dispositivo? ¿Una caché de páginas sucias?
- **Verificar el motor en vez de probarlo.** El deserializado, la regla de
  partición y la frontera con C son candidatos chicos para verificación
  acotada (Kani hizo una parte en v0.7; falta `db.rs`, y Miri no se corrió); el argumento de atomicidad del commit, para un modelo.
- **Espacio.** La bitácora no se compacta ni rota, y la base no se achica:
  cuando una zona se llena, deja de guardar lo suyo. Y si un registro del
  medio de la bitácora se daña, lo posterior no se lee.
- **Hora.** Los registros no tienen hora: la frontera no tiene reloj.
- **El grafo.** Si alguna vez hace falta un sistema de archivos de verdad, el
  grafo tipado de sotOs sigue en `archive/pre-clementina`. Hoy no hace falta.

**Empezar por.** `core/sotfs/README.md`, `core/sotfs/sotfs.h` y `store.h`
(formatos, claves y garantías), `core/sotdb/README.md` (el motor y su modelo
de fallos), `tests/host/sotfs_test.c` y `tests/host/store_test.c` (qué fallas
se prueban) y `core/sotfs/sotfs_pd.c`.

## P-12 · Probar las invariantes del SDF

`tests/check_sdf.py` chequea alcanzabilidad sobre un grafo no dirigido. Dar una
semántica al SDF (qué flujos de información permite un conjunto de mapeos con
permisos y canales), enunciar G1 a G3 de `ARCHITECTURE.md` sobre ella y
decidirlas, por ejemplo con Alloy o TLA+. Relacionarlo con las pruebas de
integridad y confidencialidad de seL4.

## P-13 · Contratos con estado

comic describe un mensaje. Un protocolo tiene estado: una respuesta solo vale
después de su pedido, un `WRITE` solo después de autenticarse. Hoy esa parte
está escrita a mano en `gate.c` (`on_response()` correlaciona con el pedido
pendiente). Extender comic, o agregar un lenguaje de sesiones al lado, para que
también eso se genere.

**Lo que hay desde v0.8.** Cada protocolo puede declarar una máquina de estados
finita como una tabla de reglas, y un motor común la interpreta para cada
conexión (`mercury/gate/session.h`). Lo que se recuerda está acotado: un
estado, un byte y una clave de hasta 256 bytes. Con eso se resolvieron la
secuencia `SELECT` → `OPERATE` de DNP3 y la clase de respuesta de RESP, y las
dos tablas se verificaron con CBMC. Es un lenguaje de sesiones muy chico: solo
compara por igualdad. Lo que sigue abierto es lo que pide más que eso.

Un caso concreto que dejó v0.3: los señuelos del perfil deception
(`mercury/gate/decoy.c`) son una tabla sin estado, así que quien escribe un
registro y lo relee ve el valor de la tabla y no el que escribió. Un señuelo
coherente entre pedidos necesita exactamente el estado de sesión que acá se
decidió no escribir a mano.

**Lo que dejó v0.4: DNP3 es un protocolo de sesiones, y la frontera juzga
mensajes.** El contrato de v0.4 es de un fragmento en una trama, y cada cosa
de esta lista se corta hoy en la frontera en lugar de resolverse a mano en
`gate.c`. Es la lista de requisitos de un lenguaje de sesiones, sacada de un
protocolo real:

| Qué necesita DNP3 | Qué estado es | Qué pasa hoy |
|---|---|---|
| Mensajes de varios fragmentos de aplicación, y fragmentos de varios segmentos de transporte | reensamblado: secuencias, primero y último, un buffer acotado por conexión | el contrato exige `FIR=1` y `FIN=1`: lo demás no pertenece y se corta. Una estación con muchos puntos, que contesta en varios fragmentos, no pasa |
| `SELECT` y después `OPERATE` con el mismo objeto, dentro de un plazo | un pedido previo recordado, y tiempo | **hecho en v0.8, menos el plazo**: el gate no tiene reloj |
| Respuestas no solicitadas, su `CONFIRM` y habilitarlas o deshabilitarlas | quién puede iniciar, y qué confirmación se espera | no pertenecen a ningún contrato: se cortan y se cuentan |
| Capa de enlace en modo confirmado y sus tramas de gestión (`RESET_LINK_STATES`, `TEST_LINK_STATES`, `REQUEST_LINK_STATUS`, `ACK`, `NACK`) | la máquina de estados del enlace, con su bit FCB | `REQUEST_LINK_STATUS` pertenece desde v0.8; las demás, no |
| Autenticación segura (SAv5) | desafío y respuesta, claves de sesión | las funciones de autenticación no pertenecen |
| Que una respuesta corresponda a su pedido | hoy, lo único que se recuerda | la secuencia de aplicación y las direcciones invertidas, con sus límites (`mercury/gate/proto_dnp3.c`) |
| Un legado que no contesta un pedido repetido | lo que el legado recuerda | el gemelo se reinicia en cada muestra (P-06) |

Dos preguntas que esta lista deja planteadas. Una de diseño: ¿el estado de
sesión va en el mismo lenguaje que el mensaje, o en uno aparte que compone
contratos de mensaje? La correlación de v0.4 sugiere lo segundo: el gate ya
trata "esta respuesta contesta a aquel pedido" como una clave opaca que
calcula cada protocolo. Y una de método: el reensamblado se puede poner antes
del reconocedor, como se hizo con los CRC, pero entonces vuelve a ser código
escrito a mano en el camino de un mensaje, que es lo que P-02 quiere achicar.

## P-14 · Un panel de administración que no viaje en claro (abierto en v1.5)

sotWeb ([userland/sotweb/](../userland/sotweb/README.md)) pone al operador en un
navegador sin darle autoridad al PD que atiende a la red: `sot_web` lee estado y
manda doce bytes con un número de acción, y la orden la arma `sotsh_orch`. Eso
resuelve quién puede qué **adentro** del sistema. Lo que sigue abierto es lo que
pasa entre el navegador y el puerto:

- **TLS.** El token viaja en claro. Ponerle TLS al panel es meter una
  implementación entera (un intercambio de claves, un cifrado autenticado,
  X.509 o una clave fijada) en el único PD del operador que lee bytes de la red.
  Las opciones que se ven: un PD aparte que termine TLS y le pase a `sot_web`
  el mismo HTTP estricto de hoy, de modo que un error en TLS no alcance ni el
  estado; o no hacerlo en el sistema y exigir un túnel. Ninguna está hecha.
- **Una red de gestión.** El panel atiende en la dirección de producción. Con
  una segunda interfaz (otra placa, otro `net_stack`) la red de los slots no lo
  vería. Hoy hay una sola placa y un solo `net_stack`, que además comparte su
  presupuesto de CPU entre los slots y el panel.
- **Quién es el operador.** Un token por arranque, igual para todos. No hay
  usuarios, ni una acción que requiera dos personas, ni manera de darle a
  alguien "mirar" sin "tocar".
- **Probar la página en más de un navegador.** `tests/webapp_browser.py` la
  abre en un Chrome sin cabeza y hace lo que haría el operador. Es un solo
  motor, y la prueba se omite donde no está instalado (el contenedor de
  armado no lo trae).
- **Verificar el parser.** `web_http.c` tiene pruebas, fuzz y defectos
  plantados, y no verificación acotada, que la etapa HTTP de los slots sí tiene
  desde v1.4.
