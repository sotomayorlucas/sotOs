# Arquitectura de sotOs 1.0 "Clementina"

Un comentario del sistema para leerlo con el código al lado. Cada sección dice
qué archivo abrir. Lo que está hecho y lo que no está marcado como tal; la
lista completa de pendientes está en [MIGRATION_REPORT.md](MIGRATION_REPORT.md).

## 1. La tesis en una página

sotOs ejecuta código que no se puede arreglar (un servidor industrial viejo, un
binario del que no hay fuente, una muestra hostil) de forma que lo único que
ese código puede decirle al mundo, y lo único que el mundo puede decirle a él,
son mensajes que pertenecen a un lenguaje escrito de antemano.

Eso son dos mecanismos distintos, y la tesis es que hacen falta los dos:

- **Aislamiento.** Un programa confinado no tiene ningún camino hacia afuera
  que no esté dibujado. Lo da seL4 a través de Microkit: los caminos son las
  capacidades, y las capacidades salen de un archivo
  ([system/clementina.system](../system/clementina.system)).
- **Gobernanza de la frontera.** Por el único camino dibujado solo pasan
  mensajes que un reconocedor aceptó. Lo da Mercury: contratos escritos en
  `comic`, reconocedores generados, cápsulas que atestiguan qué contrato pasó
  cada mensaje, y un auditor que compara lo que acepta el contrato con lo que
  aceptaría el código legado.

El aislamiento sin gobernanza deja al legado hablando un protocolo crudo con
un atacante. La gobernanza sin aislamiento es un filtro que se puede rodear.
"Confinamiento semántico verificado" es el nombre de la combinación.
*Verificado* describe a dónde apunta el proyecto, no su estado: la sección 6
dice exactamente qué está probado hoy, y es poco.

Hardening de código legado, deception y auditoría diferencial no son tres
sistemas. Son la misma topología con otra decisión en un solo punto: qué hace
el gate con un mensaje rechazado (cortar, o contestar un señuelo) y qué hace
Shadow Twin con la muestra.

## 2. El sistema como grafo

Microkit arma un sistema estático: un conjunto fijo de *protection domains*
(PDs), regiones de memoria y canales de notificación. No hay `fork`, no hay
cargador, no hay nombres globales. Lo que sigue es todo el sistema v0.1.

```
                    ┌──────────────── no confiable ───────────────┐
 QEMU virtio-net ── virtio_net_drv ── net_virt_rx/tx ── net_copy ── net_stack (lwIP)
                                                                        │ bytes TCP
                                              ┌─────────────────────────▼────────┐
                                              │           mercury_gate           │
              mercury_ui ◄── estado, eventos ─┤  delimita · contrato · atenúa    ├── tap ──► mercury_shadow
              (solo lectura)                  │  sella cápsulas · valida salida  │              │ cápsulas
                                              └─────────────────┬────────────────┘              ▼
                                                    cápsulas MCP1 │ ▲ bytes            twin_slot_0 (LucAs)
                                                                  ▼ │                    └─ twinbox_0
 sotos_term ◄─ bytes ─► sotsh_orch ── control ──►  lucas_slot_0 (servidor de ABI Linux)
      │                     ▲  ▲                        └─ sotbox_0  (el programa Linux, sin canales)
      │ ventana             │  └── EXEC ── sot_launcher
      ▼                     └─ control ─► mercury_gate, mercury_shadow, lucas_slot_1
  compositor ◄── ventanas ── lucas_slot_0, mercury_ui, sot_launcher,
      │  ▲                   lucas_slot_1 (LucAs gráfico, sin red: aloja wayland_bridge)
      │  │                     └─ sotbox_1  (un cliente Wayland Linux, sin canales)
      │  └── teclas y puntero ── virtio_input_drv ── QEMU virtio-keyboard, virtio-tablet
      └── framebuffer ── virtio_gpu_drv ── QEMU virtio-gpu
```

21 PDs. De terceros y sin modificar: `timer_driver`, `virtio_net_drv`,
`net_virt_rx`, `net_virt_tx`, `net_copy` y `virtio_gpu_drv` (sDDF 0.7.0), más
lwIP dentro de `net_stack`. El resto es de este repositorio.

Tres cosas para mirar en el dibujo, porque son las que sostienen todo:

1. **`sotbox_0` no tiene ninguna flecha salvo a su padre.** Es hijo de
   `lucas_slot_0`; su única región es su propia memoria y no tiene canales.
2. **Entre `net_stack` y `lucas_slot_0` no hay flecha.** Solo se llega pasando
   por `mercury_gate`.
3. **El teclado, el puntero y el framebuffer solo tocan al compositor.**
4. **`lucas_slot_1` no tiene ninguna flecha hacia la red ni hacia Mercury.** Es
   un sotBox gráfico: lo único que sale de él son ventanas.

No son afirmaciones de este documento: [tests/check_sdf.py](../tests/check_sdf.py)
las comprueba sobre el SDF en cada corrida, junto con ocho defectos plantados
que tiene que detectar.

## 3. Recorrido de un mensaje

Un cliente manda `00 01 00 00 00 06 01 03 00 00 00 02` (leer dos registros) al
puerto 502.

**3.1 Red, del lado de afuera** ([drivers/net_stack/net_stack.c](../drivers/net_stack/net_stack.c)).
El driver virtio-net, los virtualizadores y el copiador de sDDF llevan la trama
hasta `net_stack`, donde lwIP termina TCP. `net_stack` reenvía los bytes del
flujo como registros `SOT_STREAM_DATA` ([sot/stream.h](../core/ipc_contracts/include/sot/stream.h)).

La decisión de diseño más importante de la red es *de qué lado de la frontera
está lwIP*. Está afuera. Son decenas de miles de líneas de C sin verificar que
procesan bytes del atacante. Si se comprometen, el atacante gana la capacidad
de mandarle al gate un flujo de bytes arbitrario por conexión, que es lo que ya
podía hacer desde la red. Por eso el pipeline de red y `net_stack` no están en
el TCB del confinamiento.

**3.2 El gate** ([mercury/gate/gate.c](../mercury/gate/gate.c)).

- `frame()` corta el flujo en mensajes usando la longitud MBAP. Usa un campo
  todavía sin validar, así que solo corta: no decide nada.
- `on_request()` le pasa la copia privada del mensaje al reconocedor que
  `comic-rs` generó desde
  [modbus_tcp_request.comic](../mercury/langsec/grammars/modbus_tcp_request.comic).
  El reconocedor devuelve un veredicto y una cinta de campos. Función, unidad y
  transacción se leen de la cinta, nunca de offsets escritos a mano.
- Atenuación semántica: aunque el mensaje pertenezca al lenguaje, el operador
  puede haber achicado lo que este slot tiene permitido (por ejemplo, solo
  lectura). Es el equivalente, para un protocolo, de atenuar una capacidad.
- Si pasa, se sella en una cápsula y va al slot. Si no, depende del perfil:
  *hardening* corta la conexión; *deception* contesta una excepción Modbus
  creíble y sigue escuchando.
- Aceptado o no, el mensaje se copia al tap de Shadow Twin.

**3.3 La cápsula** ([capsule_seal.c](../mercury/capsules/capsule_seal.c) la emite,
[capsule_open.c](../mercury/capsules/capsule_open.c) la abre).
Un `MCP1_Envelope` (formato heredado de MercuriOS, también descripto en comic):
origen, destino, hash del contrato, número de secuencia, hash del payload y un
autenticador. El receptor la abre con el reconocedor generado para MCP1 y exige
cada campo.

La cápsula va firmada con Ed25519 sobre todo su encabezado (origen, destino,
hash del contrato, secuencia y hash del payload). Cada enlace emisor→receptor
tiene su par de claves: la semilla privada está solo en la imagen del emisor y
el receptor tiene la pública, así que un slot comprometido no puede fabricar
cápsulas, ni las de un enlace sirven en otro. Las claves se aprovisionan en el
build ([tools/mkkeys.c](../tools/mkkeys.c)): de `keys/<enlace>.seed` si existe;
si no, se derivan de un texto público, sirven solo para desarrollo y CI, y el
gate lo avisa al arrancar. No hay rotación en ejecución (lo que queda de P-05).

**3.4 LucAs** ([execution/lucas/lucas.c](../execution/lucas/lucas.c)).
El programa del sotBox es un ELF Linux aarch64 estático: libmodbus 3.1.10 sin
modificar más una libc mínima. Está bloqueado en `recv()`, es decir, ejecutó
`svc #0` con el número de llamada en x8. seL4 busca el número en x7, no lo
reconoce y genera una falta `UnknownSyscall`, que Microkit entrega al padre.
`lucas_slot_0` lee los registros del hijo, atiende la llamada y lo reanuda
escribiéndole los registros. El kernel no se tocó.

`recv()` entrega el contenido de una cápsula verificada. El invitado nunca ve
un byte que no haya pasado el contrato.

**3.5 La vuelta.** `send()` del invitado sale crudo hacia el gate.
`on_response()` lo valida contra
[modbus_tcp_response.comic](../mercury/langsec/grammars/modbus_tcp_response.comic)
y lo correlaciona con el pedido pendiente (transacción, unidad, función). Una
respuesta sin pedido, o fuera de contrato, no sale y la conexión se corta.

**3.6 Shadow Twin** ([mercury/shadow_twin/shadow.c](../mercury/shadow_twin/shadow.c)).
Con cada muestra hace dos cosas. Recalcula el veredicto con comic-vm (otra
implementación, en Rust, sobre el contenedor `.cvm1` del mismo contrato). Y le
da el mensaje a un gemelo: una segunda instancia del mismo servidor LucAs con el
mismo ELF, en un sotBox desechable. Compara y clasifica (Tipo I a IV). Los
mensajes rechazados también se le dan al gemelo, y después se lo reinicia.

En la demo esto encuentra algo real: libmodbus acepta pedidos con Protocol ID
distinto de cero, que la norma Modbus/TCP no permite. MercuriOS v0.5 ya lo
había encontrado con su arnés; acá aparece en vivo con el binario sin
instrumentar.

## 4. El escritorio

**Identidad por canal** ([userland/compositor/main.c](../userland/compositor/main.c)).
Cuando llega una notificación, Microkit le dice al compositor por qué canal
llegó, y ese número lo fijó el SDF. La tabla `clients[]` asocia cada canal con
una clase (operador o sotBox) y una etiqueta. El marco, su color y su texto
salen de esa tabla y de la página de estado de Mercury. El título que el
cliente pide se muestra aparte, saneado, y para un sotBox precedido de "dice:".
Un sotBox puede pintar adentro de su ventana un diálogo idéntico al de `sotsh`;
no puede pintar el marco.

**Wayland sin sockets** ([sot/wl.h](../core/ipc_contracts/include/sot/wl.h)).
El formato de cable es el de Wayland. El transporte son dos anillos en memoria
compartida. Las únicas diferencias son los dos mensajes que en Wayland llevan
un descriptor de archivo: el pool de `wl_shm` es la región estática del cliente
y el mapa de teclado se anuncia como ausente. El compositor mapea los buffers
de los clientes en solo lectura y valida cada `create_buffer` contra el tamaño
de la región antes de copiar un solo píxel.

El compositor está partido en tres piezas de lógica pura, que se prueban en el
host, y un archivo que las une: `wl_server.c` (el protocolo de un cliente),
`scene.c` (geometría, apilado y clics) y `decor.c` (todo lo que se dibuja).

**Teclado y puntero.** Los eventos van del driver al compositor y a nadie más,
y de ahí solo a la ventana con foco. Con Super apretada, ninguna tecla se
reenvía. Super+Esc devuelve el foco al operador y trae su ventana al frente.
El puntero es un dispositivo `virtio-tablet`: el compositor dibuja el cursor
sobre el scanout y repinta solo los rectángulos que cambian. Un clic le da el
foco a una ventana y la sube; **ese clic no se le entrega al cliente**, y nada
de lo que pasa sobre un marco o una barra de título (arrastrar) llega a un
cliente tampoco. Una ventana solo recibe el puntero mientras tiene el foco y
solo donde su contenido está a la vista.

**Ventanas apiladas.** Desde v0.2 las ventanas se pueden mover y taparse. Eso
cambia una cosa de G3 que conviene decir: una ventana puede tapar el marco de
otra. Lo que no se puede tapar es la barra superior (el arrastre recorta y la
barra se dibuja al final), que dice de qué clase es la ventana con foco; y
Super+Esc siempre deja al operador arriba.

**Ventanas de un invitado**
([userland/wayland_bridge](../userland/wayland_bridge/README.md)). Un programa
Linux gráfico dentro de un sotBox habla Wayland por un socket Unix que LucAs
le emula. `wayland_bridge`, en el servidor de ABI, reenvía los mensajes a los
anillos del compositor y copia los píxeles de la memoria del invitado a la
región shm del slot en cada `commit`. El invitado no mapea esa región ni ve el
framebuffer; el compositor valida lo que le llega del puente como lo de
cualquier cliente, y el marco `SOTBOX` lo pone por el canal.

**sotsh** ([userland/sotsh/main.c](../userland/sotsh/main.c)). La lista de PDs
y de capacidades que muestra sale de un manifiesto generado del SDF
([tools/gen_manifest.py](../tools/gen_manifest.py)). Para los PDs hacia los que
no tiene canal dice que no los puede observar, porque no puede.

## 5. Modelo de amenazas y TCB

**Atacante.** Controla todo lo que llega por la red. Puede además controlar por
completo el código dentro de un sotBox (es el supuesto de trabajo: ese código es
hostil o explotable). No tiene acceso físico ni controla el build.

**Qué se quiere garantizar.**

- G1. Un sotBox solo recibe de la red mensajes del contrato vigente y dentro de
  la atenuación vigente.
- G2. Un sotBox solo emite a la red respuestas del contrato de salida,
  correlacionadas con un pedido pendiente.
- G3. Un sotBox no lee teclas dirigidas a otro, no escribe el framebuffer y no
  puede hacer pasar su ventana por una del operador.
- G4. Un sotBox no le quita CPU al escritorio ni a la frontera (presupuestos
  MCS de `budget`/`period` en el SDF).

**Qué hay que creerle a qué.** Para G1 y G2:

| Componente | Por qué está en el TCB |
|---|---|
| seL4 y el hardware | hacen cumplir el grafo |
| Microkit (herramienta, cargador, inicializador, monitor) | traducen el SDF a capacidades |
| el SDF | es la política |
| `mercury_gate` y los reconocedores generados | son el filtro, y el gate firma las cápsulas |
| `comic-rs` | genera los reconocedores |
| `lucas_slot_0` | abre las cápsulas; si entrega otra cosa al invitado, G1 cae |
| Ed25519, SHA-256 y SHA-512 de `mercury/capsules/` | sin ellos la firma no dice nada; son propios, probados contra vectores publicados y no auditados |
| el compilador de C | compila todo lo anterior |

Fuera del TCB de G1/G2: el pipeline de red, lwIP, los drivers de GPU y de
teclado, el compositor, la terminal, `mercury_ui`, `sot_launcher`,
`mercury_shadow` y su gemelo. `sotsh_orch` puede cambiar el perfil y la
atenuación, así que es parte de la política aunque no del filtro.

Para G3 se agregan el compositor y los dos drivers de entrada y salida.

**Qué cambió en el TCB con el escritorio interactivo (v0.2).**

- *G1 y G2: nada.* `lucas_slot_1` (el slot gráfico) no tiene red: no comparte
  regiones ni canales con `mercury_gate` ni con el pipeline de red
  (`check_sdf.py`, I9), así que ni él ni `wayland_bridge` entran en ese TCB. El
  servidor del slot 0, que sí está, no ganó código: las nueve llamadas que
  necesita un cliente Wayland y el puente están en `execution/lucas/lucas_gfx.c`,
  que solo se enlaza en el slot gráfico (`tests/check_lucas_split.py` lo
  comprueba sobre los binarios).
- *G3: el compositor creció, y sigue siendo el único juez.* Entran al TCB de G3
  `wl_server.c`, `scene.c` y `decor.c` (son el compositor), y el driver de
  entrada ahora atiende también el puntero. `wayland_bridge` y `lucas_slot_1`
  **no** entran: para el compositor son un cliente más, que llega por un canal
  de sotBox (20..29) y al que le valida cada mensaje y cada buffer. Un puente
  comprometido dibuja lo que quiera dentro de sus ventanas y nada más. Lo que
  el puente sí protege es al slot de sí mismo: es el único punto por el que
  salen píxeles del invitado.
- *Contratos.* `sot/input.h` y `sot/wl.h` solo ganaron constantes y dos
  funciones de conversión; ninguna estructura cambió y no hay regiones nuevas
  con dos escritores (I8 pasa con las regiones nuevas del slot gráfico).

**El perfil de la nanoVM** (`system/clementina_nanovm.system`) persigue G1, G2
y G4 con otro slot; G3 no aplica porque no tiene pantalla. Lo que cambia en la
tabla:

- En el lugar de `lucas_slot_0` está `sothyper_vmm_0`, y es bastante más
  código: unas 1.100 líneas propias (con comentarios), libvmm (GIC virtual, virtio) y un segundo
  lwIP, local al slot. Abre las cápsulas, así que G1 depende de él en el mismo
  sentido que de LucAs. Además está expuesto al invitado, que es hostil por
  hipótesis, a través de la emulación de dispositivos.
- Por eso lo que sostiene el confinamiento no es ese código sino lo que el SDF
  no le da. El VMM y su VM no comparten ninguna región ni canal con
  `virtio_net_drv`, `net_stack` ni el resto del pipeline de red; los únicos
  vecinos del VMM son `mercury_gate`, `sotsh_orch` y su VM; la VM no tiene
  ningún dispositivo físico. `tests/check_sdf.py` lo comprueba (N1 a N4, con
  defectos plantados). Un invitado que compromete al VMM, lwIP incluido, gana
  la autoridad del VMM y nada más: mandarle bytes a `mercury_gate`, que los
  valida igual (G2 no depende del VMM), y texto a `sotsh`, que lo sanea. No
  gana un camino a la red.
- **`sothyper_vmm_0` queda fuera del TCB del confinamiento, a propósito.** La
  emulación de dispositivos procesa datos del invitado y no está auditada: el
  modelo de amenazas da por hecho que un invitado hostil puede tomar el VMM. Lo
  que eso le da es la autoridad del VMM, que el SDF limita a hablar con
  `mercury_gate` y con `sotsh`. No puede saltearse el SDF ni el gate. Lo que sí
  se pierde es la confianza en lo que el VMM informa de sí mismo (su filtro y
  sus contadores).
- El kernel invitado y su pila TCP/IP quedan fuera del TCB, como el programa
  de un sotBox.
- `serial_term` ocupa el lugar de la terminal: por él pasan las órdenes del
  operador. No hay Shadow Twin en ese perfil.

Detalle y límites en [execution/sothyper/README.md](../execution/sothyper/README.md).

**Lo que este modelo no cubre.**

- Canales encubiertos y de tiempo. Dentro del contrato un sotBox comprometido
  puede exfiltrar por los valores que devuelve y por cuándo contesta.
- El contenido. Un mensaje válido puede ser dañino: la gramática dice qué se
  puede decir, no si conviene.
- Denegación de servicio sobre el propio slot.
- Disponibilidad entre extremos de un anillo. Cada región de un contrato tiene
  un solo escritor (lo comprueba `check_sdf.py`), así que un extremo no puede
  corromper el índice ni los datos del otro; sí puede dejar de producir o de
  consumir.
- Las claves de firma de desarrollo son públicas. Con claves locales, la
  semilla igual vive sin protección en la imagen de arranque.
- DMA: los drivers virtio le dan direcciones físicas al dispositivo y no hay
  IOMMU en esta configuración. Un driver comprometido puede pedirle al
  dispositivo que escriba donde quiera. Es una limitación seria y conocida de
  los sistemas de drivers en espacio de usuario sin IOMMU.

## 6. Qué está verificado formalmente y qué no

**Nada del código de este repositorio está verificado formalmente.**

Sobre el kernel, según la documentación de seL4 consultada el 2026-12-30
([configuraciones verificadas](https://docs.sel4.systems/projects/sel4/verified-configurations.html),
[hoja de ruta](https://sel4.systems/roadmap.html)):

| Configuración | Estado |
|---|---|
| AArch64, EL2, sin MCS, en las placas listadas | corrección funcional a nivel de C, integridad y confidencialidad |
| RISC-V 64, sin MCS, sin hipervisor | lo mismo (sin fast path) |
| MCS | "en curso"; la hoja de ruta da la verificación de C por completa en RISC-V y prevista para AArch64 en el tercer trimestre de 2027 |
| SMP | sin verificar |
| QEMU `virt` | no figura entre las plataformas verificadas |

Y la que usa Clementina:

| Clementina v0.1 | |
|---|---|
| Kernel | seL4 16.0.0 binario del SDK de Microkit 2.3.0, sin modificar |
| Configuración | `qemu_virt_aarch64`, EL2, **MCS**, un núcleo, variante **debug** |
| ¿Hereda la prueba? | **No.** |

No la hereda por tres razones independientes: Microkit usa siempre MCS, cuya
prueba para AArch64 no está terminada; QEMU `virt` no es una plataforma
verificada; y la variante debug agrega llamadas de depuración que quedan fuera
de toda prueba. Además, las pruebas de seL4 asumen correctos el código de
arranque, el ensamblador, el hardware y el DMA, y ninguna configuración
verificada cubre IOMMU.

Lo que sí se conserva es la *elegibilidad*: el kernel es el binario de
upstream, sin un solo parche. Cuando la prueba de MCS para AArch64 esté
completa, un sistema Microkit sobre una placa verificada podrá apoyarse en ella
sin que haya que cambiar este repositorio. Para RISC-V esa puerta está más
cerca, y es el motivo para mantener el diseño portable a `rv64gc` (P-08).

Lo que el proyecto tiene en lugar de pruebas formales es evidencia de otro
tipo, con su alcance a la vista:

- Los dos front-ends de comic dan salidas idénticas byte a byte, y los cuatro
  backends coinciden sobre corpus generados (`tests/langsec.sh`). Lo escribió
  el mismo autor: un malentendido compartido de la especificación no se detecta.
- CBMC cerraba seguridad de memoria del reconocedor C para tres contratos en
  MercuriOS. No se volvió a correr acá, y el contrato de respuestas es nuevo.
- Las invariantes del grafo, incluida la de un solo escritor por región de
  contrato, se comprueban sobre el SDF.
- El corte vertical se prueba de punta a punta en QEMU.

## 7. Niveles de ejecución

| Nivel | Qué es | Estado en v0.1 |
|---|---|---|
| 1 | PD nativo de Microkit | todo el userland propio |
| 2 | ABI de un sistema existente en espacio de usuario | **LucAs** (Linux aarch64): funciona para un proceso de un hilo con sockets y consola, o con ventanas Wayland por `wayland_bridge` (v0.2). **daVE** (Windows): no migrado |
| 3 | nanoVM con VMM en espacio de usuario | **sotHyper** sobre libvmm: un Linux entero como slot detrás de Mercury (Split-TCP dentro del VMM, consola virtio, control desde `sotsh`), en un perfil aparte (`system/clementina_nanovm.system`); sin pantalla, sin integrar al escritorio |

## 8. Dónde está cada cosa

| Directorio | Contenido |
|---|---|
| `system/` | el SDF, el perfil de la nanoVM y `layout.h` |
| `core/ipc_contracts/` | los contratos entre PDs: anillos, flujos, Wayland, control, eventos |
| `core/orch/` | orquestación: qué pares alcanza `sotsh_orch` y cómo les habla |
| `mercury/langsec/` | comic: compiladores, comic-vm, gramáticas, especificación y sus pruebas |
| `mercury/capsules/` | cápsulas MCP1 firmadas, Ed25519, SHA-256, SHA-512 |
| `mercury/gate/` | el PD de frontera |
| `mercury/shadow_twin/` | oráculo y gemelo |
| `execution/lucas/` | cargador ELF, servidor de ABI, y el programa invitado |
| `execution/sothyper/` | VMM sobre libvmm |
| `drivers/` | driver virtio-input (teclado y puntero) y `net_stack` |
| `userland/` | compositor, biblioteca de UI, terminal, shell, lanzador, monitor, `wayland_bridge` |
| `tests/`, `demos/` | pruebas y demo reproducible |
