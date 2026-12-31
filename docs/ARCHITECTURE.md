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

Desde v0.3 hay una cuarta pieza, que no cambia la tesis pero la hace
auditable después de los hechos: lo que la frontera decidió y lo que el
auditor encontró quedan en disco (sección 3.8).

Desde v0.4 la frontera gobierna dos protocolos a la vez, Modbus/TCP y DNP3,
cada uno en sus slots. Es la prueba de que la tesis no estaba hecha a medida
de un protocolo: el gate no cambió de forma, cambió una fila de una tabla
(sección 3.9).

## 2. El sistema como grafo

Microkit arma un sistema estático: un conjunto fijo de *protection domains*
(PDs), regiones de memoria y canales de notificación. No hay `fork`, no hay
cargador, no hay nombres globales. Lo que sigue es todo el sistema v0.4.

```
                    ┌──────────────── no confiable ───────────────┐
 QEMU virtio-net ── virtio_net_drv ── net_virt_rx/tx ── net_copy ── net_stack (lwIP)
                                                                        │ bytes TCP (:502, :5020, :20000)
                                              ┌─────────────────────────▼────────┐
                                              │           mercury_gate           │    tap (slots 0 y 2)
              mercury_ui ◄── estado, eventos ─┤  delimita · contrato · atenúa    ├──────────────────► mercury_shadow ◄─ tick ─ shadow_tick
              (solo lectura)                  │  una fila por slot: protocolo,   │◄── veredictos ──────┘  │ cápsulas     │ cápsulas
       sotfs ◄── evidencia (eventos, .mrepro) ┤  anillos, clave, secuencia,      │                        ▼              ▼
         │                                    │  atenuación, cupo, señuelos      │              twin_slot_0 (LucAs)  twin_slot_2 (LucAs)
   virtio_blk_drv ── QEMU virtio-blk          └───┬───────────────┬───────────┬──┘              └─ twinbox_0         └─ twinbox_2
   (sDDF)            (el disco)   cápsulas (enlace 0) ▲ bytes     │ ▲ (enlace 1)   │ ▲ (enlace 2)
                                                  ▼ │             ▼ │            ▼ │
                             SLOT 0   lucas_slot_0 (ABI Linux)   sothyper_vmm_0 (VMM)   lucas_slot_2 (ABI Linux)   SLOT 2
                             Modbus     └─ sotbox_0     SLOT 1     └─ sotbox_nanovm_0     └─ sotbox_2               DNP3
                                           (un proceso  Modbus        (VM: un Linux entero;  (un proceso Linux:
                                            Linux)                     servidor Modbus,        opendnp3 2.0.1)
                                                                       wl_proxy, wl_demo)

 sotos_term ◄─ bytes ─► sotsh_orch ── control ──► mercury_gate, mercury_shadow, lucas_slot_0, sothyper_vmm_0, lucas_slot_2, sotfs
      │                     ▲  ▲                   (y la consola del invitado de la nanoVM)
      │ ventana             │  └── EXEC ── sot_launcher
      ▼                     │
  compositor ◄── ventanas ── sotos_term, mercury_ui, sot_launcher            (canales de operador, 10..19)
      │  ▲              └─── lucas_slot_0 y lucas_slot_2 (sus terminales),   (canales de sotBox, 20..29)
      │  │                    sothyper_vmm_0 (las ventanas del cliente Wayland del invitado, por wayland_bridge)
      │  └── teclas y puntero ── virtio_input_drv ── QEMU virtio-keyboard, virtio-tablet
      └── framebuffer ── virtio_gpu_drv ── QEMU virtio-gpu
```

27 PDs y una máquina virtual. De terceros y sin modificar: `timer_driver`,
`virtio_net_drv`, `net_virt_rx`, `net_virt_tx`, `net_copy`, `virtio_gpu_drv` y
`virtio_blk_drv` (sDDF 0.7.0), lwIP dentro de `net_stack` y otra vez dentro de
`sothyper_vmm_0`, libvmm dentro de `sothyper_vmm_0`, el kernel Linux y el
rootfs del invitado, libmodbus dentro de los programas Modbus y opendnp3
dentro del programa DNP3. El resto es de este repositorio. Los cuatro PDs
nuevos de v0.4 son `lucas_slot_2` y `sotbox_2` (el slot DNP3) y `twin_slot_2` y
`twinbox_2` (su gemelo); los de v0.3 fueron `virtio_blk_drv`, `sotfs` y
`shadow_tick`.

Cosas para mirar en el dibujo, porque son las que sostienen todo:

1. **`sotbox_0` y `sotbox_nanovm_0` no tienen ninguna flecha salvo a su padre.**
   Uno es hijo de `lucas_slot_0`, la otra es la VM de `sothyper_vmm_0`; su
   única memoria es la propia y no tienen canales.
2. **Entre `net_stack` y un slot no hay flecha.** Solo se llega pasando por
   `mercury_gate`. Vale para los tres slots y para lo que tienen adentro.
3. **Entre dos slots no hay flecha.** Ningún par comparte una región ni un
   canal. Lo único que tienen en común son los tres PDs que los gobiernan o
   los muestran: `mercury_gate`, `sotsh_orch` y el compositor.
4. **El teclado, el puntero y el framebuffer solo tocan al compositor.** Ningún
   slot ni invitado los ve.
5. **El slot 1 no tiene reloj.** El único reloj del sistema es de `net_stack`;
   dárselo al VMM pondría un PD en común entre el slot y el lado no confiable.
   Por la misma razón Shadow Twin tampoco lo usa: su watchdog cuenta los ticks
   de `shadow_tick`, un PD sin dispositivo ni memoria compartida cuyo período
   de planificación hace de reloj (sección 3.6).
6. **Al disco solo llega `sotfs`, y a `sotfs` solo llegan tres PDs.**
   `virtio_blk_drv` no tiene más vecino que `sotfs`. `sotfs` habla con el
   driver, con `mercury_gate` (que le manda evidencia por un anillo que solo el
   gate escribe) y con `sotsh_orch` (que le pregunta). Ningún slot, ni su
   invitado, ni el gemelo, ni la red, ni el escritorio, ni `mercury_shadow`
   tienen camino al disco que no pase por uno de esos.
7. **Un gemelo no tiene más mundo que `mercury_shadow`.** `twin_slot_0` y
   `twin_slot_2` corren el mismo ELF que el slot que imitan, y no comparten
   nada con él, ni entre sí, ni con la red, ni con el escritorio. Lo que el
   gemelo "recibe de la red" es una copia que le arma Shadow Twin.

No son afirmaciones de este documento: [tests/check_sdf.py](../tests/check_sdf.py)
las comprueba sobre el SDF en cada corrida (invariantes I1 a I19), junto con
50 defectos plantados que tiene que detectar.

**Los slots como tabla.** `mercury_gate` gobierna una tabla estática de slots,
no "un slot". Cada fila tiene, por separado: su par de anillos y su canal, su
enlace de cápsulas (semilla Ed25519 propia y contador de secuencia propio), su
máscara de atenuación, su cupo de conexiones, su tabla de señuelos, el puerto
TCP que se le enruta ([layout.h](../system/include/layout.h)) y, desde v0.4,
**su protocolo** ([proto.h](../mercury/gate/proto.h)):

| | slot 0 | slot 1 | slot 2 |
|---|---|---|---|
| Qué hay adentro | un proceso Linux sobre LucAs (Nivel 2) | un Linux entero en una nanoVM de sotHyper (Nivel 3) | otro proceso Linux sobre LucAs (Nivel 2) |
| El código legado | libmodbus 3.1.10 | libmodbus 3.1.10, dentro del invitado | opendnp3 2.0.1 |
| Protocolo y contratos | Modbus/TCP: `modbus.tcp.request`, `modbus.tcp.response` | los mismos | DNP3: `dnp3.request`, `dnp3.response`, detrás de la etapa de enlace |
| PDs | `lucas_slot_0` + `sotbox_0` | `sothyper_vmm_0` + VM `sotbox_nanovm_0` | `lucas_slot_2` + `sotbox_2` |
| Puerto | `:502` | `:5020` | `:20000` |
| Ventana | una terminal que dibuja LucAs | las del cliente Wayland del invitado | una terminal que dibuja LucAs |
| Shadow Twin | sí (`twin_slot_0`) | no | sí (`twin_slot_2`) |
| Cupo de conexiones | 4, propias | 4, propias | 4, propias |
| En deception aparenta | un controlador de bombeo | un medidor de energía | la celda de un alimentador de una subestación |

La conexión se enruta una sola vez, al abrirse, por el puerto local que informa
`net_stack`. Ese dato viene del lado no confiable, y no importa: lo peor que
puede hacer `net_stack` con él es mandar una conexión al otro slot, que es lo
que cualquiera hace desde la red conectándose al otro puerto. Y como el puerto
decide el slot, decide también el contrato: los mismos bytes por otro puerto
se juzgan con otro lenguaje.

**Cupos.** Hasta v0.2 los puertos compartían una tabla de cuatro
conexiones. Desde v0.3 cada slot tiene `L_SLOT_CONNS` lugares propios, en
`net_stack` y en el gate: entre los dos una conexión se nombra con un id que ya
dice de qué cupo salió (slot × cupo + lugar), y el gate rechaza un id que no
coincide con el puerto informado. Hacia el slot, la conexión se nombra con su
lugar dentro del cupo: un slot no tiene cómo nombrar una conexión ajena. Llenar
un puerto no ocupa ningún lugar del otro
([tests/host/gate_test.c](../tests/host/gate_test.c) hace de slot hostil y de
`net_stack` que miente contra el gate real; `tests/smoke_qemu.py` satura cada
puerto por la red). Lo que los cupos no aíslan está en la sección 5.

## 3. Recorrido de un mensaje

Un cliente manda `00 01 00 00 00 06 01 03 00 00 00 02` (leer dos registros) al
puerto 502, el del slot 0. Al final de la sección está lo que cambia si lo
manda al 5020.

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

**3.2 El gate** ([mercury/gate/gate.c](../mercury/gate/gate.c)). Desde v0.4
`gate.c` no nombra ningún protocolo: lo que sigue lo hace a través del
descriptor del slot de la conexión, que para este pedido es el de Modbus/TCP
([proto_modbus.c](../mercury/gate/proto_modbus.c)).

- La delimitación corta el flujo en mensajes usando la longitud MBAP. Usa un
  campo todavía sin validar, así que solo corta: no decide nada.
- `on_request()` le pasa la copia privada del mensaje al reconocedor que
  `comic-rs` generó desde
  [modbus_tcp_request.comic](../mercury/langsec/grammars/modbus_tcp_request.comic).
  El reconocedor devuelve un veredicto y una cinta de campos. Función, unidad y
  transacción se leen de la cinta, nunca de offsets escritos a mano.
- Atenuación semántica: aunque el mensaje pertenezca al lenguaje, el operador
  puede haber achicado lo que este slot tiene permitido (por ejemplo, solo
  lectura). Es el equivalente, para un protocolo, de atenuar una capacidad, y
  es por slot: `mercury attenuate slot1 ro` no toca al slot 0.
- Si pasa, se sella en una cápsula con la clave del enlace de ESE slot y va a
  su anillo. Si no, depende del perfil (que es uno para toda la frontera):
  *hardening* corta la conexión (o contesta `ILLEGAL FUNCTION` si lo que lo
  frenó fue la atenuación); *deception* contesta él, con un señuelo, y sigue
  escuchando.
- Aceptado o no, el mensaje se copia al tap de Shadow Twin, si el slot tiene
  gemelo. Lo tienen el 0 y el 2.
- Cada decisión es un evento de la bitácora de la frontera, que desde v0.3 se
  copia además a `sotfs` (sección 3.8).

**Señuelos** ([decoy.h](../mercury/gate/decoy.h),
[decoy_tables.c](../mercury/gate/decoy_tables.c)). En deception nada fuera de
política llega al slot y el gate no lo revela. Lo que contesta sale de una
tabla por slot, que es datos:

- A un pedido bien formado que la atenuación no deja pasar, una respuesta
  Modbus normal: las lecturas traen valores de la tabla (los mismos cada vez
  que se lee la misma dirección) y las escrituras, el eco que daría un
  dispositivo que la hizo. Los campos del pedido salen de la cinta del
  reconocedor y la respuesta pasa por el contrato de salida antes de mandarse.
- A un pedido que el contrato rechazó, una excepción cuyo código depende de
  dónde y por qué lo rechazó (función desconocida, cantidad fuera de rango, o
  la excepción por defecto de la tabla).

No hay estado entre pedidos, a propósito: quien escribe un registro y lo
vuelve a leer ve el valor de la tabla. Recordar lo escrito sería una sesión, y
las sesiones no se escriben a mano en el gate (principio 2 del
[ROADMAP](ROADMAP.md); es insumo de P-13). `mercury status`, la página de
estado y `mercury-ui` cuentan los señuelos por clase y por slot.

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

*Watchdog* (v0.3). Cada muestra entregada al gemelo tiene un plazo. Si el
gemelo no la cierra, Shadow Twin cuenta el vencimiento, emite una alerta
`TIMEOUT` y lo reinicia desde la imagen; el slot real no se entera, porque
Shadow Twin está fuera del camino de datos. El tiempo lo marca `shadow_tick`
([tick.c](../mercury/shadow_twin/tick.c)): un PD que solo avisa y cede el
procesador, con un presupuesto mínimo y un período de 100 ms. En seL4 MCS el
kernel no le repone el presupuesto hasta el período siguiente, así que cada
vuelta de su lazo es un tick. Es una cota inferior de tiempo, no un reloj: el
watchdog puede tardar de más, nunca de menos. Para probarlo hay un gancho
explícito, `shadow inject stall`, que le retiene al gemelo el fin de flujo de
la próxima muestra y lo deja de verdad bloqueado; solo llega por el canal de
control del operador y queda contado.

*`.mrepro`* (v0.3). Por cada hallazgo, Shadow Twin le manda al gate un
veredicto ([sot/verdict.h](../core/ipc_contracts/include/sot/verdict.h)) y el
gate arma y persiste el artefacto
([sot/evidence.h](../core/ipc_contracts/include/sot/evidence.h)): la entrada
cruda, el veredicto del contrato, el veredicto y la respuesta del gemelo, el
slot, la secuencia y el hash del contrato. La entrada y el veredicto del
contrato salen de la copia del gate; de Shadow Twin, solo lo que hizo el
gemelo. Es lo que hace falta para reproducir el hallazgo sin el sistema
andando.

En la demo esto encuentra algo real: libmodbus acepta pedidos con Protocol ID
distinto de cero, que la norma Modbus/TCP no permite. MercuriOS v0.5 ya lo
había encontrado con su arnés; acá aparece en vivo con el binario sin
instrumentar. Lo que encuentra en DNP3 está en la sección 3.9.

Shadow Twin audita los slots 0 y 2, cada uno con su gemelo: un servidor LucAs
con el mismo ELF que ese slot. La muestra dice de qué slot es y con eso
`mercury_shadow` elige el gemelo, el contrato para comic-vm y cómo leer lo
que el legado contesta ([audit.h](../mercury/shadow_twin/audit.h)). Procesa
una muestra por vez. No hay un gemelo desechable de una nanoVM, así que del
tráfico del slot 1 el gate no copia nada al tap. No se simula que lo haya.

**3.7 El mismo pedido por el puerto 5020**
([execution/sothyper/](../execution/sothyper/README.md)). Hasta el gate, todo
igual; el gate lo sella con la clave del enlace del slot 1 y lo deja en el
anillo de `sothyper_vmm_0`. Del otro lado no hay un proceso esperando en una
llamada al sistema sino un kernel con su propia pila TCP. La respuesta de
diseño es *Split-TCP*: la NIC virtio del invitado no llega a ninguna red; su
otro extremo es una segunda pila lwIP, local al VMM, que abre hacia el invitado
una conexión por cada conexión que Mercury aceptó y solo escribe en ella el
contenido de cápsulas que verifican. La vuelta sale cruda hacia el gate, que la
valida en `on_response()` igual que la de LucAs.

**3.8 Lo que queda escrito** ([core/sotfs/](../core/sotfs/README.md)).
`mercury_gate` copia cada evento de su bitácora, y cada `.mrepro`, a un anillo
hacia `sotfs`. El gate nunca espera: si el anillo está lleno (disco lento,
lleno o ausente) descarta el registro y lo cuenta.

`sotfs` es una capa fina sobre [sotfs.c](../core/sotfs/sotfs.c), que no sabe de
Microkit: un disco entero como **una bitácora de solo agregar**. Un
superbloque y, después, registros con tipo, longitud, número de secuencia y un
CRC64 que incluye el del registro anterior. Al montar se recorre desde el
principio y se frena en el primer registro que no verifica; ahí se sigue
escribiendo. Los registros nuevos se escriben en grupos y **un grupo se da por
persistido recién cuando se releyó del disco y coincide**: ese es el punto de
durabilidad. Encima hay un almacén de blobs por nombre con SHA-256, que solo
entrega un blob si el hash recalculado coincide.

`sotsh` lee lo persistido con `fs status`, `fs log`, `fs mrepro` y `fs get`.
Cada respuesta sale de releer el disco y verificar en ese momento, no de una
copia en memoria.

Qué se carga desde el disco hoy, y qué no:

| | De dónde sale hoy |
|---|---|
| Eventos de la frontera y `.mrepro` | se escriben en el disco y se leen de ahí (`fs log`, `fs mrepro`) |
| Blobs registrados por el operador (`fs put`) | disco, con SHA-256 verificado al leer (`fs get`) |
| Imagen del invitado de cada slot, kernel e initrd de la nanoVM | **embebidos en el build**, como en v0.2 |
| Contratos (`.comic` compilados, `.cvm1`) y tablas de señuelos | **embebidos en el build** |
| Claves de firma de cápsulas | **embebidas en el build** |

El orquestador no carga nada desde `sotfs` todavía. El almacén de blobs es el
mecanismo; conectarlo al arranque de un slot es trabajo pendiente
(`TODO(clementina)` en [sotfs_pd.c](../core/sotfs/sotfs_pd.c)).

**3.9 El mismo camino con otro protocolo: DNP3 por el puerto 20000.** Un
maestro manda `05 64 0B C4 00 04 01 00 CA 8A | C1 C1 01 3C 01 06 1E C6` (leer
los datos estáticos, clase 0) al puerto 20000, el del slot 2. Hasta el gate,
todo igual. En el gate cambia el descriptor
([proto_dnp3.c](../mercury/gate/proto_dnp3.c)), y con él cinco cosas.

*El veredicto tiene dos etapas, y solo una es generada.* Una trama DNP3 lleva
un CRC-16 después de la cabecera y otro después de cada bloque de hasta 16
bytes de datos. `comic` no puede expresar "estos dos bytes son el CRC de los
anteriores", ni un largo que sea una cuenta sobre otro campo, ni "todo lo que
queda". Había dos salidas: agrandar el lenguaje, que es agrandar lo que hay
que verificar en P-02, o poner delante del reconocedor una etapa chica,
escrita a mano. Se eligió la segunda, y `comic` no cambió ni una línea:

| | Quién lo valida |
|---|---|
| Que la trama mide exactamente lo que corresponde a su `LEN` | **a mano**, [dnp3_link.c](../mercury/dnp3/dnp3_link.c) |
| CRC-16 de la cabecera y de cada bloque de datos | **a mano**, `dnp3_link.c` |
| Quitar los CRC y armar el registro que ve el reconocedor | **a mano**, `dnp3_link.c` |
| Sincronía `05 64` | generado, [dnp3_request.comic](../mercury/langsec/grammars/dnp3_request.comic) |
| `LEN` coherente con el tamaño real de lo que sigue | generado |
| Control de enlace (`0xC4`: del maestro, datos de usuario sin confirmación de enlace) | generado |
| Direcciones de destino y de origen fuera de las reservadas y de difusión | generado |
| Cabecera de transporte: un solo segmento (`FIR=1`, `FIN=1`) | generado |
| Control de aplicación: un solo fragmento, sin `CON` ni `UNS` | generado |
| Código de función dentro de la enumeración, con objetos si los lleva siempre y sin ellos si no los lleva nunca | generado |
| En la respuesta ([dnp3_response.comic](../mercury/langsec/grammars/dnp3_response.comic)): función `RESPONSE` y los bits reservados de IIN2 en cero | generado |

La etapa de enlace le entrega al reconocedor un *registro*: un byte que ella
antepone (cuántos bytes de objetos encontró), la cabecera de enlace sin su CRC
y los datos de usuario sin los suyos. Ese byte antepuesto no es de confianza:
el contrato lo cruza con `LEN` y con el tamaño real, así que si la etapa lo
calculara mal el registro se rechaza. Los objetos son bytes opacos: el
contrato no reconoce encabezados de objeto.

Conviene decir qué significa esto para G1. Al slot le llega **la trama del
cable**, con sus CRC, porque eso es lo que espera el código legado; el
contrato juzgó **el registro**. Que los dos digan lo mismo depende de esas
cien líneas escritas a mano: están en el TCB de G1 y de G2 para el slot 2.

*La atenuación es una tabla de funciones*
([dnp3_app.c](../mercury/dnp3/dnp3_app.c)). En solo lectura pasan `READ`
(0x01) y `CONFIRM` (0x00). Todo lo demás es control y se corta en la
frontera: `WRITE`, `SELECT`, `OPERATE`, `DIRECT_OPERATE`, los congelamientos,
`COLD_RESTART`, `WARM_RESTART`, `ASSIGN_CLASS`, `DELAY_MEASURE`,
`RECORD_CURRENT_TIME` y cualquier código que no esté en la tabla. Cada pedido
se juzga solo: un `OPERATE` se corta sin mirar si hubo un `SELECT`. En
hardening la negativa es una respuesta vacía con IIN2.0 ("función no
soportada"), con sus CRC; a un pedido de los que no llevan respuesta no se le
contesta nada.

*La correlación no usa estado de sesión.* Una respuesta sale si pertenece al
contrato de salida y repite la secuencia de aplicación de un pedido pendiente
de esa conexión, con sus direcciones invertidas. `CONFIRM` y las variantes
"sin respuesta" no dejan nada pendiente. Si la respuesta es la de un pedido
que no es el más viejo, los anteriores se dan por no contestados: una
estación calla ante una trama que no es para ella, y eso no puede dejar la
conexión inservible. Límites: la secuencia tiene 4 bits, así que dos pedidos
pendientes con la misma no se distinguen; una respuesta en varios fragmentos
y una no solicitada no pertenecen al contrato de salida, se cortan y quedan
contadas como salida bloqueada.

*Los señuelos* ([dnp3_decoy.c](../mercury/gate/dnp3_decoy.c)) salen de una
tabla por slot, sin estado, se arman con sus CRC en el momento y pasan por el
contrato de salida antes de mandarse. A una lectura, la telemetría de la tabla
(entradas binarias y analógicas; si pidió otra cosa, "objeto desconocido"). A
un control, el eco de sus objetos, que es lo que contesta una estación que lo
hizo. A una escritura, una respuesta vacía sin errores. A un reinicio, el
tiempo que tardaría en volver. A un pedido que el contrato rechazó de la
función en adelante, una respuesta vacía con IIN2.0 o IIN2.2 según el motivo.
Y donde una estación callaría (un CRC malo, un control de enlace que no
conoce, un pedido sin respuesta), el señuelo es callar.

*El código legado* es opendnp3 2.0.1 sin modificar: su capa de enlace, su
transporte y su outstation, como proceso Linux sobre LucAs
([execution/lucas/guest/dnp3/](../execution/lucas/guest/dnp3/README.md)).
LucAs no cambió: atiende las mismas 17 llamadas.

*Lo que Shadow Twin encuentra*, con el binario sin instrumentar, y que la
prueba persiste y relee de sotFS entre dos arranques:

- **Tipo I, de conformidad.** Un `READ` sin ningún encabezado de objeto. El
  contrato lo rechaza; opendnp3 2.0.1 lo contesta con una respuesta vacía sin
  marcar error. La nota AN2013-004b del DNP Users Group, sobre IEEE 1815-2012,
  dice que `READ` lleva objetos siempre y que una estación debe contestar eso
  con IIN2.2 (error de parámetros). Lo mismo pasa con `WRITE`, `SELECT`,
  `OPERATE` y `DIRECT_OPERATE` sin objetos. Es una diferencia de conformidad
  sobre un pedido que no hace nada.
- **Tipo I, de severidad.** Una trama con el bit FCB en 1 y FCV en 0. El
  contrato exige el control de enlace exacto (`0xC4`); opendnp3 la atiende. Acá
  el legado está dentro de la norma, que manda ignorar FCB cuando FCV es 0: el
  estricto es el contrato.
- **Tipo II.** `COLD_RESTART` pertenece al contrato; este legado contesta que
  no lo soporta (IIN2.0). Es el primer Tipo II real del proyecto: hasta v0.3
  ese camino solo se probaba en el host.

Una estación DNP3 guarda estado entre pedidos (opendnp3, por ejemplo, no
contesta un pedido idéntico al anterior con la misma secuencia: lo toma por
una retransmisión). Para que cada muestra se juzgue sola, el gemelo del slot 2
se reinicia después de **cada** muestra, no solo de las rechazadas.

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
Linux gráfico dentro de la nanoVM habla Wayland por un socket Unix de verdad,
el de su kernel. Del otro lado del socket hay un proxy (`wl_proxy`, un proceso
del invitado) que reenvía bytes, identificadores de descriptor y los bloques de
píxeles que cambian, en tramas, por una segunda consola virtio. En el VMM,
`wl_tunnel.c` valida cada trama y mantiene un espejo de cada pool, y
`wayland_bridge` (el mismo `bridge.c` de siempre) reenvía los mensajes a los
anillos del compositor y copia los píxeles del espejo a la región shm del slot
en cada `commit`. El invitado no mapea esa región ni ve el framebuffer; el
compositor valida lo que le llega del puente como lo de cualquier cliente, y el
marco `SOTBOX slot1 | sotHyper | <perfil>` lo pone por el canal.

Es deliberadamente lo más simple que funciona: los píxeles se copian varias
veces y cruzan una consola. Alcanza para un cliente que redibuja ante un
evento; los límites están escritos en el README del puente y en el de sotHyper.

**sotsh** ([userland/sotsh/main.c](../userland/sotsh/main.c)). La lista de PDs
y de capacidades que muestra sale de un manifiesto generado del SDF
([tools/gen_manifest.py](../tools/gen_manifest.py)). Para los PDs hacia los que
no tiene canal dice que no los puede observar, porque no puede.

## 5. Modelo de amenazas y TCB

**Atacante.** Controla todo lo que llega por la red. Puede además controlar por
completo el código dentro de un sotBox o de una nanoVM (es el supuesto de
trabajo: ese código es hostil o explotable). No tiene acceso físico ni controla
el build.

Acá "slot" es la unidad de confinamiento: lo que queda del otro lado de
`mercury_gate`. En el slot 0 es `lucas_slot_0` y su sotBox; en el slot 1,
`sothyper_vmm_0` y su VM; en el slot 2, `lucas_slot_2` y su sotBox.

**Qué se quiere garantizar.**

- G1. A un slot solo le llegan de la red mensajes del contrato vigente, dentro
  de SU atenuación vigente, y solo los de las conexiones que se le enrutaron.
- G2. Un slot solo emite a la red respuestas del contrato de salida,
  correlacionadas con un pedido pendiente de una conexión suya.
- G3. Un slot no lee teclas ni puntero dirigidos a otra ventana, no escribe el
  framebuffer y no puede hacer pasar su ventana por una del operador ni por la
  de otro slot.
- G4. Un slot no le quita CPU al escritorio ni a la frontera (prioridades y
  presupuestos MCS de `budget`/`period` en el SDF).
- G5. Un slot no alcanza a otro: ni su memoria, ni sus conexiones, ni sus
  cápsulas, ni sus ventanas.

**Qué hay que creerle a qué.** Para G1, G2 y G5:

| Componente | Por qué está en el TCB |
|---|---|
| seL4 y el hardware | hacen cumplir el grafo |
| Microkit (herramienta, cargador, inicializador, monitor) | traducen el SDF a capacidades |
| el SDF | es la política |
| `mercury_gate` y los reconocedores generados | son el filtro; el gate enruta cada conexión a un slot, guarda la atenuación de cada uno y firma las cápsulas de cada enlace |
| la etapa de enlace de DNP3 (`mercury/dnp3/dnp3_link.c`, dentro del gate) | escrita a mano: comprueba los CRC y arma el registro que juzga el contrato. Si el registro no dice lo mismo que la trama, G1 y G2 caen para el slot 2 |
| `comic-rs` | genera los reconocedores |
| `lucas_slot_0`, `lucas_slot_2` | cada uno abre las cápsulas de su slot para un proceso que no tiene otra forma de recibirlas; si le entrega otra cosa, G1 cae para ese slot |
| Ed25519, SHA-256 y SHA-512 de `mercury/capsules/` | sin ellos la firma no dice nada; son propios, probados contra vectores publicados y no auditados |
| el compilador de C | compila todo lo anterior |

Fuera del TCB de G1/G2/G5: el pipeline de red, lwIP, los drivers de GPU y de
teclado, el compositor, la terminal, `mercury_ui`, `sot_launcher`,
`mercury_shadow`, su gemelo y `shadow_tick`, `sotfs`, **y `sothyper_vmm_0`
entero** (más abajo). `sotsh_orch` puede cambiar el perfil y la atenuación de
cada slot, y detenerlos: es parte de la política aunque no del filtro.
`virtio_blk_drv`, como todo driver con DMA en este sistema, queda fuera del
TCB *lógico* (no comparte nada con un slot ni con la red) pero dentro del
físico: ver DMA, más abajo.

Para G3 se agregan el compositor y los dos drivers de entrada y salida, y nada
más: ni `wayland_bridge`, ni el túnel, ni el proxy del invitado.

**Qué cambió en el TCB al cerrar v0.2.**

- *`mercury_gate` creció, y es el cambio que más importa.* Pasó de sellar para
  un slot elegido en el build a gobernar una tabla. Lo nuevo que hay que
  creerle: que enruta por puerto y no mezcla (una conexión pertenece a un slot
  desde que se abre), que descarta lo que un slot dice sobre conexiones ajenas,
  y que usa la clave, la secuencia y la atenuación del slot de cada conexión.
  No se agregó ninguna máquina de estados de protocolo ni se tocó `comic`: el
  contrato sigue siendo uno, igual para todos los slots, y lo que pida estado
  de sesión es insumo de P-13. `tests/host/gate_test.c` compila el gate real y
  hace de slot hostil; no es una prueba formal.
- *`lucas_slot_0` volvió a ser el de v0.1.* Atiende 17 llamadas al sistema; las
  nueve que había ganado el slot gráfico se borraron con él
  (`tests/check_lucas_syscalls.py` lee la tabla del binario).
- *El slot 1 es mucho código, y por eso no se le cree.* `sothyper_vmm_0` son
  unas 2.300 líneas propias (con comentarios), libvmm (GIC virtual, virtio), un
  segundo lwIP y ahora `wayland_bridge`. Está expuesto al invitado, que es
  hostil por hipótesis, por la emulación de dispositivos, que procesa datos del
  invitado y no está auditada. **El modelo de amenazas da por hecho que un
  invitado puede tomar el VMM**, y lo deja fuera del TCB a propósito. Lo que
  sostiene el confinamiento del slot 1 no es ese código sino lo que el SDF no
  le da:
  - El VMM y su VM no comparten ninguna región ni canal con `virtio_net_drv`,
    `net_stack`, el reloj ni el resto del pipeline de red, ni con el otro slot,
    ni con el teclado, el puntero o el framebuffer; la VM no tiene ningún
    dispositivo físico (`check_sdf.py`, I2, I7, I9 a I12, con defectos
    plantados).
  - Los únicos vecinos del VMM son `mercury_gate`, `sotsh_orch` y el
    compositor, y ninguno le cree: el gate valida lo que el slot emite igual
    que antes (G2 no depende del VMM) y no acepta que nombre conexiones ajenas;
    `sotsh` sanea su texto; el compositor valida cada mensaje y cada buffer y
    mapea su región de píxeles en solo lectura.
  - Entonces un invitado que compromete al VMM gana la autoridad del VMM y nada
    más: sigue recibiendo de la red solo cápsulas de mensajes que pasaron el
    contrato (G1 se sostiene en el borde del slot, que es donde está el gate),
    puede contestar solo lo que el gate deje salir, y puede dibujar lo que
    quiera dentro de sus ventanas. No gana un camino a la red, ni al otro slot,
    ni al escritorio.
  - Lo que sí se pierde en ese caso: la verificación de cápsulas dentro del
    slot 1 (que pasa a ser una defensa adicional y no una garantía), el filtro
    del túnel de red, y la confianza en todo lo que el VMM informa de sí mismo.
- *G3: el compositor sigue siendo el único juez, con un cliente más.* El VMM
  llega por un canal de sotBox (el 21) y para el compositor es un cliente como
  cualquiera. `wayland_bridge`, `wl_tunnel.c` y `wl_proxy` **no** entran al TCB
  de G3: lo que protegen es al slot de sí mismo. Que la clase de un cliente
  sale de su canal lo comprueba `check_sdf.py` (I13).
- *G4.* La VM corre con prioridad 90 y 5 ms de cada 20, por debajo de la
  frontera, del operador y del compositor. No se midió latencia.
- *Contratos.* `sot/mercury_status.h` ganó dos campos al final (`nslots` y
  `slot_attenuation[]`); los anteriores no se movieron. Ninguna otra estructura
  cambió, y no hay regiones con dos escritores (I8, con las regiones nuevas del
  slot 1: flujo, control, consola y Wayland).
- El kernel invitado, su pila TCP/IP y todo lo que corre en él (incluido
  `wl_proxy`) quedan fuera del TCB, como el programa de un sotBox.

**Qué cambió en el TCB en v0.3.**

- *`mercury_gate` volvió a crecer, por tres lados, y sigue sin máquinas de
  estado de protocolo.* (1) Cupos: el gate valida que el id de una conexión
  sea del cupo del slot de su puerto y traduce ids; es aritmética sobre una
  tabla. (2) Señuelos: `decoy.c` es una función pura de una tabla y de los
  campos que ya entregaba el reconocedor; lo que arma pasa por el contrato de
  salida. (3) Evidencia: el gate recuerda las últimas 16 muestras que mandó al
  tap (`mrepro.c`, memoria acotada, no una sesión) para unirlas con el
  veredicto de Shadow Twin. Lo nuevo que hay que creerle para G1/G2 es poco:
  nada de esto decide si un mensaje pasa. Lo nuevo que hay que creerle para
  la *evidencia* es todo: el `.mrepro` dice lo que el gate dice que vio.
- *Dos entradas nuevas al gate, las dos tratadas como no confiables.* Lo que
  manda `mercury_shadow` (veredictos) se copia, se valida contra el registro y
  solo aporta la clase de hallazgo, el veredicto del gemelo y su respuesta,
  acotada; lo que no cierra se descarta y se cuenta. Hacia `sotfs` el gate
  solo escribe.
- *`sotfs` y `virtio_blk_drv` no entran al TCB de G1 a G5.* No comparten nada
  con un slot, con su invitado, con el gemelo, con la red ni con el
  escritorio (`check_sdf.py`, I15 e I16, con defectos plantados). Si `sotfs`
  se compromete, lo que se pierde es la evidencia: puede borrarla, alterarla o
  inventarla, y puede mentirle a `sotsh` (que sanea el texto). No gana un
  camino a un slot ni a la red. Si se compromete el driver, además tiene DMA.
- *`mercury_shadow` no ganó un camino al disco.* El `.mrepro` lo persiste el
  gate. Era la alternativa barata (un canal de Shadow Twin a `sotfs`) y se
  descartó: Shadow Twin procesa lo que contesta código legado y corre un
  intérprete; no tiene por qué poder escribir evidencia por su cuenta.
- *`shadow_tick` no ve nada.* Sin regiones, sin dispositivo, un canal. Si se
  compromete, Shadow Twin pierde su watchdog o ve vencimientos de más: el slot
  real no depende de eso. `timer_driver` sigue siendo solo de la red (I18).
- *LucAs no cambió.* 17 llamadas al sistema, en `lucas_slot.elf` y en
  `twin_slot.elf` (`tests/check_lucas_syscalls.py`).
- *Contratos.* Nuevos, en cabeceras nuevas: `sot/evidence.h`, `sot/verdict.h`,
  `sot/fs_ctl.h`, `sot/shadow_ctl.h`. Extendidos al final, sin mover nada:
  `sot/mercury_status.h` (señuelos por clase y por slot; hay un
  `_Static_assert` sobre el tamaño de v0.2) y `sot/mercury_events.h` (tres
  clases de evento). `sot/stream.h` solo ganó una nota. `sot/ring.h` no se
  tocó. Toda región nueva de un contrato tiene un solo escritor (I8), y fuera
  de los contratos ninguna región tiene dos escritores salvo las del
  protocolo de sDDF y la memoria de un invitado, listadas una por una (I17).

**Qué cambió en el TCB en v0.4.**

- *`comic` no cambió.* Ni el lenguaje, ni `comic-rs`, ni `comic.py`, ni
  comic-vm: `git diff` sobre `mercury/langsec/comic*` y `cvm/` está vacío. Hay
  dos gramáticas más, que pasan por los mismos generadores y las mismas
  pruebas diferenciales. El costo de no tocarlo es el punto siguiente.
- *Hay validación escrita a mano en el camino de un mensaje, por primera vez.*
  `mercury/dnp3/dnp3_link.c` (unas cien líneas: CRC-16, corte en bloques,
  registro) está en el TCB de G1 y G2 para el slot 2. Es lógica pura, sin
  estado, y se prueba en el host contra un modelo independiente en Python,
  trama por trama y offset por offset; no está verificada, y es una sola
  implementación en el sistema: el oráculo comic-vm de Shadow Twin pasa por
  ese mismo código, así que su segunda opinión vale para la parte generada del
  contrato y no para los CRC. Está dicho así en `audit_dnp3.c`.
- *`mercury_gate` cambió de forma una vez y no creció en estado.* `gate.c`
  ya no nombra un protocolo: delimitación, contratos, clase de cada pedido,
  correlación y respuestas propias salen de un descriptor por slot
  (`proto.h`), con funciones puras. No hay un `if (protocolo == ...)` y no hay
  ninguna máquina de estados de protocolo nueva: de un pedido se recuerda,
  como antes, solo lo que su respuesta tiene que repetir. Lo nuevo que hay
  que creerle: que usa el descriptor del slot de la conexión y de ningún otro
  (lo prueba `gate_test.c`: los mismos bytes, otro puerto, otro veredicto).
- *Una regla de correlación más laxa, solo para DNP3.* La respuesta puede
  corresponder a un pedido pendiente que no es el más viejo. No amplía G2 (la
  respuesta sigue teniendo que pertenecer al contrato y a un pedido de esa
  conexión), pero un slot comprometido puede elegir a cuál de sus pedidos
  pendientes contestar.
- *Los señuelos de DNP3 se validan todos.* También las negativas a un pedido
  fuera de contrato pasan por el contrato de salida. Para Modbus esas
  negativas siguen sin validarse (una excepción a una función desconocida
  lleva una función que el contrato de salida no enumera): es deuda anterior
  a v0.4, ahora a la vista en `proto.h`.
- *LucAs no cambió.* `lucas.c` es el mismo servidor, compilado cuatro veces
  (slot 0, slot 2 y sus dos gemelos) con otra identidad, otro contrato en las
  cápsulas y otra imagen de invitado. Las cuatro variantes atienden 17
  llamadas (`tests/check_lucas_syscalls.py`). Lo que necesitaba el invitado
  DNP3 se resolvió en su libc mínima, no en LucAs.
- *El invitado DNP3 no entra al TCB.* opendnp3 es el código que se confina. Lo
  que este repositorio le agrega para que corra (un ejecutor, la salida por
  socket, lo mínimo de C++) está en el mismo proceso y vale lo mismo: nada.
- *Shadow Twin creció y sigue fuera del TCB.* Dos gemelos, dos contratos en
  comic-vm y un descriptor por protocolo. `twin_slot_2` no comparte nada con
  el slot 2, con el otro gemelo, con la red ni con el escritorio
  (`check_sdf.py`, I19, con defectos plantados).
- *Una cápsula lleva hasta 292 bytes* (una trama DNP3 entera) en lugar de
  260. Es una cota de la implementación: el formato MCP1 no cambió.
- *Contratos.* `sot/mercury_events.h` ganó `SOT_MEV_STATUS_STAGE` y el nombre
  con que se muestra un rechazo de una etapa previa al reconocedor; lo
  anterior no se movió. `sot/evidence.h` solo ganó comentarios. `layout.h`
  ganó el slot 2 y su puerto. `sot/ring.h` no se tocó. Las regiones nuevas
  (flujo, control y ventana del slot 2; flujo y control de su gemelo) tienen
  un solo escritor (I8).

**El perfil sin escritorio** (`system/clementina_nanovm.system`) es el slot 1
solo, con los mismos binarios de red, de Mercury y del VMM. Persigue G1, G2 y
G4; G3 y G5 no aplican porque no tiene pantalla ni otro slot. `serial_term`
ocupa el lugar de la terminal: por él pasan las órdenes del operador. No tiene
disco, ni `sotfs`, ni Shadow Twin: el mismo `mercury_gate.elf` trata a `sotfs`
como ausente y no persiste nada (`check_sdf.py`, N9). Los slots 0 y 2 están en
la tabla del gate y figuran ausentes, porque este SDF no mapea sus anillos
(N8, con dos defectos plantados); `net_stack` igual escucha en sus puertos y el
gate cierra esas conexiones.

Detalle y límites en [execution/sothyper/README.md](../execution/sothyper/README.md).

**Lo que este modelo no cubre.**

- Canales encubiertos y de tiempo. Dentro del contrato un sotBox comprometido
  puede exfiltrar por los valores que devuelve y por cuándo contesta.
- El contenido. Un mensaje válido puede ser dañino: la gramática dice qué se
  puede decir, no si conviene. En DNP3 esto pesa más: los objetos son bytes
  opacos para el contrato, así que qué punto se opera, o qué objeto se lee, no
  lo mira nadie en la frontera. La atenuación corta por función, no por punto.
- Las secuencias. `SELECT` seguido de `OPERATE`, un mensaje en varios
  fragmentos, una respuesta no solicitada y su confirmación: son sesiones, y
  la frontera juzga mensajes (sección 6 y P-13).
- Denegación de servicio sobre el propio slot. Y, entre slots, la que pasa por
  lo que comparten. Desde v0.3 cada puerto tiene su cupo de conexiones, así
  que llenar uno no deja sin lugar a otro; pero los puertos siguen
  compartiendo un núcleo, el PD `net_stack` y su presupuesto de CPU, los
  fondos de segmentos y de buffers de lwIP y el anillo hacia el gate. Una
  inundación sobre un puerto puede demorar al otro. Los cupos aíslan lugares,
  no caudal. Un slot que no consume su anillo solo pierde sus propias
  conexiones.
- La evidencia frente a quien controla el disco o `sotfs`. El CRC64 de sotFS
  detecta cortes y daños accidentales; no es una firma. Un registro alterado
  con su CRC recalculado se acepta (la prueba de host lo muestra a propósito).
  Los blobs tienen además SHA-256, que dice que el contenido es el que se
  registró, no quién lo registró. Nada de lo persistido está firmado ni
  cifrado, y no hay hora: la frontera no tiene reloj.
- La evidencia que no llegó a escribirse. Persistir es de mejor esfuerzo: con
  el disco lento, lleno o ausente el gate descarta y cuenta. Y `sotfs` no
  recupera espacio: cuando el disco se llena, deja de guardar.
- Un deception que resista a un atacante paciente. Las tablas de señuelos no
  tienen estado: quien escribe y relee, o compara tiempos de respuesta, puede
  distinguir el señuelo del dispositivo.
- Canales encubiertos entre slots. No comparten memoria ni canales, pero sí el
  procesador, el gate y el compositor: G5 habla de alcance, no de interferencia
  de tiempo.
- La auditoría diferencial del slot 1: Shadow Twin no lo cubre.
- Disponibilidad entre extremos de un anillo. Cada región de un contrato tiene
  un solo escritor (lo comprueba `check_sdf.py`), así que un extremo no puede
  corromper el índice ni los datos del otro; sí puede dejar de producir o de
  consumir.
- Las claves de firma de desarrollo son públicas. Con claves locales, la
  semilla igual vive sin protección en la imagen de arranque.
- DMA: los drivers virtio le dan direcciones físicas al dispositivo y no hay
  IOMMU en esta configuración. Un driver comprometido puede pedirle al
  dispositivo que escriba donde quiera. Es una limitación seria y conocida de
  los sistemas de drivers en espacio de usuario sin IOMMU. Desde v0.3 hay un
  dispositivo más (el disco) y dos PDs más que manejan direcciones físicas:
  `virtio_blk_drv`, que arma los descriptores, y `sotfs`, que le pasa al
  driver la dirección de su buffer de datos. Las regiones de DMA del disco
  tienen dirección fija, están en `system/` y `layout.h` y no se superponen
  con las demás (`check_sdf.py`), que es todo lo que se puede decir sin IOMMU.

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

| Clementina v0.4 | |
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
  backends coinciden sobre corpus generados (`tests/langsec.sh`), también
  para los dos contratos de DNP3. Lo escribió el mismo autor: un malentendido
  compartido de la especificación no se detecta.
- CBMC cerraba seguridad de memoria del reconocedor C para tres contratos en
  MercuriOS. No se volvió a correr acá, y los contratos de respuestas y los
  de DNP3 son nuevos.
- Las invariantes del grafo, incluida la de un solo escritor por región de
  contrato y la separación entre slots y entre gemelos, se comprueban sobre el SDF.
  Es alcanzabilidad sobre un grafo no dirigido: conservadora, pero un chequeo,
  no una prueba (P-12).
- La separación entre slots dentro de `mercury_gate` (ruteo, claves,
  secuencias, atenuación, conexiones ajenas, y desde v0.4 el protocolo de
  cada uno) se prueba en el host contra el gate real, con casos elegidos a
  mano. No hay fuzzing ni modelo.
- Que LucAs atiende 17 llamadas se lee de sus cuatro binarios. Eso dice
  cuántas son, no que estén bien implementadas.
- Los tres slots, los dos protocolos, Shadow Twin sobre los dos slots LucAs y
  la ventana de la nanoVM se prueban de punta a punta en QEMU, en un solo
  arranque.

Lo que v0.2 **no** agrega: ninguna prueba sobre libvmm, sobre el kernel
invitado ni sobre el túnel Wayland más allá de sus pruebas de host. El diseño
no depende de que sean correctos (sección 5), y esa independencia es lo único
que se afirma de ellos.

**Lo que agrega v0.3, y sus límites.** Tampoco acá hay nada verificado
formalmente. Lo que hay:

- *sotFS.* El formato y el WAL se prueban en el host con el mismo `sotfs.c`
  del PD contra un archivo: corte de la escritura en cada sector posible,
  sectores persistidos fuera de orden, bits cambiados, un dispositivo que
  informa escrituras que no hizo, disco lleno. Es una lista de casos, no un
  modelo de fallas: el dispositivo de la prueba escribe cada sector entero o no
  lo escribe, y un medio que deje sectores a medio escribir no está modelado.
  Dos lecturas independientes del formato (una en C dentro de esa prueba, otra
  en Python en `tests/sotfs_image.py`) coinciden con la del sistema; las tres
  las escribió el mismo autor.
- *Punto de durabilidad.* Un registro está persistido cuando su grupo se
  escribió, se releyó del dispositivo y coincide. sotFS no le pide al
  dispositivo que vacíe sus cachés: que lo releído sobreviva a un corte de
  energía depende del almacenamiento que haya debajo. En QEMU se probó
  cerrando QEMU entre arranques, no cortándole la energía al anfitrión.
- *Integridad.* CRC64 encadenado, no criptográfico. Si un registro del medio
  se daña, la bitácora termina ahí y lo que seguía no se lee aunque esté sano.
- *Persistencia de punta a punta.* `tests/persist_two_boots.py` arranca QEMU
  tres veces: escribe un `.mrepro` real, lo lee en el segundo arranque con el
  mismo disco, y en el tercero comprueba que un bit cambiado hace que no se
  entregue. Lo que la prueba lee es el serie de depuración, donde `sotfs`
  repite lo que entrega; no lee la ventana de `sotsh`.
- *Watchdog del gemelo.* Se prueba con un cuelgue provocado por un gancho de
  prueba (se le retiene el fin de flujo), no con un legado que se cuelga solo:
  no se encontró un mensaje que cuelgue a libmodbus. El tiempo es una cota
  inferior derivada de la planificación de MCS; no se midió su precisión más
  allá de que el vencimiento no llega antes del plazo.
- *Diferencial "el gemelo acepta lo que el contrato rechaza".* Existe y es
  real (Tipo I, Protocol ID distinto de cero): es el que la prueba persiste.
  Los Tipo II a IV y los vencimientos también generan `.mrepro`, pero no hay
  una entrada conocida que los produzca con este legado, así que ese camino
  solo se prueba en el host, con la prueba haciendo de Shadow Twin.
- *Señuelos.* Que toda respuesta señuelo es un mensaje que el contrato de
  salida acepta se comprueba dos veces: el gate la valida antes de mandarla y
  `gate_test.c` recorre las ocho funciones en sus cantidades extremas. No se
  probó contra una herramienta de reconocimiento real.
- *Cupos.* La separación de lugares se prueba en el host y por la red. No se
  midió qué le pasa al otro puerto bajo una inundación sostenida.
- *Reinicios de la nanoVM.* Tres seguidos, sin conexiones entrando mientras el
  invitado arranca. Con conexiones entrando durante el arranque el invitado
  nuevo puede quedar sin recibir tramas; está descripto, con cómo verlo, en
  [execution/sothyper/README.md](../execution/sothyper/README.md) y sigue
  abierto (P-09).

**Lo que agrega v0.4, y sus límites.** Tampoco acá hay nada verificado
formalmente. Lo que hay, y lo que quedó afuera a propósito:

- *El contrato DNP3 es de un mensaje, y de un subconjunto.* Un fragmento de
  aplicación en un segmento de transporte en una trama de enlace. Queda
  afuera, como insumo de P-13 y no resuelto a mano en `gate.c`:
  - **El reensamblado de varios fragmentos** (y de varios segmentos de
    transporte). Un pedido o una respuesta que no entra en una trama no
    pertenece al contrato: un pedido así se corta y una respuesta así no sale.
    Una estación real con muchos puntos contesta en varios fragmentos; con
    este contrato, no pasa.
  - **La secuencia `SELECT` → `OPERATE`.** Cada pedido se juzga solo. Con el
    slot en lectura y escritura un `OPERATE` pasa aunque no haya habido
    `SELECT`; que el legado lo exija es asunto del legado.
  - **Las respuestas no solicitadas**, su confirmación y las funciones que
    las habilitan. Una respuesta no solicitada del slot se corta y se cuenta.
  - **El modo confirmado de la capa de enlace y sus tramas de gestión**
    (`RESET_LINK_STATES`, `TEST_LINK_STATES`, `REQUEST_LINK_STATUS`, `ACK`,
    `NACK`). Tiene una consecuencia práctica que conviene saber: un maestro
    que sondea el enlace con `REQUEST_LINK_STATUS` para mantener viva la
    conexión TCP, como recomienda la norma, se queda sin conexión en
    hardening. Admitirlas es escribir la máquina de estados del enlace.
  - **La autenticación segura** (SAv5) y las funciones de archivo.
  - **Los objetos.** Son bytes opacos: el contrato exige que haya lugar para
    un encabezado donde tiene que haberlo, y nada más. No valida grupo,
    variación, calificador ni rangos.
- *Los CRC están escritos a mano.* Ya está dicho en la sección 5; acá va el
  alcance de la evidencia. `tests/host/dnp3_link_test.c` corre 430 tramas
  (202 que se aceptan, 64 que rechaza el enlace y 164 que rechaza el
  contrato) contra el veredicto, la etapa y el offset que calcula un modelo
  en Python que no comparte código con el sistema. Hay una negativa por cada
  campo y por cada uno de los 17 CRC de una trama de tamaño máximo. El CRC se
  compara con dos valores publicados. Es una lista de casos del mismo autor:
  no es fuzzing ni una prueba.
- *El legado es viejo y no está solo.* opendnp3 2.0.1 es de 2014. Se eligió
  porque es la última serie que se compila sin la biblioteca estándar de C++,
  que un slot LucAs no puede correr. Corre con un ejecutor, una salida por
  socket y un soporte mínimo de C++ que son de este repositorio (unas 450
  líneas) y con tiempo lógico: sus plazos no miden tiempo real. Lo que se
  observa del legado es opendnp3 más ese entorno.
- *Los diferenciales.* Los tres de la sección 3.9 son reales y repetibles:
  `tests/dnp3_guest_on_linux.py` los fija contra el binario bajo
  `qemu-aarch64`, sin el sistema, y `smoke_qemu.py` y `persist_two_boots.py`
  los ven aparecer en vivo. Se encontraron mandándole al legado una lista de
  tramas mal formadas pero plausibles, una diferencia por vez; no hubo
  búsqueda automática ni minimización (P-06). De los tres, uno es una
  diferencia de conformidad del legado; otro, severidad del contrato; y el
  tercero, una función que el contrato admite y este legado no implementa.
- *El gemelo del slot 2 se reinicia en cada muestra.* Así cada veredicto
  depende de una sola trama. Lo que se pierde es auditar secuencias: un
  `OPERATE` nunca encuentra su `SELECT` en el gemelo.
- *Evidencia de tramas largas.* El formato de `.mrepro` guarda hasta 260
  bytes de entrada y 260 de respuesta (`sot/evidence.h`, congelado). Una
  trama DNP3 puede medir 292. De una más larga que 260 el gate decide y Shadow
  Twin audita igual, pero no queda artefacto (se cuenta); de una respuesta del
  gemelo más larga se guarda el principio.
- *La correlación.* Se prueba en el host, con el gate real y la prueba
  haciendo de slot: secuencia equivocada, dirección equivocada, no
  solicitada, CRC malo y una respuesta de otro protocolo no salen. No se
  probó contra un maestro DNP3 real ni con pedidos concurrentes.
- *Los señuelos.* Cada uno se compara byte a byte, CRC incluidos, con la
  trama que arma el modelo en Python. No se probaron contra una herramienta
  de reconocimiento de DNP3.
- *Nada de v0.4 depende de la arquitectura.* El contrato, la etapa de enlace,
  los descriptores, los señuelos y Shadow Twin son C y Rust sin nada de
  aarch64. El invitado DNP3 se compila con las mismas opciones que los demás
  invitados (`-mcpu=cortex-a53` en el `Makefile`), que ya eran lo único de
  `execution/lucas/guest/` atado a la placa.

## 7. Niveles de ejecución

| Nivel | Qué es | Estado en v0.4 |
|---|---|---|
| 1 | PD nativo de Microkit | todo el userland propio |
| 2 | ABI de un sistema existente en espacio de usuario | **LucAs** (Linux aarch64): un proceso de un hilo con sockets y consola, 17 llamadas al sistema; es el slot 0 (un servidor Modbus en C), el slot 2 (una estación remota DNP3 en C++ sin biblioteca estándar) y sus dos gemelos de Shadow Twin. **daVE** (Windows): no migrado |
| 3 | nanoVM con VMM en espacio de usuario | **sotHyper** sobre libvmm: un Linux entero como slot 1 del escritorio, detrás de Mercury (Split-TCP dentro del VMM, consola virtio, control desde `sotsh`) y con las ventanas de un cliente Wayland del invitado en el compositor (`wayland_bridge` en el VMM, túnel por una segunda consola virtio). Un vCPU, 256 MiB, sin Shadow Twin |

## 8. Dónde está cada cosa

| Directorio | Contenido |
|---|---|
| `system/` | el SDF, el perfil sin escritorio y `layout.h` |
| `core/ipc_contracts/` | los contratos entre PDs: anillos, flujos, Wayland, control, eventos |
| `core/orch/` | orquestación: qué pares alcanza `sotsh_orch` y cómo les habla |
| `core/sotfs/` | la bitácora persistente: formato, WAL, blobs (`sotfs.c`) y el PD (`sotfs_pd.c`) |
| `mercury/langsec/` | comic: compiladores, comic-vm, gramáticas, especificación y sus pruebas |
| `mercury/capsules/` | cápsulas MCP1 firmadas, Ed25519, SHA-256, SHA-512 |
| `mercury/gate/` | el PD de frontera y su tabla de slots; un descriptor por protocolo (`proto.h`, `proto_modbus.c`, `proto_dnp3.c`); señuelos (`decoy*.c`, `dnp3_decoy.c`) y armado de `.mrepro` (`mrepro.c`) |
| `mercury/dnp3/` | lo de DNP3 que comparten el gate y Shadow Twin: la etapa de enlace escrita a mano (`dnp3_link.c`) y la tabla de funciones (`dnp3_app.c`) |
| `mercury/shadow_twin/` | oráculo, gemelos, watchdog y su reloj (`tick.c`); cómo se lee a cada legado (`audit_*.c`) |
| `execution/lucas/` | cargador ELF, servidor de ABI, y los programas Linux que corren en los slots (`guest/`, con el invitado DNP3 en `guest/dnp3/`) |
| `execution/sothyper/` | VMM sobre libvmm, Split-TCP, el túnel Wayland y el proxy del invitado |
| `drivers/` | driver virtio-input (teclado y puntero) y `net_stack`. El driver de bloques es el de sDDF, sin copia acá |
| `userland/` | compositor, biblioteca de UI, terminal, shell, lanzador, monitor, `wayland_bridge` |
| `tests/`, `demos/` | pruebas y demo reproducible |
