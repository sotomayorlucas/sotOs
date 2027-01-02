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

Desde v0.5 el mismo sistema se construye para dos arquitecturas, AArch64 y
RISC-V de 64 bits (`rv64gc`), desde el mismo árbol. Tampoco cambia la tesis:
muestra que no dependía de una máquina. Lo que depende de la arquitectura
quedó en pocos archivos, con nombre, y el resto no la nombra (sección 9).

## 2. El sistema como grafo

Microkit arma un sistema estático: un conjunto fijo de *protection domains*
(PDs), regiones de memoria y canales de notificación. No hay `fork`, no hay
cargador, no hay nombres globales. Lo que sigue es todo el sistema, tal como
es en AArch64 desde v0.4; en RISC-V es el mismo grafo sin el slot 1 (sección 9).

```
                    ┌──────────────── no confiable ───────────────┐
 QEMU virtio-net ── virtio_net_drv ── net_virt_rx/tx ── net_copy ── net_stack (lwIP)
                                                                        │ bytes TCP (:502, :5020, :20000, :6379)
                                              ┌─────────────────────────▼────────┐
                                              │           mercury_gate           │    tap (slots 0, 2 y 3)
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

El dibujo es el de v0.4. Desde v0.8 hay un slot más, que no entra en él y es
como el 2 sin su ventana: **slot 3**, `lucas_slot_3` + `sotbox_3` (RESP, por
`:6379`), con su gemelo `twin_slot_3` + `twinbox_3`. No es vecino del
compositor. Y desde v0.9, otro sin ventana ni gemelo: **slot 4**,
`dave_slot_4` + `sotbox_4`, un programa de Windows sobre dAVE (Modbus/TCP, por
`:5030`), solo en aarch64. El VMM del slot 1 tiene ahora tres enlaces iguales con
el compositor, uno por cliente Wayland del invitado.

Desde v1.1 lo que el dibujo llama `compositor` son dos PDs, **`z_core`** (el
mecanismo: compone, valida, entrega la entrada) y **`z_wm`** (la política de
ventanas, que no ve un píxel), más `z_tick`, el tic del watchdog de `z_wm`: es
Z Server, en la sección 3.15. Donde este documento dice "el compositor" en
versiones anteriores, hoy es `z_core`.

Desde v1.3 hay cuatro PDs más, que tampoco están en el dibujo. **Slot 5**,
`lucas_slot_5` + `sotbox_5`: un servidor HTTP/1.1 sobre LucAs (por `:8080`,
sección 3.18), sin ventana ni gemelo, en las dos arquitecturas. Y **sotTrace**
(sección 3.17): `sot_trace`, que lee en solo lectura las páginas de eventos de
`mercury_gate`, `mercury_shadow`, `z_core` y `sotsh_orch` y le manda un registro
único a `sotfs`, y `trace_tick`, el tic que lo despierta.

Desde v1.4, otros cuatro, solo en aarch64. **Slot 6**, `dave_slot_6` +
`sotbox_6`: un micro-servicio HTTP de Windows sobre dAVE (por `:8081`, sección
3.12), y su gemelo de Shadow Twin, `twin_slot_6` + `twinbox_6`, que es otro dAVE
con el mismo ejecutable.

Desde v1.5, uno más, en las dos arquitecturas: **`sot_web`**, el panel web del
operador (sección 3.19). Es el primer PD del lado del operador que atiende a la
red, y cambia una frase que este documento decía desde v0.1: "de la red a un
slot solo se llega por `mercury_gate`". Ahora hay un segundo camino, de la red
a la **consola del operador**, que no pasa por la frontera: `net_stack` →
`sot_web` → `sotsh_orch`. Qué puede viajar por ahí (cinco pedidos, con un
token) y qué no, está en la sección 3.19; qué se comprueba, en la invariante
I24 de `tests/check_sdf.py`; y lo que eso le agrega a lo que hay que creer, en
las secciones 5 y 6.

44 PDs y una máquina virtual (37 y ninguna en RISC-V). De terceros y sin modificar: `timer_driver`,
`virtio_net_drv`, `net_virt_rx`, `net_virt_tx`, `net_copy`, `virtio_gpu_drv` y
`virtio_blk_drv` (sDDF 0.7.0), lwIP dentro de `net_stack` y otra vez dentro de
`sothyper_vmm_0`, libvmm dentro de `sothyper_vmm_0`, el kernel Linux y el
rootfs del invitado, libmodbus dentro de los programas Modbus, opendnp3
dentro del programa DNP3 y el lector de hiredis dentro del programa RESP. El resto es de este repositorio. Los cuatro PDs
nuevos de v0.4 son `lucas_slot_2` y `sotbox_2` (el slot DNP3) y `twin_slot_2` y
`twinbox_2` (su gemelo); los de v0.3 fueron `virtio_blk_drv`, `sotfs` y
`shadow_tick`.

Cosas para mirar en el dibujo, porque son las que sostienen todo:

1. **`sotbox_0` y `sotbox_nanovm_0` no tienen ninguna flecha salvo a su padre.**
   Uno es hijo de `lucas_slot_0`, la otra es la VM de `sothyper_vmm_0`; su
   única memoria es la propia y no tienen canales.
2. **Entre `net_stack` y un slot no hay flecha.** Solo se llega pasando por
   `mercury_gate`. Vale para los siete slots y para lo que tienen adentro.
   Desde v1.5 `net_stack` tiene una segunda flecha, hacia `sot_web`: por ahí no
   se llega a ningún slot, sino a la consola del operador, y solo con pedidos
   de una lista cerrada (sección 3.19; `check_sdf.py`, I2 e I24).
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
6. **Al disco solo llega `sotfs`, y a `sotfs` solo llegan cinco PDs.**
   `virtio_blk_drv` no tiene más vecino que `sotfs`. `sotfs` habla con el
   driver, con `mercury_gate` (que le manda evidencia por un anillo que solo el
   gate escribe), con `sotsh_orch` (que le pregunta) y, desde v1.3, con
   `sot_trace` (que le manda sus registros por otro anillo que solo él
   escribe). Desde v1.5 el quinto es `sot_web`, y en el otro sentido: `sotfs`
   le deja el paquete forense en un anillo que `sot_web` solo lee. Ningún slot, ni su
   invitado, ni el gemelo, ni la red, ni el escritorio, ni `mercury_shadow`
   tienen camino al disco que no pase por uno de esos. Desde v0.6 `sotfs`
   aloja además el motor de sotDB (sección 3.8): el grafo no cambió, y como
   ahora espera al disco mirando la cola, una invariante nueva fija cómo se lo
   planifica (I20: por debajo del driver, del gate y de la red).
7. **Un gemelo no tiene más mundo que `mercury_shadow`.** `twin_slot_0`,
   `twin_slot_2` y `twin_slot_3` corren el mismo ELF que el slot que imitan, y no comparten
   nada con él, ni entre sí, ni con la red, ni con el escritorio. Lo que el
   gemelo "recibe de la red" es una copia que le arma Shadow Twin.

No son afirmaciones de este documento: [tests/check_sdf.py](../tests/check_sdf.py)
las comprueba sobre el SDF en cada corrida (hoy son 24 invariantes, I1 a I24),
junto con 136 defectos plantados que tiene que detectar (107 en RISC-V).

**Los slots como tabla.** `mercury_gate` gobierna una tabla estática de slots,
no "un slot". Cada fila tiene, por separado: su par de anillos y su canal, su
enlace de cápsulas (semilla Ed25519 propia y contador de secuencia propio), su
máscara de atenuación, su cupo de conexiones, su tabla de señuelos, el puerto
TCP que se le enruta ([layout.h](../system/include/layout.h)) y, desde v0.4,
**su protocolo** ([proto.h](../mercury/gate/proto.h)):

| | slot 0 | slot 1 | slot 2 | slot 3 |
|---|---|---|---|---|
| Qué hay adentro | un proceso Linux sobre LucAs (Nivel 2) | un Linux entero en una nanoVM de sotHyper (Nivel 3) | otro proceso Linux sobre LucAs (Nivel 2) | otro más (Nivel 2) |
| El código legado | libmodbus 3.1.10 | libmodbus 3.1.10, dentro del invitado | opendnp3 2.0.1 | el lector de hiredis 0.14.1 |
| Protocolo y contratos | Modbus/TCP: `modbus.tcp.request`, `modbus.tcp.response` | los mismos | DNP3: `dnp3.request`, `dnp3.response`, detrás de la etapa de enlace | RESP: `resp.request`, `resp.reply`, detrás de la etapa de los largos |
| PDs | `lucas_slot_0` + `sotbox_0` | `sothyper_vmm_0` + VM `sotbox_nanovm_0` | `lucas_slot_2` + `sotbox_2` | `lucas_slot_3` + `sotbox_3` |
| Puerto | `:502` | `:5020` | `:20000` | `:6379` |
| Ventana | una terminal que dibuja LucAs | las del cliente Wayland del invitado | una terminal que dibuja LucAs | ninguna |
| Shadow Twin | sí (`twin_slot_0`) | no | sí (`twin_slot_2`) | sí (`twin_slot_3`) |
| Cupo de conexiones | 4, propias | 4, propias | 4, propias | 4, propias |
| Sesión (v0.8) | cada mensaje solo | cada mensaje solo | seleccionar antes de operar | de a un pedido, y respuesta de su clase |
| En deception aparenta | un controlador de bombeo | un medidor de energía | la celda de un alimentador de una subestación | el caché de sesiones de una aplicación web |
| Clase (v1.2, sección 3.16) | producción | producción | producción | señuelo: por la red se muestra como un servidor Linux |

La tabla muestra cuatro. Hay tres filas más, con el mismo molde: el **slot 4**
(un programa de Windows sobre dAVE, Modbus/TCP por `:5030`, solo en aarch64,
señuelo con perfil `plc`; sección 3.12) y, desde v1.3, el **slot 5** (un
servidor HTTP/1.1 sobre LucAs, por `:8080`, de producción; sección 3.18) y,
desde v1.4, el **slot 6** (el mismo servicio escrito para Windows, sobre dAVE,
por `:8081`, solo en aarch64). Ninguno tiene ventana. El 6 tiene gemelo; el 4 y
el 5, no.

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
  gemelo. Lo tienen el 0, el 2 y, desde v0.8, el 3.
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
vuelta de su lazo es un tick. No es un reloj: el watchdog puede tardar de más, y
también un poco de menos. Si la máquina entera se atrasa (QEMU sin procesador, por
ejemplo), los períodos atrasados llegan juntos y se cuentan como si acabaran de
pasar. Hasta v1.0 este documento decía "nunca de menos"; se midió una vez 2,4
segundos sobre un plazo de 3, con el anfitrión saturado. Lo peor que hace un
plazo corto es reiniciar un gemelo sano y contarlo. Para probarlo hay un gancho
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

Desde v0.6 el disco tiene **dos zonas fijas**, que reparte el superbloque de
sotFS al dar formato, y `sotfs` es el único que toca las dos:

```
 mercury_gate ── anillo de evidencia ──► sotfs ─┬─ eventos ──► sotfs.c: bitácora, CRC64 encadenado ──► bloques 1..N
                                                └─ .mrepro ──► store.c ──► sotDB (Rust) ──► sotdb_dev_* ──► bloques N+1..fin
                                        fs put ────────────────┘
```

*La bitácora* ([sotfs.c](../core/sotfs/sotfs.c), que no sabe de Microkit) guarda
los eventos de la frontera: registros con tipo, longitud, número de secuencia
y un CRC64 que incluye el del registro anterior. Al montar se recorre desde el
principio y se frena en el primer registro que no verifica; ahí se sigue
escribiendo. Los registros nuevos se escriben en grupos y **un grupo se da por
persistido recién cuando se releyó del disco y coincide**.

*sotDB* ([core/sotdb/](../core/sotdb/README.md)) guarda los `.mrepro` y los
blobs: un B-Tree copy-on-write donde cada puntero lleva el SHA-256 de la página
que apunta (un árbol de Merkle), con dos superbloques que se alternan. Una
transacción escribe páginas nuevas en lugares que ninguna generación vigente
alcanza y, al final, el superbloque que no es el vigente: tras un corte vale
la generación anterior entera o la nueva entera. El motor es Rust sin
`unsafe`; `sotfs` lo enlaza por una frontera con C de ocho bloques `unsafe`
([core/sotdb/ffi/](../core/sotdb/ffi/sotdb.h)), y es `sotfs` quien le da
bloques: implementa sus tres primitivas sobre la cola de sDDF, esperando cada
respuesta, y **cada página se relee y se compara antes de darla por escrita**.

Qué claves hay lo decide [store.c](../core/sotfs/store.c): `mrepro/<secuencia>`
para cada artefacto (entra entero en un valor), `manifest/<nombre>` con la
longitud y el SHA-256 de un blob, y `blob/<nombre>/<índice>` para sus trozos
de 1 KiB. Guardar o reemplazar un blob es una sola transacción.

El camino de un `.mrepro`, entonces: Shadow Twin le manda su veredicto al
gate; el gate arma el artefacto con su copia de la entrada y lo pone en el
anillo; `sotfs` lo valida, abre una transacción, escribe `mrepro/<n>` y el
contador, y confirma. Mientras tanto no atiende otra cosa: el gate no lo nota.

`sotsh` lee lo persistido con `fs status`, `fs log`, `fs mrepro` y `fs get`,
como desde v0.3, y desde v0.6 tiene `fs snapshot` (fija una generación de
sotDB e informa su número y su raíz) y `fs verify` (recorre el árbol entero y
muestra generación y raíz Merkle). Cada respuesta sale de leer el disco y
verificar en ese momento, no de una copia en memoria.

Qué significa "confirmado" de verdad, y qué pasa con un disco del formato
anterior, está en [core/sotfs/README.md](../core/sotfs/README.md) y, resumido,
en la sección 6.

Qué se carga desde el disco hoy, y qué no:

| | De dónde sale hoy |
|---|---|
| Eventos de la frontera | la bitácora del disco (`fs log`) |
| `.mrepro` | sotDB, en su zona del disco (`fs mrepro`) |
| Blobs registrados por el operador (`fs put`) | sotDB, con SHA-256 verificado al leer (`fs get`) |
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
| Control de enlace (`0xC4`: del maestro, datos de usuario sin confirmación; o, desde v0.8, `0xC9`: el sondeo del enlace, que va sin datos) | generado |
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
`RECORD_CURRENT_TIME` y cualquier código que no esté en la tabla. La
atenuación se mira antes que la sesión: en solo lectura un `OPERATE` se corta
haya habido o no un `SELECT`. En
hardening la negativa es una respuesta vacía con IIN2.0 ("función no
soportada"), con sus CRC; a un pedido de los que no llevan respuesta no se le
contesta nada.

*La correlación.* Una respuesta sale si pertenece al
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

**3.10 Lo que una conexión recuerda** (v0.8,
[session.h](../mercury/gate/session.h)). Un contrato `comic` juzga un mensaje.
Hay mensajes bien formados que solo valen después de otro, y eso no se escribió
a mano en `gate.c`: cada protocolo declara una **tabla de reglas** ("en este
estado, ante este evento, si es la misma clave, pasar a este otro") y un motor
de cuarenta líneas, el mismo para todos, la interpreta. El gate le guarda a
cada conexión lo que recuerda, que está acotado: un estado, un byte y una clave
de hasta 256 bytes, que se compara entera. Lo que la tabla no nombra se corta.
La sesión se mira al final: primero el contrato, después la atenuación.

- *DNP3: seleccionar antes de operar.* Un `OPERATE` pasa solo si el pedido
  anterior de esa conexión fue su `SELECT`: los mismos objetos byte a byte, las
  mismas direcciones y la secuencia siguiente, y la estación ya lo confirmó con
  el eco exacto, que es como dice que todo quedó seleccionado. Un sondeo del
  enlace o un `CONFIRM` en el medio no molestan; cualquier otro pedido anula la
  selección. En deception, a un `OPERATE` sin selección se le contesta lo que
  contesta una estación: el eco con el estado 2, "sin selección".
- *RESP: de a un pedido, y respuesta de su clase.* RESP no numera sus pedidos,
  así que lo único que se puede exigir de una respuesta es que sea de la clase
  que corresponde a ese comando: después de un `GET`, un valor, un nulo o un
  error, y no un entero. Para que "ese comando" sea uno solo, no se admite otro
  hasta que se conteste.

Un rechazo de la sesión queda en la bitácora con su propio nombre (`E_SESION`):
el mensaje pertenecía al contrato, pero no le tocaba. A Shadow Twin le llega, y
comic-vm vuelve a juzgar el contrato, pero no se le da al gemelo: uno recién
arrancado no puede opinar sobre un orden.

**3.11 Un protocolo que no es industrial: RESP por el puerto 6379** (v0.8). El
slot 3 es un almacén clave-valor que habla el protocolo de Redis. Lo que hubo
que tocar en `gate.c` para sumarlo fue su fila de la tabla. `comic` no puede
leer un número en decimal ni comparar un comando sin distinguir mayúsculas, así
que esa parte está escrita a mano
([resp_wire.c](../mercury/resp/resp_wire.c)), igual que los CRC de DNP3, y
arma un registro que juzga el contrato. Pertenecen siete comandos: `PING`,
`GET`, `EXISTS` y `STRLEN` leen; `SET`, `DEL` e `INCR` escriben. No pertenecen
`CONFIG`, `EVAL`, `MODULE`, `SLAVEOF` ni ningún otro, que es por donde se suele
tomar un Redis expuesto. En solo lectura, a los que escriben les contesta el
gate con el error de un servidor sin ese permiso.

El legado es el lector de hiredis 0.14.1, sin modificar, con un almacén nuestro
encima. *Lo que Shadow Twin encuentra*: un comando escrito con una cadena
simple (`*1 +PING`) en vez de una con su largo. La etapa a mano lo rechaza, y
este legado lo atiende. hiredis es una biblioteca de cliente y no se escribió
para leer pedidos: la diferencia es del uso, no un defecto suyo. El caso queda
en sotDB como los demás.

**3.12 Un programa de Windows en un slot: dAVE** (v0.9,
[execution/dave/](../execution/dave/README.md)). El slot 4 corre un ejecutable
de consola de Windows ARM64. Un cargador mínimo de PE32+ lo pone en la memoria
del sotBox y apunta cada función que importa a un trampolín que hace una llamada
al sistema; esa llamada la recibe `dave_slot_4`, que atiende **20 funciones** de
`kernel32` y `ws2_32`, una lista congelada que se comprueba leyendo el binario
(`tests/check_dave_imports.py`). Una importación de más, y el programa no
arranca. Para la frontera es un slot como los otros: una fila más de su tabla.
LucAs no cambió por esto: son dos servidores de ABI que no se conocen.

**Un servicio de Windows de verdad** (v1.4). Hasta v1.3 dAVE corría un solo
programa, chico a propósito. En el slot 6 corre `httpd.exe`
([httpd.rs](../execution/dave/guest/httpd.rs)): el servidor de notas HTTP del
slot 5, escrito como se escribiría para Windows. Sirve para mostrar tres cosas
del cargador que el otro programa no ejercitaba:

| Qué trae el ejecutable | Cómo se ve que se cargó bien |
|---|---|
| Datos inicializados que se escriben (`.data`) | la nota arranca diciendo "sin novedad": esos bytes están en el archivo |
| Una tabla de rutas con punteros a texto y a funciones (`.rdata`) | las rutas contestan. La imagen no se carga donde el archivo prefiere, así que cada puntero pasó por una reubicación |
| Argumentos y entorno | la página lleva el nombre de `--name`, y el estado, el `SOTOS_SLOT` del entorno |

Para eso la superficie de dAVE pasó de 20 a 27 funciones. Las 20 de antes no
cambiaron de número; las siete nuevas van al final, y tres son *stubs* que
contestan algo fijo. Qué PE32+ carga dAVE, campo por campo, está en
[execution/dave/README.md](../execution/dave/README.md). `dave.c` es el mismo
archivo para el slot 4, el 6 y el gemelo del 6: el armado le dice cuál.

El slot 6 habla el HTTP estricto de la sección 3.18, con su clave y su
atenuación. Y **Shadow Twin lo audita**: su gemelo es otro dAVE con el mismo
ejecutable. Como el programa lee HTTP con tolerancia, un pedido sin `Host` (que
la frontera corta) el gemelo lo atiende: diferencial Tipo I, con su `.mrepro` y
su registro en sotTrace. Para verlo: `python3 tests/dave_http_qemu.py`.

**3.13 Programas que entran y evidencia que sale, las dos cosas firmadas**
(v0.9).

- *Entran.* Los slots 3 y 4 pueden correr un programa guardado en sotDB en lugar
  del que trae el sistema: `slot 3 load <blob>`. La imagen
  ([sot/image.h](../core/ipc_contracts/include/sot/image.h)) lleva una cabecera
  firmada con Ed25519 que dice para qué slot es, su versión y su SHA-256.
  `sotsh_orch` la lleva de `sotfs` al slot por los canales de control que ya
  existían, sin memoria compartida nueva, y no opina: la firma, el slot y el
  SHA-256 los comprueba quien la va a correr, sobre su propia copia. Hasta que
  todo eso da bien, el programa que corría no se toca. El SHA-256 solo no
  alcanzaba: quien puede reescribir el disco entero escribe también los hashes.
  La clave que firma no la tiene ningún PD.
- *Sale.* `fs export` arma un paquete con un `.mrepro`, la raíz Merkle de la
  generación de sotDB de la que se leyó, un número que no se repite y el SHA-256
  del paquete anterior, y lo firma con la clave de `sotfs`
  ([sot/export.h](../core/ipc_contracts/include/sot/export.h)). El número se
  confirma en el disco **antes** de firmar.
  [tools/verify_evidence.py](../tools/verify_evidence.py) lo comprueba afuera,
  sin compartir código, y recuerda el último que vio. Con eso se nota lo que
  sotDB solo no puede notar: que a la máquina le devolvieron un disco viejo.

**3.14 Programas de Linux de verdad en el escritorio** (v0.9). La nanoVM del
slot 1 admite tres clientes Wayland a la vez. Cada uno tiene su túnel, sus
anillos y su región de píxeles, de un solo escritor, y para el compositor es un
cliente distinto con la identidad del slot: si uno se equivoca de protocolo se lo
detiene a él y no a los otros. La terminal `havoc` y el visor `swayimg`, binarios
de Alpine sin modificar con la libwayland de Alpine, abren sus ventanas así:
`ventana terminal` y `ventana visor` desde la consola del invitado. El marco
`SOTBOX slot1` lo dibuja el compositor, y un programa no lo puede cambiar por más
título que se ponga.

**La nanoVM como puesto desechable** (v1.4). En el Linux del slot 1 hay más
programas de Alpine sin modificar, para usar desde su terminal: el editor
`nano`, `htop`, `lsof`, y `ip` y `ss`. Son diez paquetes más, fijados por su
sha256; ningún PD enlaza nada de ellos. Y `slot 1 reset` se prueba como lo que
es: el invitado arranca de su imagen con la memoria en cero, así que **nada de
lo que se hizo adentro sobrevive**. En QEMU vuelve en unos 16 a 20 segundos, y
mientras tanto las ventanas del operador y los otros slots no se enteran
(`python3 tests/nanovm_apps_qemu.py`). Se probó sumar un tercer programa con
ventana (`wev`): falla al arrancar contra `wayland_bridge`, y no se agregó.

**3.15 Z Server: el mecanismo separado de la política** (v1.1,
[userland/zserver/](../userland/zserver/README.md)). El compositor se partió en
dos. `z_core` hace lo que solo él puede: compone el scanout, dibuja el borde de
confianza de cada ventana, valida lo que cada cliente dice de sus buffers, y
entrega teclas y puntero. `z_wm` decide: dónde va cada ventana, en qué orden,
cuál tiene el foco, qué hace un arrastre, en qué escritorio está cada una. Lo
que los separa no es una convención:

- *`z_wm` no ve.* No mapea píxeles, ni la pantalla, ni la entrada; su único
  vecino es `z_core` (`check_sdf.py`, I21). De cada ventana conoce un
  identificador y, como dato, su dominio de confianza.
- *`z_core` no espera.* Le escribe eventos en un anillo y lee una escena que
  `z_wm` publica en una página, con un contador par/impar; una notificación por
  sentido. Ninguna llamada. Se queda con la última escena válida.
- *El dominio de confianza no se propone.* Sale de la tabla estática de
  `z_core`, por el canal del cliente, y la escena no tiene un campo donde
  escribirlo: 0 operador, 1 LucAs, 2 sotHyper, 3 dAVE, 4 deception.
- *La descripción de un buffer se copia antes de creerla*
  ([sot/zsurface.h](../core/ipc_contracts/include/sot/zsurface.h)). Cada cliente
  la escribe en una página propia; `z_core` contesta en otra. Antes de leer un
  píxel copia los campos, una lectura cada uno, y valida la copia: índice de
  buffer, formato, medidas, y que entre entero en la región.
- *Lo que es para la ventana con foco no pasa por `z_wm`.*

`z_wm` es hijo de `z_core`: si falla, a `z_core` le llega la falta; si se cuelga,
un watchdog lo nota porque deja de acusar eventos. En los dos casos lo reinicia y
le vuelve a contar las ventanas como estaban. Mientras tanto la pantalla se
sigue componiendo, y `Super+Esc`, que es de `z_core`, sigue devolviéndole el foco
al operador.

Dos cosas más viven en `z_core`, porque son mediación y no política. La
**captura de pantalla**: quien no es el operador y la pide no recibe un error,
recibe un cuadro armado para él, con sus propias ventanas y sin las de nadie
más. Y el **portapapeles**: entre dominios distintos no pasa nada si el operador
no lo autoriza con una tecla que atiende `z_core`; a quien se le bloquea se le
contesta lo mismo que si estuviera vacío.

**Z Server v2: el mosaico y el tamaño** (v1.4). `z_wm` decide ahora cómo se
reparte la pantalla y cuánto mide cada ventana, y sigue sin ver un píxel:

| Atajo | Qué decide `z_wm` |
|---|---|
| `Super+L` | el reparto: una principal y las demás apiladas, columnas iguales, o grilla |
| `Super+Left` / `Super+Right` | dónde está la división entre la principal y la pila |
| `Super+M` | que la ventana con foco sea la principal |
| `Super+T` | que la ventana con foco entre al mosaico, o salga |
| `Super+Shift+flecha`, o arrastrar un borde | el tamaño de la ventana con foco |

No hubo que darle nada nuevo para ver. Un atajo le llega como el número de una
tecla; un arrastre, como las coordenadas del puntero que ya recibía. Lo que
publica sigue siendo una lista de rectángulos, y `z_core` la valida igual que
antes ([zscene.h](../userland/zserver/zscene.h)). Cuando una ventana cambia de
medida, `z_core` le avisa a su programa, como ya hacía al cambiar el mosaico.
Si `z_wm` se reinicia, el reparto, la división y el orden vuelven con cada
ventana. La captura señuelo tampoco depende de esto: con el escritorio en
cualquier reparto, lo que recibe un slot no tiene un píxel del operador
(`tests/hostile_slot_qemu.py`). Para verlo: `python3 tests/zwm_qemu.py`.

**3.16 Dos clases de slot: producción sin maquillaje, señuelos creíbles** (v1.2,
[persona.h](../drivers/net_stack/persona.h)). Es una regla de diseño antes que
una función:

- **Un slot de producción no hace nada para no ser reconocido.** Su seguridad
  son las capacidades de seL4, la gramática estricta de su contrato en Mercury y
  la atenuación `ro`/`rw`. Que quien ataca se dé cuenta de que está confinado, o
  de qué pila de red tiene adelante, no es una debilidad. No se gasta una línea
  en evitarlo.
- **Solo los slots marcados como señuelo pagan por parecer otra cosa**, y lo
  pagan fuera de la frontera. La TCB de producción no crece por esto.

Qué slot es qué está escrito en un solo lugar, `L_SLOT_PERSONAS`
([layout.h](../system/include/layout.h)), y no cambia en ejecución. En la imagen
de referencia los slots 0, 1 y 2 son de producción; el 3 se muestra como un
servidor Linux y el 4, como un PLC. Lo que hace un señuelo y no hace nadie más:

| Qué | Dónde | Cómo |
|---|---|---|
| Huella TCP/IP: TTL inicial, ventana del SYN-ACK, MSS, y qué opciones contesta y en qué orden | `net_stack` | una tabla por perfil; `linux`: 64, 64240, `mss,nop,nop,sackOK,nop,wscale 7`; `windows`: 128, 65535, `mss,nop,wscale 8,nop,nop,sackOK`; `plc`: 30, 8192, solo `mss`. Contesta solo las opciones que el par ofreció |
| Demora de cada respuesta | `net_stack` | entre un mínimo y un máximo del perfil (`plc`: de 8 a 40 ms), según el contenido de la respuesta: lo mismo tarda siempre lo mismo |
| Excepciones del equipo que aparenta | `mercury_gate`, como datos | la tabla de señuelos del slot dice qué funciones implementa ese equipo y si su mapa de registros es fijo: lo que no implementa se contesta con la excepción 01 y lo que no tiene, con la 02 |
| Captura de pantalla | `z_core` | la de v1.1 (sección 3.15): quien no es el operador recibe un cuadro creíble sin las ventanas de nadie más, nunca un error |

La huella y la demora están en `net_stack` y no en el gate **a propósito**.
`net_stack` ya está del lado no confiable y ya tiene temporizador; el gate no
tiene reloj (`check_sdf.py`, I18), y dárselo sería agrandar la frontera de todos
los slots por algo que usan dos. Una respuesta retenida no frena nada:
`net_stack` la guarda, pide un temporizador y sigue atendiendo a los demás.

Para un slot de producción el costo es una lectura y una comparación por
segmento, en los tres ganchos que lwIP ofrece para esto. Su segmento sale byte
a byte como antes: lo compara [net_persona_qemu.py](../tests/net_persona_qemu.py),
que hace de escáner en el otro extremo del cable.

Esto no reemplaza al perfil del gate (hardening o deception), que sigue siendo
uno para toda la frontera y lo cambia el operador: aquel dice qué se hace con lo
rechazado; esto, qué slots pagan por parecer un equipo. Un señuelo completo es
un slot con perfil de red, cerrado con `mercury attenuate slotN none`, con el
gate en deception: ahí contesta todo el gate, desde la tabla.

**Cada señuelo es otro host** (v1.3). Hasta v1.2 todos los slots compartían una
dirección, y eso solo ya delataba al señuelo: un equipo no tiene dos pilas de
red. Desde v1.3 cada slot señuelo tiene su dirección IP
(`L_SLOT_IPS` en [layout.h](../system/include/layout.h)):

| Dirección | Quién contesta ahí | Cómo contesta |
|---|---|---|
| `10.0.2.15` | los slots de producción (0, 1 y 2) | la pila tal cual: TTL 255, sin opciones |
| `10.0.2.16` | el slot 3, y nadie más | como su perfil `linux`: TTL 64 en **todo** lo que sale de esa dirección |
| `10.0.2.17` | el slot 4, y nadie más | como su perfil `plc`: TTL 30 en todo |

Son tres interfaces de lwIP sobre la misma placa. Cada señuelo escucha solo en
su dirección: su puerto no existe en las otras dos, y en la suya no existe
ningún otro. El TTL del perfil ya no se pone conexión por conexión: se pone a la
salida, a **todo** paquete cuya dirección de origen es la de un señuelo. Así
también lo llevan el eco de un `ping`, el RST de un puerto cerrado y el de una
conexión desconocida, que en v1.2 salían con el TTL de la pila. Sigue siendo
`net_stack`, fuera de la frontera: el gate no sabe de direcciones, enruta por
puerto como antes.

**3.17 sotTrace: un solo registro de lo que pasó, que se puede comprobar afuera**
(v1.3, [sot/trace.h](../core/ipc_contracts/include/sot/trace.h),
[core/sottrace/](../core/sottrace/trace.c)). Hasta v1.2 cada PD contaba lo suyo
en su propia página de eventos: la frontera en una, Shadow Twin en otra, y lo
que hacían el escritorio o el operador no quedaba en ninguna. Para reconstruir
un incidente había que juntar cuatro relatos a mano. `sot_trace` es un PD que
los junta:

```
 mercury_gate ───┐  cada fuente escribe SU página de eventos, como antes
 mercury_shadow ─┤  (un solo escritor); sot_trace las mapea en SOLO LECTURA
 z_core ─────────┼──► sot_trace ──► anillo ──► sotfs ──► sotDB ("trace/")
 sotsh_orch ─────┘    numera y                            └─► trace export: JSONL firmado
                      encadena            trace_tick ─► (lo despierta cada 100 ms)
```

Lo que hay que mirar es lo que **no** hay. `sot_trace` no tiene canal hacia
ninguna de sus fuentes ni escribe nada que ellas lean. El gate no sabe que
existe: no le avisa, no lo espera, y su código no cambió una línea por esto. Lo
despierta un tic propio, el mismo programa que le da el pulso al watchdog de
Shadow Twin. Por eso agregar sotTrace no le suma nada a lo que hay que creerle a
la frontera. Si `sot_trace` se cuelga o falta, se pierde el registro y nada más:
el tráfico sigue.

Qué queda registrado. Cada renglón es un `sot_trace_rec_t` de 112 bytes: el
evento tal cual lo escribió su fuente, de quién es, un número y un hash.

| Fuente | Qué anota |
|---|---|
| `mercury_gate` | cada mensaje aceptado, cada rechazo, cada pedido que frenó la atenuación, cada señuelo contestado, cada cambio de atenuación o de perfil; con el slot, la conexión, el largo y los primeros bytes |
| `mercury_shadow` | cada diferencial: Tipo I (el parser y la implementación no coinciden), Tipo II (el slot y su gemelo contestaron distinto), y el gemelo reiniciado por el watchdog |
| `z_core` | la captura señuelo que recibió un cliente que no es el operador, un pegado entre dominios bloqueado o autorizado, y cada reinicio de `z_wm`, por falta o por colgarse |
| `sotsh_orch` | cada slot que el operador arranca, detiene o reinicia, y cada cambio de estado que avisa un slot |

No se guardan las aperturas y cierres de conexión ni las respuestas que salen
bien: son la mayoría del tráfico y no dicen nada que no diga ya el pedido.

Tres propiedades, y cómo se sostienen:

1. **El número no tiene saltos.** `seq` empieza en 1 en cada arranque y sube de
   a uno. Si una fuente escribió más rápido de lo que `sot_trace` leyó y pisó
   eventos, eso no se esconde: queda un registro `PERDIDOS` con la cantidad, y
   es parte de la cadena.
2. **Cada registro compromete a los anteriores.** Su hash es SHA-256 del hash
   anterior, su número, su fuente y su evento. Sacar, cambiar o reordenar uno
   cambia todos los que siguen.
3. **Una fuente no puede hacerse pasar por otra.** El campo `source` no lo
   escribe la fuente: lo pone `sot_trace` según de qué página leyó.

`sotfs` guarda cada registro en sotDB, de a lotes, cada lote en una transacción
(la misma base de la sección 3.8; las claves van bajo `trace/`). Al guardarlo le
pone el número de montaje, que es lo que ordena entre arranques. En `sotsh`:

```
> trace tail 5          los últimos cinco, de todas las fuentes
sot_trace: #7 gate RECHAZA slot=0 c1 st=3 12b 000100000006010300000002 9c41d07e2b1a
sot_trace: #8 shadow TIPO-I slot=0 ...
> trace slot 3          solo lo que pasó en el slot 3
> trace status          cuántos van, y de cada fuente cuántos leyó y perdió
> trace export          el paquete forense, por el puerto serie
```

`trace export` saca un renglón JSON por registro y, al final, una firma Ed25519
de `sotfs` sobre cinco cosas: cuántos registros son, desde qué posición, el
SHA-256 de todos ellos tal como están guardados, y **la generación y la raíz
Merkle de sotDB** de donde salieron. Afuera, con la clave pública y sin nada de
sotOs:

```sh
python3 tools/verify_forensic_bundle.py --key build/gen/keys/sotfs_pk.h serie.log
```

[verify_forensic_bundle.py](../tools/verify_forensic_bundle.py) comprueba la
firma, que estén todos, la cadena de cada arranque de punta a punta, y que lo
que dice cada renglón en letras sea lo que dice el evento crudo. No comparte
código con el sistema: el formato está escrito de nuevo ahí.

Para verlo andar con un solo comando: `python3 tests/trace_qemu.py`. Arranca el
sistema, provoca un evento de cada clase, exporta, verifica, falsifica el
paquete de siete maneras y comprueba que ninguna pasa, y arranca de nuevo con el
mismo disco. Lo que sotTrace **no** prueba está en la sección 6.

**3.18 Un protocolo de texto: HTTP/1.1 estricto por el puerto 8080** (v1.3,
[http_wire.h](../mercury/http/http_wire.h),
[proto_http.c](../mercury/gate/proto_http.c)). El cuarto protocolo de la
frontera, y el primero que es texto con cabeceras. El slot 5 corre un servidor
de notas ([execution/lucas/guest/http/](../execution/lucas/guest/http/README.md))
que lee HTTP como lo lee cualquier servidor: con tolerancia.

El problema que hay que entender es uno solo, y tiene nombre: *contrabando de
pedidos* (request smuggling). Un pedido HTTP puede decir dónde termina de dos
maneras (`Content-Length` y `Transfer-Encoding`), y puede decirlo mal, dos veces
o a medias. Si el programa de adelante y el de atrás leen distinto un mismo
mensaje, no coinciden en dónde empieza el pedido siguiente, y alguien puede
esconder un pedido adentro de otro. La defensa de Mercury no es adivinar cómo
lee el de atrás. Es esta: **si un mensaje se puede leer de dos maneras, no
pasa**.

Como en DNP3 y en RESP, el veredicto tiene dos etapas:

```
 bytes ──► http_wire.c (a mano) ──► registro ──► http_request.comic (generado) ──► cápsula ──► slot 5
           líneas, cabeceras,       método |       qué métodos, qué largo de
           largo del cuerpo         destino |      destino, cuántas cabeceras,
                                    cabeceras |    qué cuerpo
                                    cuerpo
```

La etapa a mano existe porque comic reconoce formatos binarios y no sabe partir
líneas ni leer un número en ASCII. Lo que exige, todo junto:

| Regla | Qué deja afuera |
|---|---|
| Un mensaje entero mide a lo sumo 292 bytes | lo que no entra en una cápsula |
| Toda línea termina en CR LF | el LF solo, que muchos servidores aceptan |
| La línea inicial es `MÉTODO destino HTTP/1.1`, con un espacio entre partes | HTTP/1.0, los espacios de más, el destino absoluto |
| Una cabecera es `Nombre: valor`, con el nombre pegado a los dos puntos y sin líneas plegadas | `Content-Length : 4` y la cabecera que sigue en otro renglón |
| `Host` va una vez y no vacía | el pedido sin `Host`, o con dos |
| Ningún `Transfer-Encoding` | los cuerpos por partes; junto con `Content-Length` se rechaza con su propio motivo |
| `Content-Length` va a lo sumo una vez, sin signo ni ceros adelante, y el cuerpo mide exactamente eso | dos largos, `+4`, `04`, y el cuerpo que sobra o falta |

Después el contrato generado decide qué pedidos se admiten: seis métodos (`GET`
y `HEAD` leen; `POST`, `PUT`, `DELETE` y `PATCH` escriben), un destino de hasta
96 bytes, de 1 a 8 cabeceras, un cuerpo de hasta 200 bytes y ninguno en `GET`
ni en `HEAD`. Lo que sale del slot pasa por lo mismo, con
`http_response.comic`.

**La sesión.** HTTP no numera: la respuesta es la del pedido más viejo. La
máquina de la conexión ([session.h](../mercury/gate/session.h)) admite de a un
pedido, y exige que la respuesta tenga la forma que le toca: la de un `HEAD` no
trae `Content-Length` ni cuerpo, y toda otra trae `Content-Length`. De ahí sale
una regla que v1.3 le agrega a la frontera para los protocolos que no numeran
(HTTP y también RESP): **mientras el slot deba una respuesta, el gate no
contesta nada por su cuenta**. Si contestara una negativa o un señuelo a un
segundo pedido, llegaría antes que la respuesta del primero y el cliente se la
asignaría al pedido equivocado. En ese caso no contesta: corta.

**Atenuación, en vivo.** `mercury attenuate slot5 ro` vale desde el mensaje
siguiente, también en una conexión ya abierta. De los seis métodos pasan dos. A
los otros cuatro los contesta el gate con lo que diría un servidor que no los
admite, `405` y `Allow: GET, HEAD`, y la conexión sigue. La clase sale del
método y nada más: un `GET` que en la aplicación tenga efectos pasa como
lectura (sección 6).

**Deception.** Con la frontera en deception y el slot cerrado
(`mercury attenuate slot5 none`), contesta el gate, desde una tabla
([http_decoy_tables.c](../mercury/gate/http_decoy_tables.c)): `/login` muestra
un formulario, `/admin` pide credenciales, `/api/v1/status` devuelve un estado
en JSON, y lo demás no existe. A un pedido mal formado contesta `400` y cierra;
a uno que no entra en el límite, `431` y cierra. Todo señuelo pasa por el
contrato de salida antes de mandarse, como cualquier respuesta.

Lo nuevo es qué queda de eso. El evento de un señuelo lleva los primeros 32
bytes del mensaje, y de alguien que prueba contraseñas interesa el mensaje
entero. Desde v1.3 el gate le manda a `sotfs`, junto con el evento, **la carga
completa** de todo mensaje que recibió un señuelo (`SOT_EVID_PAYLOAD`,
[sot/evidence.h](../core/ipc_contracts/include/sot/evidence.h)), con el número
de su evento. `sotfs` la guarda en sotDB y `trace export` la saca en el paquete
forense, cubierta por la misma firma. El verificador de afuera comprueba que
cada carga sea la de su registro de sotTrace: mismo slot, mismo largo, mismos
primeros bytes. Vale para los cuatro protocolos, no solo para HTTP.

Para verlo andar: `python3 tests/http_qemu.py`. Habla con el slot 5 por la red,
con bytes armados a mano, y comprueba por afuera (qué se contesta, cuándo se
corta) y por adentro (la nota que guarda el servidor no cambió; cada rechazo
quedó en sotTrace con su motivo; la contraseña que "probó el atacante" está
entera en el paquete firmado).

**3.19 sotWeb: el operador en un navegador** (v1.5,
[userland/sotweb/](../userland/sotweb/README.md),
[sot/web.h](../core/ipc_contracts/include/sot/web.h)). Hasta v1.4 el operador
tenía una terminal (`sotsh`) y un monitor (`mercury-ui`), los dos en la
pantalla de la máquina. sotWeb muestra lo mismo en un navegador: los slots con
su estado, su dirección y su atenuación; los contadores de la frontera; los
últimos registros de sotTrace; y qué mapea cada PD, sacado del SDF. Y deja
hacer cinco cosas con un clic.

El problema de diseño es uno solo: un servidor web es código que lee bytes de
desconocidos, y este además tiene que poder tocar la defensa. La respuesta es
la misma que en el resto del sistema, partirlo:

```
 navegador ──► net_stack ══► sot_web ── pide: (acción, slot, argumento) ──► sotsh_orch ──► mercury_gate,
               cupo propio   lee bytes de la red,   12 bytes, lista cerrada   tiene la autoridad;     los slots,
                             no puede nada                                    muestra y anota         z_core, sotfs
```

- **`sot_web` lee la red y no puede nada.** Mapea en solo lectura la página de
  estado de la frontera, los últimos registros que publica `sot_trace` y una
  página de `sotsh_orch`. Lo único que escribe hacia el plano de control es un
  anillo de pedidos de 12 bytes: un número de acción, un slot y un argumento.
  No tiene canal ni memoria en común con `mercury_gate`, con ningún slot, con
  Shadow Twin ni con el escritorio.
- **`sotsh_orch` tiene la autoridad y no lee la red.** Toma el pedido, arma
  *él* la orden con una tabla (`web_command`, en
  [userland/sotsh/main.c](../userland/sotsh/main.c)), la muestra en la terminal
  como `[sotweb] mercury attenuate slot0 ro`, la ejecuta por el mismo camino
  que si se hubiera tipeado y la anota en sotTrace (`WEB-ACCION`). Lo que no
  está en la tabla no se hace, y queda anotado (`WEB-RECHAZADA`). El panel no
  puede mandar un comando: no hay texto que viaje.
- **El token no está en el PD que atiende a la red.** Lo genera `sotfs` (un
  SHA-256 de su semilla de firma y del número de montaje: cambia en cada
  arranque), se lo entrega solo a `sotsh_orch`, y este lo muestra en la
  terminal cuando el operador escribe `web token`. A `sot_web` le llega su
  hash. Hasta ese momento el panel está **cerrado**: no contesta nada de
  `/api`. `web off` lo vuelve a cerrar.
- **El puerto de gestión tiene su cupo** ([web_lane.h](../drivers/net_stack/web_lane.h)):
  sus ocho conexiones, sus anillos y su parte de la memoria de lwIP no son los
  de los slots. Atiende solo en la dirección de producción: en la de un señuelo
  ese puerto no existe.

Las cinco acciones son atenuar un slot (`rw`, `ro`, `none`), cambiar el perfil
de la frontera, reiniciar un slot, reiniciar `z_wm` y pedir el paquete forense.
La última recorre el camino más largo: `sot_web` lo pide, `sotsh_orch` se lo
encarga a `sotfs`, y `sotfs` deja en un anillo hacia `sot_web` los mismos
renglones que `trace export` saca por el serie, con la misma firma. El archivo
que baja el navegador lo comprueba `tools/verify_forensic_bundle.py` sin
cambios, y trae, entre lo demás, lo que el propio panel hizo.

`zwm restart` es nuevo en `sotsh` también: `sotsh_orch` le manda a `z_core` una
notificación, sin un byte de datos, y `z_core` reinicia la política de ventanas
como cuando se cuelga, pero anotándolo como pedido (`WM-REINICIO`).

El HTTP de `sot_web` ([web_http.h](../userland/sotweb/web_http.h)) es el mismo
subconjunto estricto que la frontera les aplica a los slots (sección 3.18), con
límites para un navegador: solo `GET` y `POST`, fin de línea CR LF, `Host` una
vez, nada de `Transfer-Encoding`, `Content-Length` a lo sumo una vez y en su
única escritura. Una conexión, un pedido, una respuesta, y se cierra. La página
son tres archivos que viajan dentro del ELF: no carga nada de ningún otro
servidor, y la política de contenido que la acompaña tampoco se lo permitiría.
Nada de lo que viene del sistema se mete en la página como HTML: los primeros
bytes de un mensaje, que los escribió un desconocido, viajan en hexadecimal.

Para verlo andar: `python3 tests/webapp_qemu.py`. O `make run`, `web token` en
`sotsh`, y `http://127.0.0.1:59090/` en un navegador.

## 4. El escritorio

**Identidad por canal** ([userland/zserver/core_main.c](../userland/zserver/core_main.c)).
Cuando llega una notificación, Microkit le dice a `z_core` (hasta v1.0, "el
compositor") por qué canal llegó, y ese número lo fijó el SDF. La tabla `clients[]` asocia cada canal con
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
`sothyper_vmm_0` y su VM; en los slots 2, 3 y 5, `lucas_slot_2`, `lucas_slot_3`
y `lucas_slot_5`, cada uno con su sotBox; y en los slots 4 y 6, `dave_slot_4` y
`dave_slot_6`, con los suyos.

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
| `dave_slot_4` (con `pe_image.c` y `slot_link.c`) | abre las cápsulas del slot 4: para ese slot es lo que LucAs para los suyos (G1). No está en el TCB de nadie más |
| `sotfs`, por su semilla (v0.9) | firma los paquetes de evidencia: quien lo compromete puede firmar cualquier cosa en su nombre |
| `core/image/image_intake.c`, dentro de los slots 3 y 4 | decide si una imagen guardada en sotDB se carga: firma, slot y SHA-256 |
| la máquina de sesión (`mercury/gate/session.c`) y las tablas de cada protocolo | deciden si un mensaje del contrato le toca a su conexión. Verificadas con CBMC dentro de sus cotas (sección 6) |
| la etapa de los largos de RESP (`mercury/resp/resp_wire.c`, dentro del gate) | escrita a mano: arma el registro que juzga el contrato. Si no dice lo mismo que el mensaje, G1 y G2 caen para el slot 3 |
| la etapa de enlace de DNP3 (`mercury/dnp3/dnp3_link.c`, dentro del gate) | escrita a mano: comprueba los CRC y arma el registro que juzga el contrato. Si el registro no dice lo mismo que la trama, G1 y G2 caen para el slot 2 |
| `comic-rs` | genera los reconocedores |
| `lucas_slot_0`, `lucas_slot_2`, `lucas_slot_3` | cada uno abre las cápsulas de su slot para un proceso que no tiene otra forma de recibirlas; si le entrega otra cosa, G1 cae para ese slot |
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

Para G3 se agregan `z_core` (el compositor hasta v1.0) y los dos drivers de
entrada y salida, y nada más: ni `wayland_bridge`, ni el túnel, ni el proxy del
invitado. `z_wm`, que desde v1.1 decide dónde va cada ventana y cuál tiene el
foco, **no** está en el TCB de lo que G3 dice de píxeles y de marcos (no los ve
ni los dibuja), y **sí** en el de a quién le llegan las teclas: sección 3.15.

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
- *Una cápsula lleva hasta 292 bytes* (una trama DNP3 entera) en lugar
  de 260. Es una cota de la implementación: el formato MCP1 no cambió.
- *Contratos.* `sot/mercury_events.h` ganó `SOT_MEV_STATUS_STAGE` y el nombre
  con que se muestra un rechazo de una etapa previa al reconocedor; lo
  anterior no se movió. `sot/evidence.h` solo ganó comentarios. `layout.h`
  ganó el slot 2 y su puerto. `sot/ring.h` no se tocó. Las regiones nuevas
  (flujo, control y ventana del slot 2; flujo y control de su gemelo) tienen
  un solo escritor (I8).

**Qué cambió en el TCB en v0.6.** Nada para G1 a G5, y bastante para la
evidencia.

- *`sotfs` sigue fuera del TCB de G1 a G5, y el SDF no cambió.* No hay PD,
  región ni canal nuevos: sotDB es código dentro de `sotfs`. Lo que sí cambió
  es cómo usa el procesador (espera al disco mirando la cola), y por eso hay
  una invariante nueva, I20, con cuatro defectos plantados: el driver de
  bloques, el gate y la red tienen más prioridad que `sotfs`, su presupuesto es
  menor que su período, y tiene la pila que el motor necesita. Con eso, un
  `sotfs` que espera, se cuelga o entra en pánico no demora a la frontera.
- *La base de confianza de la evidencia creció.* Para creer que un `.mrepro`
  o un blob que entrega `fs` es el que se guardó hay que creerle, además de a
  lo de v0.3: al motor de sotDB (`core/sotdb/src/`, unas 2.300 líneas de Rust
  sin `unsafe`), a su SHA-256 propio, a su frontera con C (`core/sotdb/ffi/`,
  unas 570 líneas, ocho bloques `unsafe` en un archivo), a `store.c`, y a lo
  que `rustc` enlaza de `core` y `compiler_builtins`. Antes era un CRC64 y
  unas 800 líneas de C. A cambio la evidencia tiene lo que no tenía: lectura
  por clave, reemplazo atómico y un hash criptográfico por página desde una
  raíz que se puede anotar.
- *Un pánico del motor detiene a `sotfs`* y nada más: no reinicia, no vuelve a
  escribir. Es una pérdida de persistencia, no de aislamiento.
- *Contratos.* `sot/fs_ctl.h` ganó dos operaciones al final (36 y 37, fijar y
  verificar); las cuatro que había no cambiaron de número ni de argumentos.
  `sot/evidence.h`, `sot/ctl.h` y `sot/ring.h` no se tocaron. Ninguna región
  compartida nueva.

**Qué cambió en el TCB en v1.5: sotWeb.** G1 dice "dentro de su atenuación
vigente", y la atenuación vigente la fija el operador. Hasta v1.4 el operador
era quien tuviera el teclado de la máquina. Desde v1.5 es también **quien tenga
el token del panel**, por la red. Eso agranda lo que hay que creer:

| Hay que creerle a | Qué |
|---|---|
| el token, y la red por donde viaja | va en claro: quien lo ve puede hacer las cinco acciones, entre ellas pasar un slot de `ro` a `rw` o sacar a la frontera del perfil que tenía |
| `sot_web` | no para los datos de los slots (no los alcanza), pero **sí para esas cinco acciones**: el token lo comprueba él. Un `sot_web` comprometido las puede pedir sin token |
| `sotsh_orch` | como antes, y además es quien decide que un pedido del panel está en la lista |
| `sotfs`, por su semilla | ya firmaba la evidencia; ahora de esa semilla sale también el token |
| el navegador del operador | está afuera del sistema. Quien lo controla tiene el token |

Lo que **no** cambia: `sot_web` no está en el camino de ningún mensaje hacia un
slot, no puede leer ni escribir la memoria de nadie, no puede cargar un
programa, no puede falsificar un registro de sotTrace ni la firma de un
paquete, y todo lo que hace queda a su nombre. G2, G3 y G5 no dependen de él.
G4 tampoco: tiene menos prioridad que todos aquellos con los que habla.

El perfil sin escritorio no tiene panel: su `net_stack` es el mismo binario y
no abre el puerto de gestión, porque el SDF no le da esos anillos.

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
- La evidencia frente a quien controla el disco o `sotfs`. El CRC64 de la
  bitácora detecta cortes y daños accidentales; no es una firma. Un registro
  alterado con su CRC recalculado se acepta (la prueba de host lo muestra a
  propósito). En sotDB (v0.6) cada página lleva el SHA-256 en quien la apunta,
  así que un cambio parcial se detecta; pero la raíz no está firmada: quien
  reescribe la zona entera con hashes coherentes arma una base válida. Y
  **volver el disco, o solo el superbloque más nuevo, a un estado anterior no
  se detecta**: no hay contador ni ancla fuera del disco. Nada de lo
  persistido está firmado ni cifrado, y no hay hora: la frontera no tiene
  reloj.
- La evidencia que no llegó a escribirse. Persistir es de mejor esfuerzo: con
  el disco lento, lleno o ausente, o con `sotfs` ocupado en una transacción o
  detenido, el gate descarta y cuenta. Ninguna de las dos zonas recupera
  espacio: cuando una se llena, deja de guardar lo suyo.
- Un deception que resista a un atacante paciente. Las tablas de señuelos no
  tienen estado: quien escribe y relee puede distinguir el señuelo del
  dispositivo. Desde v1.2 los slots señuelo imitan lo básico de la red y demoran
  sus respuestas (sección 3.16); lo que eso no cubre está en la sección 6.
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

Primero el resumen, y después el detalle de cada renglón.

| Pieza | Prueba formal | Verificación acotada | Solo pruebas |
|---|---|---|---|
| Kernel seL4 | existe para otras configuraciones; **no para las dos que usamos** (abajo) | | |
| Microkit, sDDF, libvmm, lwIP | no | no | las nuestras, de punta a punta |
| Topología (SDF) | no | no | `check_sdf.py`: 24 invariantes sobre el mismo archivo que usa Microkit, con 136 defectos plantados en aarch64 y 107 en RISC-V |
| Etapa de enlace de DNP3 | no | **CBMC**: toda trama que el formato admite, en sus 251 largos y con cualquier contenido | corpus de 474 tramas contra un modelo; fuzzing igual en tres arquitecturas |
| Lector de RESP | no | **CBMC**: todo mensaje de hasta 20 bytes | 6.167 mensajes contra un modelo |
| Máquinas de sesión (DNP3 y RESP) | no | **CBMC**: toda secuencia de 6 mensajes | `session_test`, `gate_test`, QEMU |
| Etapa de líneas y cabeceras de HTTP, y su máquina de sesión (v1.3) | no | **CBMC** (v1.4): memoria con todo byte cualquiera hasta 12 bytes (delimitar), 6 (pedido) y 8 (respuesta); y que lo aceptado tiene un solo final posible, en todas las secuencias de hasta 3 cabeceras con valor y cuerpo de un byte cualquiera. Sesión: toda secuencia de 6 mensajes | 7.792 mensajes contra un modelo independiente; 31 defectos plantados; `gate_test`; por la red en QEMU |
| Reconocedores generados por comic | no | no en este árbol | dos front-ends, intérprete y nativo iguales; ver P-02 |
| Anillos (`sot/ring.h`) | no | **CBMC**: con el otro extremo hostil, en anillos de hasta 32 bytes (el sistema usa de 4 a 28 KiB); sin el orden de memoria | cada extremo con los permisos del SDF; QEMU |
| Épocas de conexión (`sot/stream.h`) | no | no | `gate_test`, slot hostil en QEMU |
| Cápsulas (MCP1) | no | **CBMC**: qué se exige para aceptar una, y ningún acceso afuera; la criptografía, abstraída | vectores publicados y negativos |
| Motor de sotDB | no | **Kani**: 26 propiedades de nodos, páginas de libres y superbloque, cada una con sus cotas; las transacciones, no | disco hostil, cortes en cada operación, modelo, fuzzing |
| `mercury_gate` (`gate.c`), Shadow Twin | no | no | `gate_test`, slot hostil en QEMU |
| sotTrace: numerar, encadenar, guardar y exportar (v1.3) | no | **CBMC** (v1.4), con el hash abstraído: con la página de una fuente hostil (3 eventos, su índice cambiando hasta 12 veces por llamada) nada se lee afuera; número siguiente, fuente cierta y el filtro de recientes, como pasos de una inducción desde cualquier estado. Guardar y exportar, no | host (30 comprobaciones y 16 defectos plantados), QEMU, y el paquete verificado fuera del sistema |
| sotWeb: lo que `sot_web` acepta de la red, y el PD entero (v1.5) | no | no | el parser: host, un millón de pedidos rotos bajo ASan y 23 defectos plantados. El PD: por la red en QEMU, con 18 más. La página: en un Chrome sin cabeza, donde lo hay |
| Z Server: lo que `z_core` acepta de la página de un cliente (`zsurface.c`) | no | **CBMC**: toda página, cambiando en cada lectura, y toda región | host, slot hostil en QEMU |
| Z Server: la escena de `z_wm`, a qué le pega el puntero y la copia final de píxeles | no | **CBMC**: escenas de hasta 12 superficies al validar y 8 al buscar a qué le pega el puntero (v1.4; antes 6 y 4), pantalla de 4x3 | host y QEMU |
| Z Server: la política (`wm.c`), el reinicio de `z_wm`, captura y portapapeles | no | no | host y QEMU, con `z_wm` muerto y colgado |
| El resto de `z_core` y el puente Wayland | no | no | host y QEMU, con programas de verdad |
| LucAs, dAVE, el VMM de sotHyper | no | no | host y QEMU |
| Slots señuelo: huella de red, demora y excepciones (v1.2) | no | no | host, y en QEMU desde el otro extremo del cable |
| Criptografía (Ed25519, SHA-256, SHA-512) | no | no | vectores publicados, y un verificador aparte en Python |
| Evidencia firmada e imágenes de programa | no | no | host y QEMU |

Los casos y las cotas exactas de cada columna del medio están al final de esta
sección, por versión. "Acotada" quiere decir eso: dentro de esas cotas, todas las
entradas; fuera de ellas, nada.

**Nada del código de este repositorio está verificado formalmente.** Desde
v0.7 una parte chica tiene *verificación acotada*, que es otra cosa: una
herramienta recorrió todas las entradas dentro de unas cotas. Cuál, con qué
cotas y qué queda afuera está al final de esta sección.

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

Y las dos que usa Clementina desde v0.5:

| Clementina v0.5 | AArch64 | RISC-V |
|---|---|---|
| Kernel | seL4 16.0.0 binario del SDK de Microkit 2.3.0, sin modificar | el mismo SDK, sin modificar |
| Configuración | `qemu_virt_aarch64`, EL2, **MCS**, un núcleo, variante **debug** | `qemu_virt_riscv64`, modo S, **MCS**, un núcleo, **con coma flotante**, sin extensión H, variante **debug** |
| ¿Hereda la prueba? | **No.** | **No.** |

En AArch64 no la hereda por tres razones independientes: Microkit usa siempre
MCS, cuya prueba para AArch64 no está terminada; QEMU `virt` no es una
plataforma verificada; y la variante debug agrega llamadas de depuración que
quedan fuera de toda prueba. Además, las pruebas de seL4 asumen correctos el
código de arranque, el ensamblador, el hardware y el DMA, y ninguna
configuración verificada cubre IOMMU.

**En RISC-V tampoco, y conviene decirlo con el mismo cuidado**, porque es la
arquitectura donde la puerta está más cerca. Lo que dice la documentación de
seL4 (las dos páginas de arriba, leídas el 2026-12-30) y lo que dice la
configuración del kernel que trae el SDK
(`board/qemu_virt_riscv64/debug/include/kernel/gen_config.h`):

| | Configuraciones `RISCV64` verificadas | El kernel de Clementina en RISC-V |
|---|---|---|
| Plataforma | Ariane, Banana Pi BPI-F3, Cheshire, HiFive Premier P550, HiFive Unleashed, PolarFire Icicle, Star64, Rocketchip (dos variantes) | **QEMU `virt`**, que no está en esa lista |
| Coma flotante | **no** | **sí** (`CONFIG_HAVE_FPU`, extensiones F y D) |
| Modo hipervisor | no | no (coincide) |
| Planificador | clásico; MCS figura aparte, como verificación "en curso" | **MCS** (`CONFIG_KERNEL_MCS`) |
| Variante | sin depuración ni impresión | **debug**, con impresión por el kernel |
| Propiedades | corrección funcional a nivel de C (sin fast path), integridad y confidencialidad | ninguna heredada |

Son cuatro razones, cada una suficiente por sí sola: la plataforma, la coma
flotante, MCS y la variante debug. Sobre MCS hay que ser preciso, porque es la
frase que más invita a exagerar. La hoja de ruta dice "C verification
completed for RISC-V" para las extensiones MCS; la página de configuraciones
verificadas, el mismo día, sigue describiendo las configuraciones con MCS como
"ongoing MCS verification" y no les atribuye integridad ni confidencialidad.
Lo que se puede afirmar es eso y nada más: que la prueba de corrección
funcional de MCS para RISC-V está anunciada como terminada, para una
configuración que no es esta.

**Lo que no se pudo confirmar**, y por eso no se afirma: qué versión de seL4
y qué opciones exactas cubre esa prueba de MCS (el archivo
`RISCV64_MCS_verified.cmake` no está en el SDK, que trae el kernel ya
compilado); si el kernel 16.0.0 del SDK coincide con el código que se
verificó; y si alguna de las placas RISC-V del SDK de Microkit se puede
construir, con MCS, en una configuración verificada. La variante `release`
del SDK para esta placa apaga la depuración y la impresión, pero sigue siendo
QEMU `virt`, con coma flotante: tampoco hereda.

Lo que cambia con v0.5 no es que algo quede verificado: es que el sistema
**ya corre** en la arquitectura donde eso puede pasar primero, y que lo que lo
separa de una configuración verificada está fuera de este repositorio (la
placa y las opciones del kernel del SDK), no adentro.

Lo que sí se conserva es la *elegibilidad*: el kernel es el binario de
upstream, sin un solo parche, en las dos arquitecturas. Cuando la prueba de
MCS para AArch64 esté completa, un sistema Microkit sobre una placa verificada
podrá apoyarse en ella sin que haya que cambiar este repositorio. Para RISC-V
esa puerta está más cerca, y fue el motivo para llevar el sistema a `rv64gc`
(P-08, hecho en v0.5 sobre QEMU).

Lo que el proyecto tiene en lugar de pruebas formales es evidencia de otro
tipo, con su alcance a la vista:

- Los dos front-ends de comic dan salidas idénticas byte a byte, y los cuatro
  backends coinciden sobre corpus generados (`tests/langsec.sh`), también
  para los dos contratos de DNP3. Lo escribió el mismo autor: un malentendido
  compartido de la especificación no se detecta.
- CBMC cerraba seguridad de memoria del reconocedor C para tres contratos en
  MercuriOS. Desde v0.7 se corre acá, en su contexto, el de las cápsulas
  (`mcp1_envelope`); los de Modbus y los de DNP3, no.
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
  - **La secuencia `SELECT` → `OPERATE`.** *(Hecha en v0.8.)* Hasta v0.7 cada
    pedido se juzgaba solo y un `OPERATE` pasaba aunque no hubiera habido
    `SELECT`.
  - **Las respuestas no solicitadas**, su confirmación y las funciones que
    las habilitan. Una respuesta no solicitada del slot se corta y se cuenta.
  - **El modo confirmado de la capa de enlace y sus tramas de gestión**
    (`RESET_LINK_STATES`, `TEST_LINK_STATES`, `REQUEST_LINK_STATUS`, `ACK`,
    `NACK`). *(`REQUEST_LINK_STATUS` pertenece desde v0.8.)* Hasta v0.7 un
    maestro que sondeaba el enlace para mantener viva la conexión TCP, como
    recomienda la norma, se quedaba sin ella en hardening. Las demás siguen
    afuera: admitirlas es escribir la máquina de estados del enlace.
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
  aarch64. v0.5 lo confirmó: se compilaron para RISC-V sin tocar una línea.

**Lo que agrega v0.5, y sus límites.** Una segunda arquitectura, y ninguna
prueba formal más que antes (la tabla del principio de esta sección dice por
qué el kernel de RISC-V tampoco hereda la suya). Lo que hay:

- *El mismo sistema, comprobado como el mismo.* `tests/check_sdf.py` compara
  el SDF de RISC-V con el de AArch64 PD por PD (R1): mismos mapeos, canales,
  prioridades y presupuestos. Lo que puede diferir está enumerado: el slot 1,
  dónde está cada dispositivo, los registros del reloj y quién le da al
  driver de GPU la dirección de sus registros. Es una comparación de dos
  archivos escritos a mano, no una derivación de uno a partir del otro.
- *Cada SDF contra su máquina.* Dónde está cada transporte virtio, con qué
  IRQ y con qué disparo, cuál es el reloj, y que el DMA cae en RAM que el
  kernel no administra, se comprueba contra el device tree de la placa
  (B1 a B3), con defectos plantados en las dos. El device tree es el que trae
  sDDF y, si está instalado, el que genera el propio QEMU. Es un chequeo
  contra la descripción de la máquina, no contra la máquina.
- *LucAs en RISC-V atiende las mismas 17 llamadas*, leídas de sus cuatro
  binarios `riscv64`, y sus dos invitados corren como procesos Linux bajo
  `qemu-riscv64` haciendo solo esas. Eso dice que el servidor y los invitados
  se entienden con la ABI de Linux de esa arquitectura en los casos que las
  pruebas ejercitan; la falta `UnknownSyscall` del `ecall` se probó en QEMU,
  no en un procesador.
- *El corte vertical corre de punta a punta en QEMU `virt` RISC-V*: los dos
  slots LucAs, los dos protocolos, Shadow Twin con sus dos gemelos y su
  watchdog, los cupos, el escritorio y la persistencia entre arranques
  (`tests/smoke_qemu.py`, `tests/persist_two_boots.py`, las mismas pruebas
  que en AArch64, con lo del slot 1 informado como omitido).
- *Lo que no hay en RISC-V.* **sotHyper**: libvmm 0.2.0 solo tiene AArch64 y
  x86-64, y el kernel del SDK para esta placa no trae la extensión H. No se
  inventó un reemplazo: el slot 1 no existe ahí, y con él faltan el cliente
  Wayland real y todo lo que se prueba a través de sus ventanas (arrastre,
  apilado, segunda ventana). `wayland_bridge` se sigue probando en el host,
  con el cliente compilado para `riscv64`, pero ningún PD de esa imagen lo
  enlaza.
- *El reloj no es el mismo.* En AArch64 `timer_driver` usa el temporizador
  genérico de la CPU; en RISC-V, el RTC goldfish, un dispositivo de QEMU sin
  equivalente en hardware. Solo lo usa `net_stack` para lwIP. El tiempo de
  Shadow Twin (`shadow_tick`) no cambió: sale de la planificación de MCS.
- *DMA.* Sigue sin IOMMU en las dos. En RISC-V las regiones de dirección
  fija están por encima de los 4 GiB: los drivers de red y de bloques de sDDF
  y el de entrada, propio, trabajan con esas direcciones en QEMU, y no se
  probó ninguna otra cosa. Las de la GPU no tienen dirección fija: Microkit
  las toma de la RAM del kernel, por debajo de los 4 GiB, igual que antes.
- *Se probó en QEMU 11.1.4 con emulación TCG, en una máquina.* Ningún
  hardware RISC-V. Las mediciones de la sección 9 son de esa emulación.

**Lo que agrega v0.6, y sus límites.** sotDB dentro de `sotfs`. **Nada de
esto está verificado formalmente** (partes del motor tienen verificación
acotada desde v0.7; su frontera con C y `store.c`, no). Lo que hay son pruebas, y esto es lo que
cubren y lo que no.

- *El motor.* Rust `no_std` con `#![forbid(unsafe_code)]`: que no lee ni
  escribe fuera de rango lo da el lenguaje para todas las ejecuciones; todo lo
  demás (que el commit es atómico, que no pierde ni inventa claves, que
  detecta toda página dañada) son pruebas de host: un disco simulado que entre
  barreras pierde, reordena o rompe escrituras, con un corte en cada operación;
  un modelo de referencia; corrupción de cada página; fuzzing propio sin guía
  de cobertura; y 15 defectos plantados que la batería tiene que detectar
  ([core/sotdb/README.md](../core/sotdb/README.md)). La batería corta está en
  `make test`; la larga y los defectos plantados se corren a mano.
- *La frontera con C.* Ocho bloques `unsafe` en `core/sotdb/ffi/raw.rs`,
  contados por una prueba. Que sean correctos depende de que `sotfs` cumpla el
  contrato de `sotdb.h` (punteros, longitudes, un solo hilo), y eso se revisó
  leyendo, no con una herramienta: Miri no está instalado.
- *El almacén* (`store.c`) se prueba en el host con el motor de verdad: una
  falla en cada operación del dispositivo, en tres variantes (corte con la
  escritura perdida, corte con la escritura a medias, falla pasajera), deja el
  estado anterior entero o el nuevo entero; un bit cambiado en cada página
  nunca entrega un dato incorrecto.
- *Dos lecturas independientes del formato de sotDB*: el verificador en Rust
  de la batería del motor, y `tests/sotfs_image.py` en Python, que se prueba
  contra una base escrita por el motor (misma raíz, y rechaza un bit cambiado
  en cada página del árbol) y con la que las pruebas de QEMU leen el disco.
  Las dos, y el motor, las escribió el mismo autor.
- *`barrier` no es una promesa del medio.* sotDB supone que, cuando `barrier`
  vuelve, lo escrito es estable. `sotfs` manda un pedido de vaciado y espera su
  respuesta, pero no se comprobó ni se afirma que ese pedido tenga efecto en
  el medio. La durabilidad que hay es la de v0.3, página por
  página: el dispositivo dio la escritura por completa y al releerla devolvió
  lo mismo. Se probó matando a QEMU con una transacción a medio escribir (al
  reabrir está la última generación confirmada, entera, en las dos
  arquitecturas). **No se probó, y no se afirma nada, ante un corte de energía
  del anfitrión ni sobre hardware**: ahí puede faltar la última transacción o
  quedar un superbloque que apunta a páginas que no llegaron, cosa que se
  detecta al leer y no se repara.
- *El rollback completo del disco sigue sin detectarse*, y el de un solo
  superbloque tampoco: se abre una generación anterior coherente y `fs verify`
  la da por buena. Lo dejan asentado una prueba de host y una de QEMU. La raíz
  que muestra `fs verify` identifica el contenido; compararla con una anotada
  en otro lado es la única defensa y es manual. No hay firma (queda para la
  evidencia firmada de más adelante).
- *`fs verify`* recorre el árbol de claves, no la cadena de páginas libres
  (que se verifica al usarla), y cuesta una bajada desde la raíz por clave.
- *Un disco con el formato de v0.3 a v0.5 no se migra*: no se monta y no se
  toca (probado en el host y en QEMU: ni un byte escrito).
- *La espera síncrona al disco* se apoya en la planificación de MCS (ceder el
  procesador hasta el período siguiente). En QEMU cada operación de sotDB
  esperó un período de 10 ms. No se midió en otro lado, y con un disco que no
  contesta `sotfs` tarda unos 5 segundos en darlo por perdido.
- *La pila.* El camino entero de sotDB usó unos 10 KiB de los 64 KiB del PD,
  medido en el host (x86-64) con la misma biblioteca; no se midió en el
  binario del PD.
- *Se probó en QEMU 11.1.4 con emulación TCG, en una máquina*, en las dos
  arquitecturas.

**Lo que agrega v0.7, y sus límites.** Verificación acotada de lo que está
escrito a mano en la frontera y del motor de sotDB, y tres defectos menos.
**Sigue sin haber ninguna prueba formal.** La diferencia importa: CBMC y Kani
exploran *todas* las entradas dentro de unas cotas, no una muestra como una
prueba, pero fuera de esas cotas no dicen nada, y miran el código fuente con su
propio modelo de la máquina, no el binario ni el compilador. Se corren con
`make verify`, aparte de `make test`; las herramientas están fijadas en
`third_party/verify.lock`.

| Qué | Con qué | Qué se comprobó | Con qué cotas |
|---|---|---|---|
| `mercury/dnp3/dnp3_link.c` | CBMC 6.11.0 | ningún acceso fuera de los buffers, que miden lo justo, y ninguna cuenta desborda; la delimitación no pasa de lo que hay; desarmar una trama y rearmarla da la misma, CRC incluidos | **todas** las tramas que el formato admite: los 251 largos de datos de usuario, con cualquier contenido |
| `sot/ring.h` | CBMC | con el otro extremo hostil (su índice vale cualquier cosa, y otra en cada lectura): ningún acceso afuera, nadie escribe la región ajena, un índice imposible se descarta; y entre dos extremos honestos, FIFO | anillos de hasta 32 bytes de datos (23 para FIFO). El sistema usa de 4 a 28 KiB |
| cápsulas MCP1 (`capsule_open.c`, `capsule_seal.c` y el reconocedor generado) | CBMC | ningún acceso afuera; qué se exige para aceptar; que un rechazo no cambia la secuencia; y que lo sellado se abre | cápsulas de cualquier largo hasta el máximo más 8 bytes. **Ed25519 y SHA-256 abstraídos**: de ellos no se afirma nada |
| el motor de sotDB (`format.rs`, `io.rs`, `node.rs`, `wide.rs`, `freelist.rs`, `superblock.rs`) | Kani 0.69.0 | ningún pánico ni desborde al leer bytes cualesquiera; qué cumple un nodo, una página de libres o un superbloque que se acepta; que partir un nodo deja dos mitades válidas; las dos reglas de reciclado de páginas; y que el asignador conserva su invariante | la partición, para **cualquier cantidad de entradas**; las reglas de reciclado y la lectura de enteros, para todos los valores; el resto, nodos de 2 o 3 entradas y claves de 1 o 2 bytes. La tabla completa está en [core/sotdb/README.md](../core/sotdb/README.md) |

Cada arnés dice en su encabezado qué comprueba, y cada familia tiene defectos
plantados que tiene que encontrar (`make verify-mutants`: 25 de CBMC y
16 de Kani). Un caso que se queda sin tiempo o memoria cuenta como falla.

Lo que esto **no** dice:

- *El orden de la memoria.* CBMC modela una memoria secuencialmente
  consistente. Que las barreras de `sot/ring.h` alcancen en AArch64 y en RISC-V
  no lo comprueba ninguna herramienta acá; lo sostienen la lectura del código y
  que las pruebas corren en las dos.
- *Los anillos de verdad.* El código es el mismo para cualquier capacidad y toda
  posición se enmascara con ella, pero que lo comprobado con 32 bytes valga con
  28 KiB es un argumento, no un resultado.
- *El resto de la frontera.* `gate.c`, los descriptores de protocolo, los
  señuelos, LucAs, el VMM, Shadow Twin, `store.c` y la frontera de sotDB con C
  tienen pruebas y nada más.
- *Que DNP3 esté bien entendido.* Desarmar y rearmar son inversas; que el CRC
  sea el de la norma lo dicen dos valores publicados.
- *El motor de sotDB entero.* `db.rs` (transacciones, commit, propagación),
  SHA-256 y la frontera con C no pasaron por Kani; ni nodos con más entradas
  que las de la tabla. Varias funciones se reemplazan por otra que permite lo
  mismo o más; que el reemplazo sea válido es un argumento escrito al lado.

Los tres defectos:

- *El asignador de páginas de sotDB se quedaba sin lugar.* Lo encontró Kani, y
  es la clase de cosa para la que sirve: el arnés necesitaba suponer algo que
  el motor no garantizaba. Después de cientos de cambios chicos con una
  generación fijada (`fs snapshot`), un cambio grande fallaba con un error
  interno aunque el disco estuviera casi vacío. No dañaba nada: la transacción
  se abortaba y lo confirmado seguía entero. Está arreglado, con su regresión.
- *La carrera al reusar un lugar está cerrada.* Un registro que llegaba tarde,
  de una conexión anterior, se aplicaba a la que ocupaba el lugar en ese
  momento. Cada conexión lleva ahora una época (`sot/stream.h`) y lo que viene
  con otra se descarta. Vale entre `net_stack` y el gate, y entre el gate y los
  tres slots. La época no autentica: un slot puede mentir sobre las suyas, y
  solo se perjudica a sí mismo.
- *Un slot comprometido se prueba en el sistema de verdad.* Hasta v0.6 solo en
  el host. `tests/hostile_slot_qemu.py` pone un PD hostil en el lugar del slot
  2, con las mismas capacidades, y lo hace atacar al gate, al compositor y a
  `sotsh` de trece maneras; los demás slots siguen contestando y, cuando
  escribe donde el SDF no lo deja, falta él solo. **Es una lista de ataques
  elegidos a mano, no una búsqueda**: que no haya otro camino lo dicen las
  invariantes del SDF. Tampoco mide canales laterales. Con el anillo lleno sin
  parar, el pedido más lento de un vecino tardó menos de 0,2 s; es una medición
  en QEMU con la máquina libre, no una garantía de tiempo.

**Lo que agrega v0.8, y sus límites.** Estado de sesión acotado, un tercer
protocolo y verificación acotada de las dos cosas. Tampoco acá hay pruebas
formales.

| Qué | Con qué | Qué se comprobó | Con qué cotas |
|---|---|---|---|
| la tabla de sesión de DNP3, con el motor que la interpreta | CBMC | un `OPERATE` pasa **si y solo si** antes hubo su `SELECT`, con la misma marca y la misma clave, después su confirmación, y ningún otro pedido en el medio | toda secuencia de 6 mensajes de cualquier clase |
| la tabla de sesión de RESP | CBMC | ningún pedido pasa con otro sin contestar, y ninguna respuesta sale si no es de la clase del pendiente | toda secuencia de 6 mensajes |
| el motor (`session.c`) | CBMC | ningún acceso fuera de la tabla ni de la clave; lo que ninguna regla nombra no pasa | cualquier tabla de 3 reglas; claves de hasta 6 bytes, y las que no entran |
| `mercury/resp/resp_wire.c` | CBMC | ningún acceso fuera del mensaje ni del registro; delimitar y reconocer no se contradicen | cualquier mensaje de hasta **20 bytes**; el contrato admite hasta 292 |

- *Lo que se verificó es la máquina, no el protocolo.* Que `proto_dnp3.c` arme
  bien el evento de cada mensaje (qué es la secuencia, qué son los objetos) lo
  sostienen 17 casos de `gate_test.c` y lo que se ve en QEMU, no una
  herramienta.
- *No hay tiempo.* La norma de DNP3 le pone un plazo a la selección. El gate no
  tiene reloj: el plazo lo sigue haciendo cumplir la estación.
- *Es más estricto que la norma en un caso.* Una estación contesta de nuevo un
  `OPERATE` repetido, por si se perdió la respuesta. Acá el segundo no pasa,
  porque su `SELECT` ya se usó. Sobre TCP una respuesta no se pierde sin que se
  pierda la conexión, así que en la práctica no debería importar.
- *RESP sin encadenar.* Un cliente que manda varios comandos sin esperar se
  queda sin conexión. Redis lo permite y es una forma común de usarlo.
- *RESP es un subconjunto chico*, de RESP2: sin transacciones, sin
  suscripciones, sin arreglos en las respuestas, sin autenticación. Las claves
  y los valores son bytes opacos: el contrato acota su largo, no su contenido.
- *El legado de RESP es en parte nuestro.* El lector es hiredis sin modificar;
  los comandos y el almacén los escribimos para esto. El hallazgo de Shadow
  Twin sale de cómo el lector entrega lo que lee, no de un servidor de verdad.
- *Las respuestas de la secuencia no se auditan con el gemelo.* Un gemelo recién
  arrancado no sabe qué hubo antes: de lo que la sesión corta solo se vuelve a
  juzgar el contrato.
- *El modelo independiente es del mismo autor.* `tests/resp_vectors.py` juzga
  6167 mensajes con otra técnica que el lector en C, y coinciden en todos. Un
  malentendido compartido de RESP no se vería.

**Lo que agrega v0.9, y sus límites.** Nada de esto se verificó con una
herramienta: lo sostienen pruebas, con defectos plantados donde se dice.

- *dAVE cubre servicios de consola y red hechos para él, no Windows.* 20
  funciones; ni ventanas, ni la biblioteca de C de Microsoft, ni hilos, ni
  archivos, ni x86. El programa que corre lo escribimos para esto: no se probó
  ningún ejecutable de terceros, y es de esperar que casi ninguno arranque. El
  detalle está en [su README](../execution/dave/README.md).
- *Qué programas de Linux corren en el escritorio.* Se probaron dos, `havoc` y
  `swayimg`. No se probó ninguno hecho con GTK, Qt o SDL, y a los primeros dos les
  faltan interfaces del compositor (popups, `wl_output`, subsuperficies).
  Tampoco hay portapapeles entre programas, ni aceleración, ni sonido.
- *Es lento.* Los píxeles cruzan una consola virtio. No se midió. Alcanza para una
  terminal o una imagen; no para video.
- *Tres clientes por nanoVM, y es un número fijo*: cada uno pide sus regiones en
  el SDF.
- *Los tres clientes comparten la nanoVM.* El compositor los separa entre sí; el
  Linux de adentro, no. Quien lo compromete los tiene a los tres.
- *El contador de evidencia no es un ancla.* Sirve si alguien afuera verificó un
  paquete antes y se acuerda. Un disco devuelto a un estado que nadie vio no se
  nota, y un TPM o una memoria a prueba de retroceso, que lo resolverían, no hay.
- *Un número puede saltearse*: si la máquina se corta entre confirmarlo y
  firmarlo, ese paquete no existe. El verificador lo dice como faltante, no como
  retroceso.
- *Las claves de desarrollo son públicas.* Sin un directorio `keys/` propio, las
  semillas `sotfs` e `images` se derivan de un texto que está en este repositorio:
  cualquiera firma. `sotfs` lo dice en cada paquete.
- *Una imagen vieja y bien firmada se acepta.* El slot informa la versión que
  carga y no recuerda la que hubo.
- *Lo que se carga desde sotDB son los programas de los slots 3 y 4.* Los demás,
  y todos los contratos, siguen dentro de la imagen del sistema. El gemelo del
  slot 3 corre siempre el del sistema: si se carga otra versión, los diferenciales
  comparan dos versiones distintas.
- *Las imágenes no entran por la red ni por la consola*: se escriben en el disco
  con la máquina apagada (`tools/sotfs_put.c`).

**Lo que agrega v1.0, y sus límites.** Nada que corra: un cierre.

- *Los contratos están congelados* ([COMPATIBILITY.md](COMPATIBILITY.md)), y una
  prueba compara lo que ven los compiladores con lo anotado. Compara tamaños,
  lugares y valores, no significados: un campo que pasa a querer decir otra cosa
  no se nota.
- *El fuzzing de `dnp3_link.c` es acotado*: 12 millones de vueltas con semillas
  fijas, con el mismo resultado en el host, aarch64 y riscv64. En las dos últimas,
  bajo la emulación de usuario de QEMU, no sobre seL4.
- *El estrés de reinicios de sotHyper vale sin conexiones entrando.* El límite que
  dice [su README](../execution/sothyper/README.md) sigue: si llegan mientras el
  invitado arranca, puede quedar sin red hasta el próximo reinicio.
- *Todo se probó en QEMU.* En ninguna placa.

**Lo que agrega v1.1, y sus límites.** Z Server: verificación acotada de lo que
`z_core` le cree a un cliente y a `z_wm`, y pruebas de lo demás.

| Qué | Con qué | Qué se comprobó | Con qué cotas |
|---|---|---|---|
| `zsurface.c` | CBMC | con la página del cliente devolviendo **un valor distinto en cada lectura**: si se acepta, el índice de buffer existe, `offset + stride * height` entra en la región sin que ninguna cuenta dé la vuelta, y el daño queda adentro. Con la página quieta, se acepta si y solo si es válida | toda página y toda región. "Todo píxel cae adentro" se comprueba además tal cual hasta 64 de lado; para más, sale de lo anterior por aritmética |
| `zscene.c` | CBMC | de cualquier escena queda una vista con índices válidos, sin repetidos, rectángulos dentro de sus topes y un foco que existe | escenas de hasta **12** superficies (v1.4; antes 6), y de 8 para el puntero; el sistema usa 32 |
| `scene.c` (a qué le pega un punto) | CBMC | nada, o la ventana visible más alta que lo contiene; la barra no es de nadie; el puntero es de un cliente solo sobre el contenido con foco | vistas de **4** ventanas |
| `decor.c` (la copia final) | CBMC | con un buffer que `zsurface.c` aceptaría, una ventana donde `zscene.c` la deja y un recorte cualquiera: toda lectura cae en la región del cliente y toda escritura en la pantalla | pantalla de hasta **4x3**, región de hasta 256 bytes |

16 defectos plantados, todos detectados; entre ellos, volver a leer un campo de
la página después de validarlo.

- *El anti-TOCTOU está verificado en `zsurface.c`, no en quien lo usa.* Que
  `core_main.c` lea píxeles solo según la copia validada es lectura del código
  (un lugar: `describe_window`) y lo que hace el slot hostil en QEMU.
- *Las cotas de la escena son chicas.* El código es el del sistema y las cuentas
  no dependen del tamaño, pero que valga con 32 ventanas y 1280x800 es un
  argumento, no un resultado.
- *La política no está verificada.* `wm.c` tiene pruebas. Y un `z_wm`
  comprometido puede llevar el foco a otra ventana, esconder ventanas o no
  contestar: no lee ni dibuja nada, se ve en el borde y en la barra, y
  `Super+Esc` lo deshace. No se impide.
- *El contador par/impar no es una barrera de memoria.* CBMC modela la escena ya
  copiada. Que la copia de una página que otro PD escribe salga entera lo
  sostiene el protocolo (se relee el contador) y, en un solo núcleo, que `z_wm`
  no corre mientras `z_core` copia.
- *El reinicio de `z_wm` supone que `z_wm` vuelve a arrancar.* Si su imagen
  estuviera rota fallaría de nuevo, y `z_core` lo reiniciaría sin fin, una vez
  por falta o cada dos segundos; no hay tope ni aviso más que el del serie.
- *La captura señuelo cubre la pantalla, no otros canales.* Un invitado puede
  saber que está confinado por muchas otras vías. Y la piden los slots que tienen
  región de captura (0 y 2): un programa de la nanoVM no tiene cómo.
- *El portapapeles es de `sotos-term`.* Los programas Wayland de la nanoVM no
  llegan a él.
- *Los dominios 3 y 4 no tienen cliente.* Están en el contrato y en las pruebas
  de host.
- *Los ganchos de prueba están en la imagen*: `Super+F11` y `Super+F12` hacen
  fallar y colgarse a `z_wm`. Solo el teclado los alcanza.

**Lo que agrega v1.2, y sus límites.** Realismo para los slots señuelo. **Nada
de esto está verificado formalmente ni con verificación acotada**: son pruebas,
de host y en QEMU.

Qué vectores de reconocimiento cubre, y solo en los slots señuelo:

| Vector | Qué se hace | Con qué se comprobó |
|---|---|---|
| TTL inicial | el del perfil, en todo segmento de una conexión | en el cable, en QEMU |
| Ventana, MSS y opciones del SYN-ACK | las del perfil, y solo las opciones que el par ofreció | en el cable, con tres SYN distintos; todas las combinaciones, en host |
| Escala de ventanas | si se acuerda, se cumple en los dos sentidos | en el cable |
| Tiempo de respuesta | una demora acotada que depende del contenido | en el cable, en el perfil `plc` y con el gate contestando: cada respuesta sale a su hora con menos de un milisegundo de error; la función, en host |
| Códigos de excepción | los del equipo que la tabla describe | en el cable, con el gate en deception |
| Captura de pantalla | un cuadro creíble en vez de un error (v1.1) | host y slot hostil en QEMU |

Y lo que **no** cubre. Quien mire cualquiera de estas cosas distingue el señuelo:

- *Hay una sola dirección IP para todos los slots* (hasta v1.3, que le da una a
  cada señuelo: ver más abajo). Un puerto cerrado contesta
  con el TTL de la pila (255) y no con el del señuelo, igual que el RST de una
  conexión que la pila no conoce, y los puertos de producción de la misma
  dirección contestan con otra huella. Un equipo real no tiene dos pilas. La
  prueba lo comprueba como límite.
- *Marcas de tiempo, identificador de IP, ECN, y las sondas raras* (segmentos
  sin banderas, con FIN solo, a puertos cerrados, UDP, ICMP): contesta la pila
  de abajo, tal cual. Un Linux contestaría marcas de tiempo; el perfil `linux`
  no. Una herramienta que haga la batería completa de sondas no se lleva la
  respuesta de un Linux.
- *La ventana del SYN-ACK es de fachada.* La pila sigue recibiendo en 11680
  bytes: los segmentos siguientes anuncian esa ventana, no la del perfil.
- *Los números de cada perfil son los típicos de esa clase de pila, no medidas.*
  Ninguno se comparó con un equipo real, y el `plc` y la terminal de nivel del
  slot 4 son equipos de ejemplo. El perfil `windows` no está asignado a ningún
  slot: tiene pruebas de host y ninguna en el cable.
- *La demora no imita la carga de un equipo.* Depende solo del contenido de la
  respuesta: quien repite un pedido ve siempre el mismo tiempo, y un equipo real
  no es tan parejo. La del perfil `linux` (de 0 a 3 ms) no se midió en el cable;
  en RISC-V, que no tiene slot 4, no hay ninguna medida. Es un mínimo: con el
  sistema ocupado tarda más. Y se suma a lo que tarde el slot: en QEMU el
  programa de un slot tarda de 70 a 130 ms en contestar, y ahí la demora del
  perfil no es lo que se nota.
- *Las excepciones fieles son de Modbus.* DNP3 y RESP siguen con sus tablas de
  v0.8. Y siguen sin estado: quien escribe y relee ve el valor de la tabla.
- *Nada de lo que corre adentro de un slot se disfraza.* Lo que un programa ve
  desde adentro de sotHyper (el hardware virtual, los relojes, lo que delata a
  una máquina virtual) o de dAVE y LucAs (las pocas funciones de una ABI
  congelada, las que faltan) lo delata, y no se toca: sería agrandar lo que hay
  que auditar.
- *El perfil del gate sigue siendo uno para toda la frontera.* Poner en
  deception al señuelo pone también a los slots de producción a contestar
  señuelos a lo rechazado, como desde v0.2. Separarlo por slot cambia lo que
  hacen hoy los slots 3 y 4 en hardening, y no se hizo.
- *`net_stack` no es de confianza, y esto no lo cambia.* Todo lo de arriba es
  apariencia: si `net_stack` estuviera comprometido la perdería, y nada más. Lo
  que entra al gate es lo mismo que antes.

**Lo que agrega v1.3, y sus límites.** Un registro único de lo que pasó, un
protocolo de texto y una dirección por señuelo. **Nada de esto está verificado
formalmente ni con verificación acotada**: son pruebas, de host y en QEMU.

*sotTrace.* Qué prueba un paquete forense que verifica, y qué no:

| Prueba | No prueba |
|---|---|
| Que esos registros los firmó `sotfs` con su clave, y que son todos los que dice la firma | Que la clave sea secreta: la de desarrollo es pública (como desde v0.9) |
| Que ninguno se cambió, se sacó ni se reordenó después de que `sot_trace` lo armó | Que `sot_trace` haya anotado todo lo que pasó, ni que lo que anotó sea cierto |
| De qué generación y raíz de sotDB salieron | Que esa generación sea la última: un disco vuelto atrás da un paquete válido y más viejo |
| Cuántos eventos se perdieron, cuando se perdieron | Qué decían |

Con más detalle:

- *Integridad, no completitud.* La cadena empieza en `sot_trace`. Un evento que
  su fuente no escribió, o que `sot_trace` no leyó, no está, y nada lo delata.
  Las fuentes no firman: hay que creerle a `sot_trace` qué leyó y de qué página.
  Las cuatro fuentes ya eran de confianza; `sot_trace` y `sotfs` lo son para lo
  que diga el registro, y para nada más (no tocan el tráfico).
- *Se puede perder, y se dice.* `sot_trace` lee cada 100 ms. Cada fuente guarda
  sus últimos 511 eventos: si escribe más que eso entre dos lecturas, los pisa.
  Queda un registro `PERDIDOS` con la cantidad. Lo mismo si `sotfs` no da
  abasto: `sot_trace` deja de leer hasta que haya lugar.
- *No hay rotación ni cupo.* Cada mensaje aceptado son 112 bytes más en sotDB,
  y cada señuelo, además, su carga entera. Con tráfico sostenido la zona se
  llena, y quien ataca puede llenarla a propósito a fuerza de señuelos. Cuando
  se llena, lo nuevo no se guarda, `sotfs` lo cuenta, y el paquete que se
  exporte después tiene un salto que el verificador informa como falla.
- *El orden entre fuentes es el de lectura.* Dentro de una fuente el orden es el
  real. Entre dos fuentes, dos eventos del mismo tic de 100 ms pueden quedar en
  el orden contrario al que pasaron.
- *No hay hora.* El sistema no tiene reloj de pared. Hay número de montaje,
  número dentro del arranque y posición en sotDB.
- *La raíz Merkle va firmada, no recalculada.* El verificador no tiene el disco.
  Sirve para comparar un paquete con otro, o con lo que muestra `fs status`. Y
  a diferencia de `verify_evidence.py`, este verificador no lleva memoria
  propia: no avisa de un retroceso.
- *Sale por el puerto serie de depuración*, que comparten todos los procesos y
  el kernel. Un renglón puede llegar cortado por el de otro. El verificador
  vuelve a unir los pedazos cuando puede; cuando no, dice que el paquete no
  vale. No da por bueno uno malo; puede dar por malo uno bueno.
- *`trace tail` y `trace slot` muestran poco:* los que entran en una respuesta
  (unos doce renglones) de los últimos 128 que hay en memoria. Lo demás está en
  sotDB y sale con `trace export`.
- *Lo que se guarda es tráfico.* Los primeros 32 bytes de cada mensaje aceptado
  o rechazado y, de los señuelos, el mensaje entero: en claro, en el disco. En
  deception, con un slot en solo lectura, eso incluye lo que mande un usuario
  legítimo que escriba.

*HTTP.* Lo que se afirma es sobre la frontera: **no entrega al slot un mensaje
que se pueda leer de dos maneras**, y lo comprueban un corpus contra un modelo
independiente, 31 defectos plantados y la prueba por la red. No hay una prueba
formal de eso, ni CBMC ni fuzzing de la etapa todavía. Y el subconjunto es
chico, a propósito:

- *Un mensaje entero mide a lo sumo 292 bytes*, cabeceras y cuerpo. No entra el
  pedido de un navegador: sirve para clientes de máquina con pocas cabeceras.
- *Solo HTTP/1.1 en claro.* Sin 1.0, sin HTTP/2, sin TLS, sin `Upgrade`.
- *Seis métodos.* Sin `OPTIONS` (no hay preflight de CORS), `CONNECT` ni `TRACE`.
- *El destino no se normaliza ni se decodifica.* Hasta 96 bytes de ASCII
  visible, en forma de origen. `..`, `//` y `%2e` le llegan al programa del slot
  tal cual: esa defensa sigue siendo suya.
- *Ningún `Transfer-Encoding`, en ningún sentido.* Sin respuestas por partes ni
  por flujo. Tampoco pasan las respuestas 1xx, 204 ni 304.
- *La respuesta a un `HEAD` tiene que venir sin `Content-Length`.* Es más
  estricto que la norma, que lo permite. Un servidor que lo mande se queda sin
  conexión.
- *De a un pedido por conexión.* Un cliente que encadena pierde la conexión.
- *Hasta 8 cabeceras*, de nombre hasta 32 bytes y valor hasta 128. Solo se
  interpretan `Host`, `Content-Length` y `Transfer-Encoding`. Las demás
  (cookies, `Authorization`, `Range`) pasan sin política, y `Host` no se compara
  con ninguna lista.
- *La atenuación es por método.* Un `GET` con efectos en la aplicación pasa
  como lectura. El cuerpo es opaco: no se mira `Content-Type`.
- *Los señuelos son una tabla.* Sin estado, sin cookies, sin cabecera `Date`,
  siempre la misma respuesta. Quien pruebe dos veces ve lo mismo.
- *El slot 5 no tiene gemelo.* Shadow Twin no lo audita: no hay diferenciales
  de HTTP.
- *El servidor de notas atiende de a un cliente.* Es el programa de ejemplo del
  slot, no la frontera: una conexión abierta que no manda nada deja esperando a
  las demás, hasta el cupo de cuatro.

*La regla de orden cambia RESP.* Desde v1.3, si llega un pedido mientras el
slot debe una respuesta, el gate no contesta por su cuenta ni en HTTP ni en
RESP: corta. En RESP antes contestaba la negativa o el señuelo en ese momento,
y el cliente se lo asignaba al pedido anterior.

*Una dirección por señuelo.* Cubre lo que v1.2 dejaba a la vista: el RST de un
puerto cerrado y el eco de un `ping` salen ahora con el TTL del perfil, y el
puerto de un señuelo no existe en la dirección de producción. Lo que sigue sin
cubrir:

- *Las tres direcciones tienen la misma MAC.* Quien esté en el mismo segmento y
  mire ARP ve una placa con tres direcciones. La prueba lo comprueba como
  límite.
- *Solo el TTL es del perfil fuera de una conexión.* Las marcas de tiempo, el
  identificador de IP y las sondas raras los sigue contestando la pila de
  abajo, igual que en v1.2.
- *Las direcciones son fijas*, están en `layout.h`. Sin DHCP ni IPv6. Los slots
  de producción (0, 1, 2 y 5) comparten una.

*Los defectos plantados de `net_stack.c`* corren solos con `make test-mutants`:
nueve, cada uno con su imagen y su arranque. Tardan unos diez minutos y por eso
no son parte de `make test`. En RISC-V cuatro se omiten (necesitan el slot 4).

**Lo que agrega v1.4, y sus límites.** Programas más parecidos a los de verdad
adentro de los slots, un escritorio que se acomoda, y verificación acotada de
dos piezas de v1.3.

*Qué PE32+ carga dAVE.* La tabla completa está en
[execution/dave/README.md](../execution/dave/README.md). Lo que conviene tener
presente:

- *No es un Windows, ni Wine.* 27 funciones de `kernel32` y `ws2_32`. Un
  programa compilado con Visual Studio importa además la biblioteca de C de
  Microsoft, que no está: no carga. Los dos programas que corren son `no_std`,
  hechos para esta superficie, y `httpd.exe` trae sus propias `memcpy` y
  compañía.
- *Los permisos de las secciones no se aplican.* `.text` se puede escribir y
  `.data` se puede ejecutar: toda la región del programa es de lectura,
  escritura y ejecución. El plano del sistema es estático y no hay quien cambie
  permisos por página. El confinamiento no depende de eso (lo da el sotBox),
  pero una defensa que un Windows sí tiene acá falta.
- *Solo reubicaciones `DIR64`.* Son las que usa un PE32+ de ARM64. Otra cosa,
  o un ejecutable sin tabla de reubicaciones, no carga.
- *Tres de las funciones nuevas son stubs.* `GetCurrentProcessId` devuelve
  siempre 4, `QueryPerformanceCounter` cuenta llamadas, `SetConsoleCtrlHandler`
  no hace nada. Un programa que dependa de lo que devuelven de verdad se va a
  equivocar.
- *Argumentos y entorno son constantes del armado.* `GetEnvironmentVariableA`
  distingue mayúsculas, y Windows no.
- *Un proceso, un hilo, sin archivos, sin TLS, sin excepciones.* `.pdata` se
  copia y nadie la usa.
- *Ningún programa se probó en un Windows.* Acá no hay ninguno.
- *El cargador no está verificado con una herramienta*: 18.485 comprobaciones
  con `httpd.exe` entero y roto de a un byte, en el host.

*Shadow Twin sobre HTTP.* Audita el slot 6, con un gemelo dAVE. El slot 5 (el
mismo servicio sobre LucAs) sigue sin gemelo. El gemelo arranca de nuevo para
cada muestra: un `GET` se juzga siempre contra la nota inicial, y una secuencia
de pedidos no se audita. De una respuesta se mira el código y la forma, no el
cuerpo.

*La nanoVM.* Los programas nuevos son binarios de Alpine que corren dentro del
invitado: nada de ellos está auditado ni hace falta que lo esté, porque el
invitado entero es código no confiable. `slot 1 reset` borra la memoria del
invitado y vuelve a copiar su imagen; no borra lo que el invitado ya mandó
afuera (lo que pasó por Mercury, lo que quedó en sotTrace). Tarda entre 16 y 20
segundos en QEMU. Lo de adentro se prueba de forma indirecta: la consola del
invitado no sale del sistema. Y `sotsh` toma de a un pedido: lo que el operador
tipea en los dos segundos que el VMM tarda en contestar un reinicio se pierde.

*Z Server v2.* La política nueva (`scene.c`, `wm.c`) tiene pruebas de host, 27
defectos plantados y una prueba en QEMU; **no** verificación acotada. Lo que sí
la tiene es lo que hace `z_core` con lo que `z_wm` publica (abajo), que no
cambió: por eso una política más compleja no agranda lo que hay que creer para
que un cliente no se haga pasar por otro. Lo que no hace: minimizar, maximizar,
recordar el tamaño de una ventana que se cierra. Un programa que no se redibuja
cuando le cambian el tamaño queda recortado o con un borde vacío.

*Verificación acotada nueva.* Los arneses de HTTP y de sotTrace dicen cosas
sobre entradas muy chicas, y hay que leerlos así:

- *HTTP.* "Todo byte cualquiera" llega a 12 bytes: ahí no entra ni un pedido
  válido, es una prueba de memoria y nada más. La propiedad que importa (lo
  aceptado no tiene `Transfer-Encoding`, tiene a lo sumo un `Content-Length`, el
  cuerpo mide eso, y delimitar y reconocer coinciden) se prueba con la línea
  inicial fija y hasta 3 cabeceras, con **un** byte cualquiera por valor. No
  cubre valores largos cualesquiera ni un fin de línea cualquiera: se van de la
  memoria que se le da al resolvedor.
- *sotTrace.* El hash está abstraído: no se verifica SHA-256. Una fuente por
  caso, con páginas de 3 eventos. Numerar sin saltos y no mentir la fuente son
  pasos de una inducción, no corridas largas. El lazo que saltea eventos
  pisados se corta por hipótesis a las 12 lecturas. Y una fuente puede escribir
  en su propia página un evento de clase `PERDIDOS`: el contrato no lo impide.
- *Z Server.* La validación de la escena de `z_wm` pasa de 6 a **12 ventanas**,
  y a qué ventana le pega el puntero, de 4 a **8** (el sistema usa hasta 32).
  Con 12, lo del puntero no terminó en veinte minutos y no se afirma. Los dos
  casos grandes tardan unos veinte y unos diez minutos: `make verify` pasó de
  cinco minutos a más de media hora.
- CBMC encontró un defecto real, chico: `trace_recent` comparaba el slot pedido
  como un byte, y pedir el 258 devolvía los del 2. Nadie lo llamaba así.

**Lo que agrega v1.5, y sus límites.** sotWeb es cómodo, y es la pieza de este
sistema que más conviene mirar con desconfianza. Lo que hay que saber antes de
abrirlo:

*Lo que cambia en la arquitectura.*

- *La red llega al plano del operador sin pasar por la frontera.* Es un camino
  nuevo (`net_stack` → `sot_web` → `sotsh_orch`), y es a propósito. Lo que se
  comprueba es que sea el único otro (I2), y qué mapea y con quién habla
  `sot_web`, región por región (I24, con 16 defectos plantados). Eso acota lo
  que un `sot_web` comprometido alcanza; no lo vuelve confiable.
- *Un `sot_web` comprometido puede pedir las cinco acciones sin token.* El
  token lo compara él. Puede, entonces, abrir un slot que el operador había
  puesto en solo lectura, cambiar el perfil, reiniciar slots y `z_wm`, y pedir
  paquetes. También lee lo que ya leía: el estado de la frontera y los últimos
  128 registros de sotTrace, con los primeros 32 bytes de cada mensaje de cada
  slot. Y puede llenarle la terminal al operador de renglones `[sotweb]` y el
  registro de eventos (que en sotDB no tiene cupo: límite de v1.3). Lo que no
  puede: pedir otra cosa, tocar la frontera o un slot por su cuenta, ni hacer
  algo sin que quede en sotTrace a nombre del panel.
- *`sot_web` no está verificado con una herramienta.* Su parser tiene pruebas
  de host, un millón de pedidos rotos bajo ASan y 23 defectos plantados; el PD
  entero, una prueba por la red con 18 más. Son unas 600 líneas de C escritas a
  mano que leen bytes de desconocidos, sobre lwIP, que es de terceros.

*El token.*

- *Va por HTTP en claro.* No hay TLS: quien escucha esa red lo ve y lo puede
  usar, y puede cambiar lo que el operador ve. El panel es para una red de
  administración o para un túnel; no para una red compartida. En QEMU el
  puerto se publica solo en `127.0.0.1`.
- *El puerto está en la misma dirección que los servicios de producción.* No
  hay una interfaz de gestión aparte. En las direcciones de los señuelos no
  atiende; en la de producción, sí, para quien llegue.
- *Vale lo que valga la semilla de `sotfs`.* Con la clave de desarrollo, que es
  pública, cualquiera que sepa cuántas veces se montó el disco lo calcula:
  `tests/webapp_qemu.py` lo hace. Con una clave propia son 96 bits.
- *No hay límite de intentos ni bloqueo.* Los intentos sin token quedan en
  sotTrace (el primero, y después uno de cada 32), y nada más.
- *Un token por arranque, para todos.* No hay usuarios ni permisos: quien lo
  tiene puede las cinco cosas. `web off` lo invalida hasta el próximo
  `web token`, que vuelve a dar el mismo.
- *El navegador está afuera.* La página guarda el token en la memoria de la
  pestaña: quien controla ese navegador lo tiene. La prueba principal
  (`webapp_qemu.py`) habla HTTP a mano y no ejecuta el JavaScript. La página
  se prueba aparte, en un Chrome sin cabeza (`webapp_browser.py`, 35
  comprobaciones): **en un solo navegador, y solo donde hay uno instalado**;
  donde no, sale informada como omitida. Firefox y Safari no se probaron.

*Lo que muestra.*

- *El estado de un slot es lo que cree la consola*, no una medición: "corriendo"
  quiere decir que arrancó y no avisó otra cosa.
- *El mapa de capacidades es el del SDF con que se armó la imagen.* Es lo que
  Microkit repartió al arrancar, y el panel no lo mide: lo trae escrito.
- *El panel no es el registro.* Muestra hasta 64 registros por consulta, de los
  últimos 128. Si entre dos consultas hubo más, los números saltan y se ve; lo
  completo está en sotDB.
- *El paquete que baja del panel trae los registros más nuevos que entran en
  medio mebibyte* (unos 1.400). La firma dice desde cuál. El completo sale por
  el serie, con `trace export`.
- *Ocho conexiones, un pedido cada una, diez segundos de espera.* Quien abre
  conexiones sin parar deja al operador sin panel. No deja a los slots sin
  lugar (el cupo es otro), pero todos comparten `net_stack` y su presupuesto.
  Y las respuestas del panel salen por un solo anillo, en orden: una descarga
  que nadie lee frena a las demás hasta que vence, a los diez segundos.

## 7. Niveles de ejecución

| Nivel | Qué es | Estado en v1.5 |
|---|---|---|
| 1 | PD nativo de Microkit | todo el userland propio, en AArch64 y en RISC-V: la frontera, Shadow Twin, `sotfs`, sotTrace, Z Server, la consola y, desde v1.5, el panel web |
| 2 | ABI de un sistema existente en espacio de usuario | **LucAs** (Linux, aarch64 y riscv64): un proceso de un hilo con sockets y consola, 17 llamadas al sistema. Son los slots 0 (Modbus/TCP, con libmodbus), 2 (DNP3, con opendnp3), 3 (RESP) y 5 (HTTP/1.1), y los gemelos de los tres primeros. **dAVE** (Windows ARM64, desde v0.9; solo en AArch64): un programa de consola PE32+ de un hilo, 27 funciones de Win32. Son los slots 4 (un medidor Modbus) y 6 (`httpd.exe`), y el gemelo del 6. Qué entra y qué no, en [COMPATIBILITY.md](COMPATIBILITY.md) |
| 3 | nanoVM con VMM en espacio de usuario | **sotHyper** sobre libvmm: un Linux entero como slot 1, detrás de Mercury (Split-TCP dentro del VMM, consola virtio, control desde `sotsh`), con hasta tres programas Wayland del invitado en el escritorio (`wayland_bridge` en el VMM) y, desde v1.4, `slot 1 reset` para devolverlo a su imagen. Un vCPU, 256 MiB, sin disco y sin Shadow Twin. **Solo en AArch64**: en RISC-V no hay con qué (sección 9) |

## 8. Dónde está cada cosa

| Directorio | Contenido |
|---|---|
| `system/` | los SDF (uno por placa, y el perfil sin escritorio), `layout.h`, y por placa `board/<placa>/`: sus direcciones (`board_layout.h`) y cómo se compila y se emula (`board.mk`) |
| `core/ipc_contracts/` | los contratos entre PDs (`sot/*.h`): anillos, flujos, cápsulas, control, eventos, evidencia, Z Server, sotTrace, sotWeb. Congelados desde 1.0: solo se agrega al final |
| `core/orch/` | orquestación: qué pares alcanza `sotsh_orch` y cómo les habla |
| `core/sotfs/` | lo persistente: el reparto del disco y la bitácora (`sotfs.c`), el almacén de artefactos sobre sotDB (`store.c`) y el PD (`sotfs_pd.c`) |
| `core/sotdb/` | sotDB: el motor (`src/`, Rust sin `unsafe`), su frontera con C (`ffi/`) y su batería de host |
| `core/sottrace/` | sotTrace: la lógica de numerar y encadenar (`trace.c`) y el PD que lee las páginas de eventos (`trace_pd.c`) |
| `core/image/` | la admisión de un programa firmado guardado en sotDB (`image_intake.c`) |
| `mercury/langsec/` | comic: compiladores, comic-vm, gramáticas, especificación y sus pruebas |
| `mercury/capsules/` | cápsulas MCP1 firmadas, Ed25519, SHA-256, SHA-512 |
| `mercury/gate/` | el PD de frontera y su tabla de slots; un descriptor por protocolo (`proto.h` y `proto_modbus.c`, `proto_dnp3.c`, `proto_resp.c`, `proto_http.c`); las máquinas de sesión (`session.c`); señuelos (`decoy*.c` y uno por protocolo) y armado de `.mrepro` (`mrepro.c`) |
| `mercury/dnp3/`, `mercury/resp/`, `mercury/http/` | lo de cada protocolo que comparten el gate y Shadow Twin: la etapa escrita a mano que comic no puede expresar (`dnp3_link.c`, `resp_wire.c`, `http_wire.c`) y sus tablas |
| `mercury/shadow_twin/` | oráculo, gemelos, watchdog y su reloj (`tick.c`); cómo se lee a cada legado (`audit_*.c`) |
| `execution/lucas/` | cargador ELF, servidor de ABI, y los programas Linux que corren en los slots (`guest/`, con el invitado DNP3 en `guest/dnp3/`). Lo que depende de la arquitectura, en `arch/<arquitectura>/` y `guest/arch/<arquitectura>/` |
| `execution/dave/` | dAVE: el cargador de PE32+ (`pe_image.c`), el servidor de las 27 funciones (`dave.c`) y los dos programas de Windows (`guest/`) |
| `execution/sothyper/` | VMM sobre libvmm, Split-TCP, el túnel Wayland y el proxy del invitado |
| `drivers/` | driver virtio-input (teclado y puntero), `net_stack` (con la huella de los señuelos, `persona.c`, y el puerto de gestión, `web_lane.c`) y, para las placas que lo necesitan, dónde busca sus registros el driver de GPU de sDDF (`virtio_gpu_regs/`). El driver de bloques es el de sDDF, sin copia acá |
| `userland/` | `zserver/` (Z Server: `z_core` y `z_wm`), la biblioteca de UI, la terminal, la consola (`sotsh/`), el lanzador, el monitor, `wayland_bridge`, y `sotweb/`: el panel web del operador |
| `tools/` | lo que corre en el host: generadores del armado, y los verificadores de afuera (`verify_evidence.py`, `verify_forensic_bundle.py`), que no comparten código con el sistema |
| `tests/`, `demos/` | pruebas y demo reproducible |

## 9. Dos arquitecturas

Desde v0.5 el árbol se construye para `qemu_virt_aarch64` y para
`qemu_virt_riscv64` (`make` y `make ARCH=riscv64`; los binarios de la segunda
van a `build/riscv64/`). Es la respuesta a P-08 y al principio 3 de
[ROADMAP.md](ROADMAP.md): salir de una máquina sin que el sistema se entere.

**La regla.** Ningún archivo fuera de `system/` y `drivers/` supone una
arquitectura ni una máquina, con dos excepciones que no se pueden evitar y
que están aisladas detrás de una interfaz chica:

| Qué depende de la arquitectura | Dónde está | Interfaz común |
|---|---|---|
| Compilador, opciones, target de Rust, driver del reloj, línea de QEMU, transporte virtio de cada dispositivo, si hay sotHyper | `system/board/<placa>/board.mk` | variables que leen el `Makefile` y `tests/board.py`; ninguno de los dos nombra una arquitectura |
| Direcciones de los dispositivos y de DMA, forma del reloj | `system/board/<placa>/board_layout.h` | los mismos nombres `L_*`; `system/include/layout.h` lo incluye |
| La política, con las direcciones e IRQ de la máquina | `system/clementina.system` (AArch64), `system/clementina_riscv64.system` | el mismo grafo: `check_sdf.py`, R1 |
| En qué registros viaja una llamada al sistema de Linux y con qué instrucción se hace | `execution/lucas/arch/<arquitectura>/guest_cpu.h` | seis funciones sobre `seL4_UserContext`; `lucas.c` no nombra un registro |
| Qué ELF acepta el cargador | `execution/lucas/arch/<arquitectura>/guest_elf.h` | una constante |
| Cómo arranca y cómo llama al sistema un programa invitado | `execution/lucas/guest/arch/<arquitectura>/` (`crt0.S`, `linux_syscall_arch.h`) | `_start` y `linux_syscall()`; la libc mínima y los dos legados no cambian |
| Dónde busca sus registros el driver de GPU de sDDF, en una máquina con un transporte por página | `drivers/virtio_gpu_regs/regs_base.c` | una variable; el driver no se modifica |

`mercury/` (el gate, los contratos, las cápsulas, Shadow Twin), `core/orch/`,
`userland/` y los contratos de `core/ipc_contracts/` no tuvieron que cambiar
para la segunda arquitectura, y siguen siendo los mismos fuentes en las dos. Los números de las llamadas al
sistema tampoco: AArch64 y RISC-V usan la misma tabla genérica de Linux, así
que la tabla de 17 de `lucas.c` vale tal cual para las dos.

**Qué cambia de una placa a la otra.**

| | `qemu_virt_aarch64` | `qemu_virt_riscv64` |
|---|---|---|
| Transportes virtio-mmio | 32, de 0x200 bytes, desde `0x0a000000`; se usa uno por página | 8, de una página cada uno, desde `0x10001000` |
| Interrupciones | GICv2, SPI 16+n, por flanco | PLIC, fuente n+1, por nivel |
| Reloj de `net_stack` | temporizador genérico de ARM (sin registros) | RTC goldfish (una página de registros) |
| RAM que administra el kernel | 1,5 GiB desde `0x60000000` | 2 GiB menos 2 MiB desde `0x80200000` |
| Regiones de DMA | desde `0x50000000`: RAM de QEMU por debajo de la del kernel | desde `0x100000000`: RAM de QEMU por encima (se le piden 3 GiB) |
| Arranque | dispositivo `loader` de QEMU, kernel en EL2 | OpenSBI de QEMU y `-kernel`, kernel en modo S |
| Slots | 0, 2, 3 y 5 (LucAs), 1 (sotHyper), 4 y 6 (dAVE) | 0, 2, 3 y 5; faltan el 1, el 4 y el 6 |
| PDs | 44 y una máquina virtual | 37 |

**La llamada al sistema del invitado, y P-01.** En las dos arquitecturas el
mecanismo es el mismo: el invitado ejecuta su instrucción de llamada (`svc` o
`ecall`), seL4 no reconoce el número, genera la falta `UnknownSyscall`,
Microkit se la entrega al PD padre y LucAs lee y escribe los registros del
hilo. Lo que cambia es el problema abierto P-01. En AArch64 Linux pone el
número en x8 y seL4 lo busca en x7, un registro cualquiera para el invitado,
que por casualidad puede contener un número de seL4. En RISC-V los dos usan
a7; los números de seL4 son todos negativos (`sel4/syscall.h` del SDK) y los
de Linux no lo son, así que una llamada de Linux nunca se confunde con una de
seL4. La colisión accidental desaparece. Queda la deliberada, en las dos: un
invitado puede hacer una llamada de seL4 a propósito, con las capacidades
mínimas que tiene. Esto sale de leer las cabeceras del SDK y de ver llegar
las faltas en QEMU; no se leyó el código del kernel para RISC-V.

**sotHyper no existe en RISC-V.** No es una decisión de diseño sino un límite
de lo que hay: libvmm 0.2.0 (fijado en `third_party/pins.lock`) trae soporte
para AArch64 y x86-64 y nada para RISC-V, y la configuración del kernel que
el SDK de Microkit 2.3.0 trae para `qemu_virt_riscv64` no habilita el modo
hipervisor. No se escribió un VMM propio ni se parcheó nada. El sistema se
arma sin el slot 1: `mercury_gate`, `sotsh_orch` y el compositor son los
mismos binarios, ven que el SDF no les mapea los anillos de ese slot y lo dan
por ausente, como ya hacían con los slots 0 y 2 en el perfil sin escritorio.
Lo mismo vale, desde v0.9, para dAVE: los slots 4 y 6 son programas de Windows
para ARM64, y en RISC-V no están.
Un pedido a `:5020` se corta. `check_sdf.py` comprueba la ausencia (R2, I14).
`TODO(clementina)`: sotHyper en RISC-V, cuando libvmm y el SDK lo soporten.

**Mediciones.** Las dos imágenes de v1.5, el 2027-01-01, en QEMU 11.1.4 con
emulación TCG sobre x86-64, con la máquina libre. Sirven para comparar órdenes
de magnitud entre las dos emulaciones y para ver qué cambia de tamaño; no dicen
nada de un procesador real. Se vuelven a sacar con un comando:
`python3 tests/measure_boards.py` (y lo mismo con `SOTOS_ARCH=riscv64`).

| | `qemu_virt_aarch64` | `qemu_virt_riscv64` |
|---|---|---|
| Imagen del sistema (`loader.img`) | 84,7 MB, casi todo el VMM de sotHyper con el kernel y el ramdisk de su invitado | 4,8 MB (no hay VMM) |
| `mercury_gate` (`.text` + `.data`) | 82,3 KB | 67,4 KB (18% menos: instrucciones comprimidas) |
| `mercury_shadow`, con comic-vm en Rust | 66,7 KB | 55,6 KB |
| `net_stack`, con lwIP | 98,6 KB | 80,1 KB |
| `sotfs`, con sotDB y Ed25519 | 136,8 KB | 123,6 KB |
| `sot_trace` | 20,9 KB | 17,0 KB |
| `sot_web`, con la página y el mapa de capacidades adentro | 83,9 KB | 72,9 KB |
| `z_core` y `z_wm` | 73,5 y 13,2 KB | 64,8 y 11,2 KB |
| De lanzar QEMU a que el gate y Shadow Twin dicen "listo" (mediana de 5) | 2,74 s | 1,37 s (incluye OpenSBI; la imagen es casi veinte veces más chica) |
| Una lectura Modbus por una conexión ya abierta, ida y vuelta desde el host (200 seguidas) | mediana 95 ms, p95 123 ms | mediana 94 ms, p95 119 ms |

El arranque tarda más que en v0.5 (era 0,95 y 0,35 s): hay el doble de PDs, y
la imagen de AArch64 creció con los programas que se le sumaron al invitado.

La latencia de un pedido es casi la misma en las dos, y es alta. La
explicación más probable, que no se verificó, es que no la domina el
procesador emulado sino la planificación: un pedido cruza unos siete PDs con
presupuestos de 2 a 8 ms cada 10 o 20 (el SDF), y cada uno espera su turno.
Si es así, es un dato sobre los períodos elegidos en el SDF y no sobre la
arquitectura. No se intentó bajarla.
