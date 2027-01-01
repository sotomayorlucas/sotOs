# sotHyper · nanoVMs con VMM en espacio de usuario (Nivel 3)

Para cargas que la capa de ABI no alcanza: un kernel invitado entero, detrás
de Mercury como cualquier otro slot.

## Qué cambió respecto de sotOs

En sotOs, sotHyper era un módulo VMX/SVM de ring 0 dentro de sotKernel (unas
3.000 líneas) más un VMM con modelo de dispositivos de PC (7.288 líneas). No se
trajo nada de eso. Acá:

- El kernel es seL4 sin modificar, en EL2. Le da a un PD un vCPU y una tabla de
  traducción de etapa 2.
- El VMM (`vmm.c`) es un PD común que usa [libvmm](https://github.com/au-ts/libvmm).
- Cada acceso del invitado a algo no mapeado es una falta que llega a
  `fault()`. Ahí se emula, y ahí se cuelga la introspección.

## Estado

Desde v0.2 la nanoVM es el **slot 1 del escritorio**, al lado de los slots LucAs
(el 0, y desde v0.4 el 2, que habla DNP3):

```sh
make run            # el escritorio: los tres slots a la vez
make run-nanovm     # solo este slot, sin pantalla; el serie es sotsh
```

En el escritorio, el invitado es un Linux entero que hace dos cosas a la vez:

- atiende Modbus/TCP con libmodbus sin modificar, detrás de `mercury_gate`,
  por el puerto del slot 1 (`:5020`; en el host, `127.0.0.1:25020`);
- corre un cliente Wayland (`wl_demo`) cuyas ventanas aparecen en el escritorio
  con el marco `SOTBOX slot1 | sotHyper | <perfil>`.

```
sotsh> slots                 estado de todos los slots
sotsh> slot 1 status         contadores de este
sotsh> slot 1 console        últimas líneas de la consola del invitado
sotsh> slot 1 send root      escribe una línea en la consola del invitado
sotsh> slot 1 stop | start   detiene / reinicia el invitado (se van y vuelven sus ventanas)
sotsh> mercury attenuate slot1 ro
```

El perfil sin escritorio (`system/clementina_nanovm.system`) es este mismo slot
solo, con los mismos binarios; por qué se conserva está en
[system/README.md](../../system/README.md). Lo prueban
`tests/smoke_qemu.py` (el escritorio, de punta a punta, los dos slots en un
arranque), `tests/smoke_nanovm_mercury.py` (el perfil sin escritorio, donde se
pueden leer los contadores), `tests/check_sdf.py` (la topología de los dos),
`tests/wl_tunnel_on_host.py` (el túnel Wayland con sockets reales y un proxy
hostil) y `tests/host/tunnel_filter_test.c`.

## El diseño: Split-TCP dentro del VMM

El problema (P-09): un invitado con kernel propio trae su pila TCP/IP y espera
una NIC. Si esa NIC se conecta a la red, hay un camino que no pasa por
Mercury. Si no se conecta a nada, el invitado no sirve.

La decisión: la NIC del invitado se conecta a **otra pila TCP, local al VMM**,
y entre las dos conexiones TCP no viajan segmentos sino mensajes que un
contrato aceptó.

```
cliente ──TCP──> net_stack ──bytes──> mercury_gate ──cápsulas MCP1──> sothyper_vmm_0
        (red real)  (lwIP, no confiable)   (contrato, atenuación,          │ split_tcp.c: verifica cada cápsula
                                            firma Ed25519)                  │ lwIP local: 10.77.0.1
                                                                            │ guest_link.c: colas privadas + filtro
                                                                   ┌────────┴──────────┐
                                                                   │ virtio-net (libvmm)│   NIC emulada, sin dispositivo físico
                                                                   └────────┬──────────┘
                                                                     sotbox_nanovm_0 (VM)
                                                                     Linux, eth0 = 10.77.0.2/30, sin gateway
                                                                     modbus_server en :502
```

Paso a paso, para un pedido:

1. `net_stack` termina el TCP del cliente y entrega bytes crudos al gate
   (`SOT_STREAM_DATA`), igual que en el escritorio. Sigue del lado no confiable.
2. `mercury_gate` delimita, valida contra `modbus.tcp.request v1`, aplica la
   atenuación de este slot y sella una cápsula MCP1 firmada con la clave del
   enlace `gate_slot1`, que no es la del slot 0. Es una fila más de su tabla de
   slots: mismo contrato de flujo y de control que LucAs.
3. `split_tcp.c` recibe la cápsula por un par de anillos de un solo escritor.
   Exige firma, destino, origen, contrato, secuencia y hash. Solo el contenido
   de una cápsula que verifica se escribe en una conexión TCP local hacia
   `10.77.0.2:502`. Hay una conexión local por cada conexión que Mercury
   aceptó (`OPEN` → `tcp_connect`, `CLOSE` → `tcp_close`).
4. El invitado contesta por esa conexión. Los bytes vuelven crudos al gate,
   que los valida en `on_response()` (contrato de respuesta y correlación con
   el pedido pendiente) antes de dejarlos salir.

El invitado nunca ve un segmento del cliente, ni sus opciones TCP, ni su
dirección: ve conexiones desde `10.77.0.1` con mensajes que ya pasaron el
contrato.

### Por qué no hay egreso directo

Son dos cosas distintas, y la que importa es la primera:

- **No hay camino.** La VM no tiene mapeado ningún dispositivo físico (ni el
  UART). Su NIC es una emulación de libvmm cuyas colas son memoria privada de
  `sothyper_vmm_0`; el SDF no le da al VMM ni a la VM ninguna región ni canal
  en común con `virtio_net_drv`, `net_stack` ni el resto del pipeline de red.
  Una trama que el invitado transmite llega a `guest_link.c` y a ningún otro
  lado. `tests/check_sdf.py` lo comprueba sobre los dos SDF (I2, I7 e I12 en el
  escritorio; N1 a N4 en el perfil sin pantalla) con defectos plantados que
  tiene que detectar.
- **Y además se filtra.** `tunnel_filter.c` deja pasar hacia la pila local solo
  ARP entre las dos direcciones del túnel y TCP/IPv4 desde `10.77.0.2:502`
  hacia `10.77.0.1`. Todo lo demás (IPv6, UDP, ICMP, DHCP, otras direcciones,
  otros puertos, fragmentos, opciones IP) se descarta y se cuenta por motivo;
  `slot 1 status` lo muestra. La pila local, por su parte, está compilada sin
  UDP, ICMP, DHCP, IPv6, reenvío ni sockets que escuchen.

### Consola

El invitado usa `console=hvc0`: la virtio-console de libvmm. Sus colas serie
de sDDF son privadas del VMM (tienen dos escritores por región, así que no se
comparten); `guest_console.c` pasa los bytes a un par de anillos `sot/ring.h`
(`mr_con_shell_slot1_*`) cuyo otro extremo es `sotsh_orch`. sotsh guarda los
últimos 4 KiB y los muestra, saneados, con `slot 1 console`; `slot 1 send`
lleva una línea en el otro sentido. El UART de la placa no está mapeado en la VM.

### Ventanas: el túnel Wayland

Un programa gráfico dentro del invitado es un cliente Wayland común: se conecta
a `$XDG_RUNTIME_DIR/wayland-0`. Lo que hay del otro lado de ese socket son tres
piezas, y solo la del medio es nueva:

```
 invitado Linux (hostil por hipótesis)        sothyper_vmm_0                          compositor
 ┌─────────────────────────────────┐  /dev/hvc1  ┌──────────────────────────────┐      ┌──────────────┐
 │ wl_demo ── socket Unix ── wl_proxy │═══════════►│ guest_wl.c   (el dispositivo) │      │ wl_server.c  │
 │  (SCM_RIGHTS, memfd)  (guest/)    │  tramas     │ wl_tunnel.c  (valida, espejos)│      │  valida todo │
 └─────────────────────────────────┘            │ wayland_bridge (bridge.c)  ────┼─────►│ anillos ctrl │
                                                 │   └─ copia píxeles en cada commit ───┼─►│ shm (solo r) │
                                                 └──────────────────────────────┘      └──────────────┘
```

**El transporte es una segunda virtio-console de libvmm**, dedicada: en el
invitado, `/dev/hvc1`. Se eligió porque es el mecanismo que ya funcionaba para
la consola (misma emulación, mismas colas privadas), no agrega ningún
dispositivo nuevo que auditar y es un flujo de bytes: todo lo que cruza se
puede leer en una traza. libvmm no trae vsock; escribir una pila virtio-vsock
propia habría sido más código nuevo expuesto al invitado. La alternativa de una
ventana de memoria compartida entre el proxy y el VMM ahorraría copias, pero
necesita además un camino de avisos en los dos sentidos (un driver en el
kernel invitado, que acá no se toca) y convierte memoria del invitado en
interfaz. Es la mejora de rendimiento obvia y queda pendiente.

Sobre ese flujo van tramas con encabezado fijo (`wl_tunnel_proto.h`):

- los bytes del socket del cliente, en los dos sentidos, sin interpretar;
- los descriptores no cruzan: viaja un identificador. El del pool de `wl_shm`
  lo mapea el proxy; el del mapa de teclado lo arma el proxy con el contenido
  que le manda el VMM;
- los píxeles: el proxy guarda una copia de cada pool y, antes de reenviar cada
  tanda de bytes del cliente, manda los bloques de 4 KiB que cambiaron.
  `wl_tunnel.c` los aplica a un **espejo** del pool en memoria del VMM, y ese
  espejo es lo que `bridge.c` lee cuando copia a la región shm en cada `commit`.

`bridge.c` es el mismo archivo que se probó en LucAs y en el host: no cambió.
Lo nuevo de este lado son sus `wb_ops_t` (en `wl_tunnel.c`).

Quién valida qué:

| Dónde | Qué se valida |
|---|---|
| `wl_tunnel.c` | cada trama: marca, tipo, largo, identificadores; cada bloque de píxeles contra el tamaño del espejo de su pool; la suma de los espejos contra la arena |
| `bridge.c` | cada copia contra el pool del cliente y contra la región shm del slot; el invitado no puede usar el objeto de transporte |
| compositor (`wl_server.c`) | cada mensaje y cada `create_buffer` contra el tamaño de la región, que mapea en solo lectura |

El invitado no mapea la región de píxeles ni ve el framebuffer
(`tests/check_sdf.py`, I9 e I11). Si el VMM se compromete, puede dibujar lo que
quiera **dentro de sus ventanas**: el marco, la etiqueta `slot1` y el `dice:`
los pone el compositor por el canal por el que llegan los mensajes.

Con el slot detenido o reiniciado, el VMM cierra la conexión y el compositor
cierra las ventanas. En el perfil sin escritorio el VMM no tiene anillos hacia
un compositor y le contesta al proxy que corte.

**Tres clientes a la vez (v0.9).** El invitado tiene tres túneles (`/dev/hvc1`,
`hvc2` y `hvc3`), cada uno con su `wl_proxy`, su socket (`wayland-0`, `1` y `2`),
y del lado del host su puente, su canal, sus anillos y su región de píxeles. El
primero lo usa `wl_demo`, que arranca solo. Los otros dos son para programas de
Linux de verdad, que se abren desde la consola del invitado:

```
sotsh> slot 1 send root
sotsh> slot 1 send ventana terminal &
sotsh> slot 1 send ventana visor &
```

`terminal` es havoc 0.7.0 y `visor`, swayimg 4.7: binarios de Alpine Linux 3.23
sin modificar, fijados en `third_party/pins.lock` y puestos en `/opt/alpine` del
invitado por `tools/guest_apps.py`. El rootfs de referencia es glibc y ellos son
musl; conviven porque cada uno nombra a su cargador. El initramfs quedó en 15,2
de los 16 MiB que el device tree le reserva.

### Control

`sot/ctl.h`, como un slot LucAs, con el alias `slot1`:

| Pedido | Qué hace |
|---|---|
| `STATUS` | estado, arranques, faltas atendidas por tipo (MMIO, VCPU, VGIC, VPPI y cuántas de estas se estacionaron), cápsulas verificadas / rechazadas / sin conexión, conexiones TCP locales (abiertas, establecidas, activas, fallidas), bytes en cada sentido, tramas del túnel de red y descartes por motivo, consola, y el túnel Wayland (estado, conexiones, commits, píxeles copiados, tramas, inválidas, cortes, desbordes) |
| `SLOT_STOP` | detiene el vCPU, corta las conexiones locales (el gate recibe `CLOSE`), cierra la conexión Wayland (el compositor cierra las ventanas), resetea NIC y consolas |
| `SLOT_START` | reinicio limpio: lo anterior, RAM en cero, registros del vCPU en cero, imágenes copiadas de nuevo, arranque |

Si libvmm no puede emular una salida, el slot pasa a `FALTA` y avisa con
`SOT_CTL_EVENT`.

### Operador sin escritorio

El perfil `clementina_nanovm.system` no tiene compositor. `drivers/serial_term`
ocupa el lugar de `sotos-term`: lleva bytes entre el PL011 y `sotsh_orch`, sin
ninguna otra autoridad. `sotsh` es el mismo fuente, compilado con el manifiesto
de ese SDF. `mercury_gate` y el VMM son los mismos binarios del escritorio.

## Archivos

| Archivo | Qué es |
|---|---|
| `vmm.c` | ciclo de vida del invitado, plano de control, puntos de entrada de Microkit |
| `split_tcp.c` | el puente: cápsulas verificadas ⇄ conexión TCP local al invitado |
| `guest_link.c` | el "cable": colas privadas entre la virtio-net de libvmm y la interfaz de lwIP |
| `tunnel_filter.c` | qué tramas del invitado pertenecen al túnel (lógica pura, probada en el host) |
| `guest_console.c` | virtio-console de libvmm ⇄ anillos hacia sotsh |
| `guest_wl.c` | la segunda virtio-console: el dispositivo del túnel Wayland |
| `wl_tunnel.[ch]` | el extremo del VMM del túnel: valida tramas, mantiene los espejos de los pools y aloja `wayland_bridge` (lógica pura, probada en el host) |
| `wl_tunnel_proto.h` | el formato de las tramas; lo incluyen el VMM y el proxy |
| `guest/wl_proxy.c` | el proxy que corre dentro del invitado: socket Wayland ⇄ tramas |
| `guest_vtimer.c` | evita que un disparo del temporizador virtual que el invitado aún no habilitó cuelgue al VMM (pasa al reiniciar) |
| `vm_layout.h` | direcciones, IRQs y la subred del túnel; única copia en C |
| `include/lwipopts.h` | la pila local: solo ARP, IPv4 y TCP |
| `guest/nanovm.dts` | todo lo que el invitado cree que existe |
| `guest/S45sotbox` | gancho de arranque: dirección de `eth0`, el servidor, el proxy y el cliente Wayland |

El kernel invitado y su rootfs son los de referencia de libvmm, sin modificar.
El initramfs que arranca es ese mismo archivo con un segundo cpio agregado al
final (`tools/mkinitrd_overlay.py`) que trae el servidor, `wl_proxy`, `wl_demo`
y el gancho. Los tres programas son ejecutables Linux aarch64 estáticos con la
libc mínima de `execution/lucas/guest/`.

## Topología verificada

`tests/check_sdf.py` comprueba sobre `system/clementina.system` (el escritorio,
con los dos slots), entre otras cosas:

- **I2, I7** sin `mercury_gate` no hay camino de la red al VMM ni a la VM, y
  ninguno de los dos comparte región ni canal con un PD del pipeline de red.
  `timer_driver` cuenta como pipeline de red: el VMM no tiene reloj.
- **I9** la región de píxeles del slot la mapean solo el VMM (rw) y el
  compositor (r). La VM no.
- **I10** este slot y el slot LucAs no comparten nada: todo camino entre los
  dos pasa por `mercury_gate`, `sotsh_orch` o el compositor.
- **I11** ni el VMM ni la VM tocan teclado, puntero ni pantalla.
- **I12** la VM no tiene canales ni dispositivos físicos; su RAM la ven solo
  ella y su VMM; los únicos vecinos del VMM son `mercury_gate`, `sotsh_orch`,
  el compositor y su VM.
- **I13** el VMM llega al compositor por un canal de sotBox (20..29).
- **I14** el canal y los anillos que el SDF le da al gate para este slot son
  los de su tabla.

Y sobre `system/clementina_nanovm.system`, N1 a N8: lo mismo sin compositor,
más que el lado no confiable y el slot son idénticos a los del escritorio (N7)
y que el gate no tiene observadores a quienes avisar (N8).

## Límites, a la vista

- **Rendimiento: no se midió.** Cada mensaje se copia varias veces (anillo,
  cápsula, lwIP, cola privada, virtio) y cada trama del invitado es al menos
  una salida de VM. La verificación Ed25519 se hace por mensaje. Sirve para
  Modbus; no hay ninguna cifra y no se optimizó nada.
- **Un solo puerto y un solo contrato.** El túnel alcanza únicamente
  `10.77.0.2:502` (`VM_TUNNEL_PORT`) dentro del invitado, y este slot declara
  un solo protocolo en la tabla del gate (Modbus/TCP). Desde v0.4 cada slot
  puede declarar el suyo (el slot 2 habla DNP3), pero el VMM verifica cápsulas
  del contrato de Modbus y nada más. Varios servicios en el mismo invitado, o
  otro protocolo en este slot, no están hechos. TODO(clementina).
- **Solo conexiones entrantes.** El invitado no puede iniciar una conexión
  hacia afuera, ni siquiera gobernada: no hay camino de egreso por Mercury que
  nazca en el slot.
- **Sin reloj en el slot** (como LucAs). La pila local lee el contador del CPU
  pero nadie despierta al VMM: sus temporizadores avanzan en cada salida del
  invitado y en cada aviso de Mercury o del operador. Con un invitado colgado,
  una conexión a medio abrir se libera recién cuando el gate la cierra. La
  alternativa (compartir `timer_driver` con `net_stack`) se descartó porque
  pone un PD en común entre el slot y el lado no confiable.
- **El VMM se asume comprometible por el invitado.** La emulación de
  dispositivos de libvmm procesa datos que controla el invitado y este proyecto
  no la auditó; `third_party` no se parchea. El VMM no es parte del TCB de la
  frontera: quien lo compromete obtiene lo que el slot ya tiene, que es mandarle
  bytes a `mercury_gate` (que los valida) y texto a `sotsh` (que lo sanea). Pero
  en ese caso deja de valer lo que este README dice del filtro y de los
  contadores, que son código del VMM. TODO(clementina): endurecer la frontera
  entre el invitado y la emulación de dispositivos.
- **El reinicio es en caliente para el GIC y el temporizador.** `start` pone
  la RAM en cero y vuelve a copiar las imágenes, pero no reinicia el estado
  interno del vGIC de libvmm (no hay interfaz para limpiar los registros de
  lista del kernel) ni logra apagar el temporizador virtual (seL4 ignora esa
  escritura mientras el vCPU es el "actual" del núcleo). El kernel invitado los
  reprograma al arrancar. Sin `guest_vtimer.c`, el temporizador viejo disparaba
  antes de que el kernel nuevo habilitara su interrupción y libvmm entraba en
  un ciclo sin fin; ese módulo estaciona el disparo hasta que se puede
  entregar. Desde v0.3 la prueba del perfil sin escritorio reinicia cuatro
  veces en total (una con `stop` y `start`, tres seguidas con el invitado
  corriendo) y verifica cada vez que el invitado vuelve a servir desde su
  estado inicial, que la secuencia de cápsulas sigue en fase y que el gate no
  queda con lugares de su cupo ocupados.
  La prueba espera, sin tocar la red, a leer en la consola el login de *ese*
  arranque. Hasta v0.7 esperaba a que la consola callara 6 segundos, y con la
  máquina ocupada eso pasa en el medio de un arranque: entonces fallaba por lo
  que dice el punto que sigue. Con la espera corregida, y el procesador ocupado
  a propósito, anduvieron 5 reinicios de 5.
- **Reinicio con conexiones entrando: no es confiable.** Lo anterior vale si
  mientras el invitado arranca nadie le abre conexiones. Si se lo reinicia
  inmediatamente después de haberlo usado y, además, llegan intentos de
  conexión durante su arranque, el invitado nuevo arranca pero queda sin
  recibir tramas: en esta máquina pasó las 4 veces que se probó, y no pasó con
  unos segundos de reposo antes del reinicio ni sin intentos durante el
  arranque (una o dos repeticiones de cada variante: es poco). La causa no está
  establecida. No se recupera sola. `slot 1 status` muestra el estado del
  enlace con el invitado. Es parte de "reinicio completo" en P-09.
  TODO(clementina).
- **Sin Shadow Twin.** Este slot no tiene gemelo, ni en el escritorio ni en el
  perfil sin pantalla: `mercury_gate` no copia al tap nada de lo que pasa por
  él, y Shadow Twin audita solo los slots LucAs (el 0 y el 2). Lo que sí vale
  para todos es el contrato: lo rechazado no llega al invitado. Un gemelo desechable de un
  kernel entero es otro problema (P-09).
- **Ventanas: lo que hay es chico y lento, a propósito.**
  - Tres clientes Wayland, cada uno con hasta 4 pools y 4 ventanas, y la suma de
    los pools de un cliente no pasa de 4 MiB (su región shm): eso es una sola
    superficie de 1024x1024, o varias más chicas. Un pool solo puede crecer si
    es el último que se abrió. Mensajes Wayland de hasta 1024 bytes.
  - Los píxeles se copian tres veces (pool → trama → espejo → región shm) y el
    compositor una más al scanout; cruzan una consola, de a una página por
    salida de VM. El proxy recorre todos los pools en cada tanda de pedidos del
    cliente para ver qué cambió. No se midió nada. Alcanza para un cliente que
    redibuja cuando le llega un evento; no para video, juegos ni animación.
  - Corren `wl_demo`, `havoc` y `swayimg`; no se probó nada con GTK ni SDL: al
    compositor le faltan las interfaces que un toolkit exige
    ([lista](../../userland/wayland_bridge/README.md)), y al rootfs de
    referencia, las bibliotecas.
  - El proxy es código que corre en el invitado: no protege nada. Un invitado
    comprometido puede mandar los mensajes y los píxeles que quiera; lo que no
    puede es salirse de sus ventanas.
  - Una trama mal formada deja el túnel cortado hasta reiniciar el slot.
  - libvmm avisa por un canal cada vez que el invitado transmite por una
    consola; para las dos se usa el de sotsh, que se despierta sin tener nada
    que hacer cada vez que el invitado manda píxeles.
- **Consola.** Los mensajes del kernel invitado anteriores a que registre
  `hvc0` no se ven (no hay consola temprana sin UART). sotsh guarda solo los
  últimos 4 KiB. Cada escritura del invitado despierta a sotsh dos veces (una
  la hace libvmm antes de que los bytes estén en el anillo).
- **La terminal del operador comparte el UART** con los mensajes de depuración
  de seL4 y de los PDs: se mezclan en pantalla. En un build `release` queda
  solo sotsh.
- **Claves.** Como en el resto del sistema: sin `keys/gate_slot1.seed`, la
  clave del enlace es efímera y pública, y el gate lo anuncia al arrancar. (En
  v0.1.1 ese enlace se llamaba `gate_vmm0`: quien tenga una semilla local con
  ese nombre tiene que renombrarla.)
- Un vCPU, 256 MiB, sin introspección: `fault()` cuenta las salidas por tipo y
  nada más. TODO(clementina).
- **CPU.** La VM corre con prioridad 90 y 5 ms de cada 20: no le quita tiempo
  al escritorio ni a la frontera, y su Linux arranca en unos diez segundos en
  QEMU con todo lo demás andando. No hay ninguna medición más fina que esa.

## Qué se reusa sin tocar

seL4, Microkit, libvmm, sDDF (driver virtio-net, virtualizadores, copiador,
reloj), lwIP (el vendorizado por sDDF, compilado dos veces con opciones
distintas), el kernel y el rootfs de referencia de libvmm, libmodbus.
