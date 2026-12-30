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

```sh
make run-nanovm     # perfil system/clementina_nanovm.system; el serie es sotsh
make nanovm         # solo la imagen: build/nanovm/loader.img
```

`make run-nanovm` deja en la terminal la consola del operador (`sotsh`) y abre
el servicio en `127.0.0.1:15020`. Desde otra terminal, un cliente Modbus/TCP
común habla con un servidor libmodbus que corre sobre Linux dentro de la VM:

```
sotsh> vmm 0 status          contadores del slot
sotsh> vmm 0 console         últimas líneas de la consola del invitado
sotsh> vmm 0 send root       escribe una línea en la consola del invitado
sotsh> vmm 0 stop | start    detiene / reinicia el invitado
sotsh> mercury profile deception
```

Es un perfil aparte del escritorio (`system/clementina.system` no cambió): la
misma frontera, con otro slot y sin GPU, teclado ni Shadow Twin. Lo prueban
`tests/smoke_nanovm_mercury.py` (QEMU, de punta a punta), la segunda mitad de
`tests/check_sdf.py` (la topología) y `tests/host/tunnel_filter_test.c`.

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
2. `mercury_gate` delimita, valida contra `modbus.tcp.request v1`, atenúa y
   sella una cápsula MCP1 firmada con la clave del enlace `gate_vmm0`. Es el
   mismo `gate.c` del escritorio, compilado para otro enlace; su contrato de
   flujo y de control no cambió.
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
  lado. `tests/check_sdf.py` lo comprueba sobre el SDF (N1 a N4) con siete
  defectos plantados que tiene que detectar.
- **Y además se filtra.** `tunnel_filter.c` deja pasar hacia la pila local solo
  ARP entre las dos direcciones del túnel y TCP/IPv4 desde `10.77.0.2:502`
  hacia `10.77.0.1`. Todo lo demás (IPv6, UDP, ICMP, DHCP, otras direcciones,
  otros puertos, fragmentos, opciones IP) se descarta y se cuenta por motivo;
  `vmm 0 status` lo muestra. La pila local, por su parte, está compilada sin
  UDP, ICMP, DHCP, IPv6, reenvío ni sockets que escuchen.

### Consola

El invitado usa `console=hvc0`: la virtio-console de libvmm. Sus colas serie
de sDDF son privadas del VMM (tienen dos escritores por región, así que no se
comparten); `guest_console.c` pasa los bytes a un par de anillos `sot/ring.h`
(`mr_con_shell_vmm0_*`) cuyo otro extremo es `sotsh_orch`. sotsh guarda los
últimos 4 KiB y los muestra, saneados, con `vmm 0 console`; `vmm 0 send` lleva
una línea en el otro sentido. El UART de la placa ya no está mapeado en la VM.

### Control

`sot/ctl.h`, como un slot LucAs, con el alias `vmm0`:

| Pedido | Qué hace |
|---|---|
| `STATUS` | estado, arranques, faltas atendidas por tipo (MMIO, VCPU, VGIC, VPPI y cuántas de estas se estacionaron), cápsulas verificadas / rechazadas / sin conexión, conexiones TCP locales (abiertas, establecidas, activas, fallidas), bytes en cada sentido, tramas del túnel y descartes por motivo, consola |
| `SLOT_STOP` | detiene el vCPU, corta las conexiones locales (el gate recibe `CLOSE`), resetea NIC y consola |
| `SLOT_START` | reinicio limpio: lo anterior, RAM en cero, registros del vCPU en cero, imágenes copiadas de nuevo, arranque |

Si libvmm no puede emular una salida, el slot pasa a `FALTA` y avisa con
`SOT_CTL_EVENT`.

### Operador sin escritorio

Este perfil no tiene compositor. `drivers/serial_term` ocupa el lugar de
`sotos-term`: lleva bytes entre el PL011 y `sotsh_orch`, sin ninguna otra
autoridad. `sotsh` es el mismo binario fuente, compilado con el manifiesto de
este SDF.

## Archivos

| Archivo | Qué es |
|---|---|
| `vmm.c` | ciclo de vida del invitado, plano de control, puntos de entrada de Microkit |
| `split_tcp.c` | el puente: cápsulas verificadas ⇄ conexión TCP local al invitado |
| `guest_link.c` | el "cable": colas privadas entre la virtio-net de libvmm y la interfaz de lwIP |
| `tunnel_filter.c` | qué tramas del invitado pertenecen al túnel (lógica pura, probada en el host) |
| `guest_console.c` | virtio-console de libvmm ⇄ anillos hacia sotsh |
| `guest_vtimer.c` | evita que un disparo del temporizador virtual que el invitado aún no habilitó cuelgue al VMM (pasa al reiniciar) |
| `vm_layout.h` | direcciones, IRQs y la subred del túnel; única copia en C |
| `include/lwipopts.h` | la pila local: solo ARP, IPv4 y TCP |
| `guest/nanovm.dts` | todo lo que el invitado cree que existe |
| `guest/S45sotbox` | gancho de arranque: dirección de `eth0` y el servidor |

El kernel invitado y su rootfs son los de referencia de libvmm, sin modificar.
El initramfs que arranca es ese mismo archivo con un segundo cpio agregado al
final (`tools/mkinitrd_overlay.py`) que trae el servidor y el gancho.

## Topología verificada

`tests/check_sdf.py` comprueba sobre `system/clementina_nanovm.system`:

- **N1** la VM no tiene canales ni dispositivos físicos; su RAM la ven solo ella y su VMM.
- **N2** el VMM y la VM no comparten región ni canal con ningún PD del pipeline de red, y sin `mercury_gate` no hay camino de la red al slot.
- **N3** los únicos vecinos del VMM son `mercury_gate`, `sotsh_orch` y su VM.
- **N4** cada dispositivo físico es de un solo PD, y ninguno es del slot.
- **N5** control, consola y terminal parten de `sotsh_orch`.
- **N6** un solo escritor por región de contrato.
- **N7** el lado no confiable es idéntico al del escritorio (mismos mapeos, IRQs y canales).

## Límites, a la vista

- **Rendimiento: no se midió.** Cada mensaje se copia varias veces (anillo,
  cápsula, lwIP, cola privada, virtio) y cada trama del invitado es al menos
  una salida de VM. La verificación Ed25519 se hace por mensaje. Sirve para
  Modbus; no hay ninguna cifra y no se optimizó nada.
- **Un solo puerto y un solo contrato.** El túnel alcanza únicamente
  `10.77.0.2:502` (`VM_TUNNEL_PORT`) y el gate conoce un solo contrato de
  pedido. Varios puertos o servicios exigen que el gate rotule cada conexión y
  que el puente elija destino: no está hecho. TODO(clementina).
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
  entregar. La prueba reinicia una vez y verifica que el invitado vuelve a
  servir desde su estado inicial; no hay prueba de muchos reinicios seguidos.
- **Sin Shadow Twin.** El perfil no tiene `mercury_shadow` ni gemelo: el gate
  sigue copiando cada mensaje al tap, nadie lo lee, y `mercury status` lo
  informa como muestras perdidas cuando el anillo se llena. Un gemelo para una
  nanoVM es otro problema.
- **Consola.** Los mensajes del kernel invitado anteriores a que registre
  `hvc0` no se ven (no hay consola temprana sin UART). sotsh guarda solo los
  últimos 4 KiB. Cada escritura del invitado despierta a sotsh dos veces (una
  la hace libvmm antes de que los bytes estén en el anillo).
- **La terminal del operador comparte el UART** con los mensajes de depuración
  de seL4 y de los PDs: se mezclan en pantalla. En un build `release` queda
  solo sotsh.
- **Claves.** Como en el resto del sistema: sin `keys/gate_vmm0.seed`, la clave
  del enlace es efímera y pública, y el gate lo anuncia al arrancar.
- Un vCPU, 256 MiB, sin pantalla (ver `userland/wayland_bridge/README.md`), sin
  introspección: `fault()` cuenta las salidas por tipo y nada más.
  TODO(clementina).
- **Integración con el escritorio: no.** `clementina.system` no incluye este
  slot. Hacerlo exige que el gate enrute entre dos slots (hoy sella todo para
  uno, elegido en el build).

## Qué se reusa sin tocar

seL4, Microkit, libvmm, sDDF (driver virtio-net, virtualizadores, copiador,
reloj), lwIP (el vendorizado por sDDF, compilado dos veces con opciones
distintas), el kernel y el rootfs de referencia de libvmm, libmodbus.
