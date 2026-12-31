# wayland_bridge · ventanas de un invitado en el compositor del host

**Corre sobre sotHyper desde v0.2.** Un cliente Wayland común, corriendo como
proceso Linux dentro de la nanoVM del slot 1, abre sus ventanas en el
escritorio del host sin ver el framebuffer ni mapear nada fuera de su memoria.

```
 sotbox_nanovm_0 (VM: Linux entero)             sothyper_vmm_0                           compositor
 ┌──────────────────────────────────┐ /dev/hvc1 ┌──────────────────────────────┐      ┌──────────────┐
 │ cliente Wayland                  │  tramas    │ wl_tunnel.c: valida, espejos   │      │ wl_server.c  │
 │   │ socket Unix real (SCM_RIGHTS)│═══════════►│   │ bytes + ids de descriptor │      │  valida todo │
 │   ▼                              │            │   ▼                           │      │              │
 │ wl_proxy (bytes, fds, píxeles)   │            │ wayland_bridge (bridge.c) ────┼─────►│ anillos ctrl │
 └──────────────────────────────────┘            │   └─ copia píxeles en cada commit ──►│ shm (solo r) │
   solo ve su RAM                                └──────────────────────────────┘      └──────────────┘
```

| Archivo | Qué es |
|---|---|
| `bridge.[ch]` | el traductor. Lógica pura: sin sockets, sin llamadas al sistema, sin memoria dinámica |
| `keymap.xkb` | el mapa de teclado xkb fijo (US) que se le entrega a los clientes |

Quien lo aloja le implementa `wb_ops_t`. Hoy hay tres anfitriones, y el
traductor es el mismo archivo en los tres:

| Anfitrión | Dónde | Para qué |
|---|---|---|
| `execution/sothyper/wl_tunnel.c` | el VMM del slot 1 | el sistema |
| `tests/host/bridge_host.c` | un proceso de Linux, con descriptores reales | probar el puente con clientes reales sin QEMU |
| `tests/host/bridge_test.c` | la propia prueba | mensaje por mensaje |

El cliente de prueba es `execution/lucas/guest/wl_demo.c`; el proxy que corre
en el invitado, `execution/sothyper/guest/wl_proxy.c`. El transporte entre el
invitado y el VMM, y por qué es una consola virtio, está en
[execution/sothyper/README.md](../../execution/sothyper/README.md).

## Qué hace el puente

Reenvía los mensajes sin interpretarlos, con tres excepciones:

1. **`wl_shm.create_pool(id, fd, size)`.** El descriptor no cruza. El puente le
   pide a su anfitrión la memoria que ese `fd` respalda, le reserva al pool un
   tramo de la región `mr_wl_slotN_shm` y reenvía `create_pool(id, tramo)`. Los
   offsets de `create_buffer` y el tamaño de `resize` se corren al tramo.
2. **`wl_surface.commit`.** Antes de reenviarlo copia el buffer adjunto de la
   memoria que le da su anfitrión a la región shm: entero si es un buffer
   distinto del último confirmado, solo lo dañado si es el mismo. **Es el único
   punto por el que entran píxeles a la región que ve el compositor**, y esa
   región siempre contiene un cuadro confirmado, nunca uno a medio dibujar. En
   sotHyper la "memoria del pool" es un espejo en el VMM que el proxy mantiene
   al día mandando los bloques que cambian.
3. **`wl_keyboard.keymap`.** El compositor anuncia "sin mapa"; el puente lo
   convierte en formato xkb v1 con un descriptor a `keymap.xkb`, como exige el
   protocolo estándar (libwayland no acepta ese evento sin descriptor).

Además: cuando el invitado cierra su socket, termina o se lo reinicia, el
puente manda `SOT_WL_TRANSPORT_RESET` (sot/wl.h) y el compositor cierra sus
ventanas. Un mensaje del invitado al objeto 0 corta la conexión en el puente:
ese pedido es del puente, no del invitado.

Desde v1.1 hay una cuarta cosa: en cada `commit`, después de copiar los píxeles,
el puente deja escrito en la página de `sot/zsurface.h` de ese cliente qué buffer
de la región hay que mostrar (dónde quedó, cuánto mide, cuál de los que alterna
el programa es el activo). Es lo que `z_core` copia, valida y usa para leer.

## Qué no cambia

El compositor no confía en el puente más que en cualquier cliente: valida cada
mensaje y cada buffer contra el tamaño de la región. Un puente comprometido
puede dibujar lo que quiera dentro de sus ventanas y nada fuera de ellas. El
marco `SOTBOX`, la etiqueta del slot y el prefijo `dice:` del título los pone
el compositor por el canal por el que llegan los mensajes.

`tests/check_sdf.py` (I9) comprueba que la región shm de cada slot la mapean
solo quien aloja el puente y el compositor: ni la VM ni un sotBox pueden
escribirla salteándose la copia. Y el anfitrión del puente está fuera del TCB
de G3: el VMM de sotHyper se asume comprometible por su invitado, y lo que eso
le da es dibujar dentro de sus propias ventanas.

## Qué se probó y con qué

| Prueba | Cliente | Qué hay entre el cliente y el compositor |
|---|---|---|
| `tests/host/bridge_test.c` | la propia prueba, mensaje por mensaje | `bridge.c` + `wl_server.c` reales; el anfitrión del puente es de la prueba |
| `tests/wl_client_on_linux.py` | `wl_demo` bajo `qemu-aarch64` | nada nuestro: un servidor Wayland de socket mínimo. Muestra que el cliente es un cliente Linux real (AF_UNIX, SCM_RIGHTS, memfd) |
| `tests/wl_bridge_on_host.py` | `wl_demo` bajo `qemu-aarch64`, y la **libwayland-client real del host** por ctypes | socket Unix de Linux + `bridge.c` + `wl_server.c` (`tests/host/bridge_host.c`) |
| `tests/wl_tunnel_on_host.py` | `wl_demo` bajo `qemu-aarch64` | socket Unix de Linux + `wl_proxy` (también bajo `qemu-aarch64`) + un socketpair en lugar del dispositivo + `wl_tunnel.c` + `bridge.c` + `wl_server.c` (`tests/host/tunnel_host.c`). Además, nueve casos de proxy hostil |
| `tests/wl_keymap_check.py` | libxkbcommon del host | carga `keymap.xkb` y traduce teclas |
| `tests/smoke_qemu.py` | `wl_demo` dentro del Linux de la nanoVM | todo lo anterior con el dispositivo real (virtio-console de libvmm), sobre seL4 en QEMU, con teclado y puntero reales |

## Lo que hay que decir sin vueltas

- **`wl_demo` no usa libwayland-client.** En el árbol no hay una libc de Linux
  aarch64 contra la cual enlazarla (los programas del invitado se compilan con
  el GCC *bare-metal* y una libc mínima propia). `wl_demo` escribe en el socket
  lo mismo que escribiría libwayland, con los opcodes de `wayland.xml` y
  `xdg-shell.xml`, y corre sin cambios contra un servidor Wayland de socket en
  Linux. Es "un cliente Wayland estándar"; no es "una aplicación sin modificar
  de una distribución".
- **Con la libwayland-client real se llegó hasta el pool**, y solo en el host,
  contra el puente alojado en un proceso: conectar, registro, `bind`,
  `wl_shm.create_pool` con su descriptor, `create_buffer`, `attach`, `commit`
  (los píxeles cruzan) y `wl_keyboard.keymap` con descriptor. **No** se probó
  `xdg-shell` con libwayland (sus interfaces las genera `wayland-scanner`, que
  no está en esta máquina), ni libwayland dentro del invitado, ni libwayland a
  través del túnel de sotHyper.
- **Desde v0.9, dos programas de Linux de verdad**: la terminal `havoc` 0.7.0 y el
  visor `swayimg` 4.7, binarios de Alpine sin modificar, con la
  libwayland-client y la libxkbcommon de Alpine, dentro de la nanoVM y con
  `xdg-shell` (`tests/desktop_apps_qemu.py`). Lo que dice el punto anterior sobre
  hasta dónde se llegó con libwayland vale para la prueba del host, que no cambió.
- **No corre GTK ni SDL.** El invitado ya es un Linux, que era lo que faltaba
  del lado del cliente; lo que falta ahora está del lado del compositor (la
  lista de abajo) y en el rootfs de referencia, que no trae esas bibliotecas.
- **El rendimiento no se midió, y el diseño no lo busca.** Ver los límites.

## Límites

- Mensajes de hasta 1024 bytes (`SOT_WL_MSG_MAX`); Wayland admite 4096.
- Un cliente por puente; hasta 4 pools y 64 objetos seguidos por él; hasta 4
  ventanas por cliente en el compositor. En el slot 1 hay tres puentes desde v0.9,
  uno por cliente, cada uno con su túnel, sus anillos y su región de píxeles.
- La suma de los pools de un cliente no pasa de 4 MiB (la región shm): eso es
  una sola superficie de 1024x1024, o varias más chicas.
- **Costo de los píxeles en sotHyper.** Cada cuadro se copia del pool del
  cliente a una trama (en el invitado), de la trama al espejo (en el VMM), del
  espejo a la región shm (el puente) y de ahí al scanout (el compositor). Las
  tramas cruzan una consola virtio de a una página por salida de VM. El proxy
  compara todos los pools con su copia en cada tanda de pedidos del cliente, y
  manda solo los bloques de 4 KiB que cambiaron. Para un cliente que redibuja
  ante un evento alcanza; para video, juegos o animación continua, no.
- Si el compositor detiene al cliente por un error de protocolo, el puente no
  se entera. En sotHyper, lo que el cliente siga mandando se acumula hasta un
  tope y entonces el VMM corta la conexión y el cliente ve su socket cerrado.
  `TODO(clementina)` en `bridge.h`: devolverle un `wl_display.error`.
- Un pool solo puede crecer (`wl_shm_pool.resize`) si es el último que se
  abrió, y el espacio de un pool cerrado se reusa recién cuando el cliente no
  tiene ninguno abierto.
- El archivo que se le entrega al cliente (el mapa de teclado) no pasa de 8 KiB.
- Lo que el invitado imprime sale por su consola (`slot 1 console` en sotsh),
  no por el serie de depuración.

## Qué necesitó cada entorno de ejecución

El puente se integró primero sobre LucAs (un andamio, ya retirado) y después
sobre sotHyper. La comparación queda porque explica el diseño:

| | LucAs (v0.2 temprano, retirado) | sotHyper (hoy) |
|---|---|---|
| Quién ofrece el socket | el servidor de ABI emulaba `connect`/`sendmsg`/`recvmsg` | el kernel Linux del invitado: el socket es real. `wl_proxy` escucha en `wayland-0` |
| Cómo salen los mensajes del invitado | no salían: el puente vivía en el mismo PD que atendía la llamada | por una segunda virtio-console, en tramas |
| Dónde vive `bridge.c` | en `lucas_slot_1` | en el VMM (`execution/sothyper/wl_tunnel.c`): sus `wb_ops_t` son la única parte nueva |
| Memoria de un pool | un tramo de la memoria del invitado que LucAs administraba; `pool_memory` era un puntero | un espejo en el VMM que el proxy mantiene mandando los bloques que cambian |
| Llamadas que hubo que agregar | nueve, solo en el slot gráfico | ninguna: es Linux. LucAs volvió a 17 |
| Mapa de teclado | un `memfd` de LucAs | un `memfd` que crea el proxy con el texto que le manda el VMM |

## Próximos pasos hacia GTK o SDL

En orden; cada uno es verificable por separado.

1. **`xdg-shell` con libwayland** en el host: generar las interfaces con
   `wayland-scanner` y repetir `tests/wl_bridge_on_host.py` con
   `weston-simple-shm`. Encuentra lo que le falta al compositor sin tocar el
   invitado.
2. **Lo que un toolkit pide y el compositor no tiene:** `wl_output`,
   `wl_subcompositor`, `wl_data_device_manager`, `xdg_wm_base` versión 2 o más
   con popups (`xdg_positioner`), `wl_surface.set_buffer_scale`,
   `xdg_decoration` (para que el cliente no dibuje su propio marco), cursores (`wl_pointer.set_cursor`
   hoy se ignora). SDL con el backend `wayland` y render por software necesita
   menos que GTK: es el primer objetivo razonable.
3. **Un rootfs con esas bibliotecas** para el invitado (el de referencia de
   libvmm es un Buildroot mínimo), y más de 4 MiB de pools.
4. **Mensajes de 4096 bytes** (`SOT_WL_MSG_MAX`), y un número de clientes que no
   haya que fijar en el SDF (hoy son tres; el cuarto espera en la cola del socket
   de un proxy).
5. **Rendimiento.** Una ventana de memoria compartida entre el proxy y el VMM
   en lugar de mandar los píxeles por la consola, daño parcial de punta a
   punta (el compositor hoy repinta la ventana entera), o dmabuf.

Lo que **no** se planea: volver a alojar el puente en LucAs, ni llevarle a
LucAs una libc completa o libwayland. Pediría TLS, hilos, `futex`, `eventfd`,
señales y decenas de llamadas más, que es exactamente la cinta de correr que
la hoja de versiones descarta.
