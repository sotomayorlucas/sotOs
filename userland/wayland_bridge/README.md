# wayland_bridge · ventanas de un invitado en el compositor del host

**Implementado en v0.2 para LucAs.** Un cliente Wayland común, corriendo como
proceso Linux dentro de un sotBox, abre sus ventanas en el escritorio del host
sin ver el framebuffer ni mapear nada fuera de su memoria.

```
 sotbox_1 (proceso Linux)          lucas_slot_1 (servidor de ABI)             compositor
 ┌──────────────────────┐  svc   ┌──────────────────────────────────┐      ┌──────────────┐
 │ cliente Wayland      │───────►│ socket Unix emulado (lucas.c)    │      │ wl_server.c  │
 │  connect/sendmsg/    │        │   │ bytes + descriptores         │      │  valida todo │
 │  recvmsg (SCM_RIGHTS)│        │   ▼                              │      │              │
 │ memfd + mmap (pool)  │        │ wayland_bridge (bridge.c) ───────┼─────►│ anillos ctrl │
 └──────────────────────┘        │   └─ copia píxeles en cada commit┼─────►│ shm (solo r) │
   solo ve su memoria            └──────────────────────────────────┘      └──────────────┘
```

| Archivo | Qué es |
|---|---|
| `bridge.[ch]` | el traductor. Lógica pura: sin sockets, sin llamadas al sistema, sin memoria dinámica |
| `keymap.xkb` | el mapa de teclado xkb fijo (US) que se le entrega a los clientes |

El cliente de prueba está en `execution/lucas/guest/wl_demo.c` y el anfitrión
del puente (socket, `memfd`, `mmap`) en `execution/lucas/lucas_gfx.c`.

## Qué hace el puente

Reenvía los mensajes sin interpretarlos, con tres excepciones:

1. **`wl_shm.create_pool(id, fd, size)`.** El descriptor no cruza. El puente le
   pide a su anfitrión la memoria que ese `fd` respalda, le reserva al pool un
   tramo de la región `mr_wl_slotN_shm` y reenvía `create_pool(id, tramo)`. Los
   offsets de `create_buffer` y el tamaño de `resize` se corren al tramo.
2. **`wl_surface.commit`.** Antes de reenviarlo copia el buffer adjunto de la
   memoria del invitado a la región shm: entero si es un buffer distinto del
   último confirmado, solo lo dañado si es el mismo. **Es el único punto por el
   que salen píxeles del invitado**, y la región siempre contiene un cuadro
   confirmado, nunca uno a medio dibujar.
3. **`wl_keyboard.keymap`.** El compositor anuncia "sin mapa"; el puente lo
   convierte en formato xkb v1 con un descriptor a `keymap.xkb`, como exige el
   protocolo estándar (libwayland no acepta ese evento sin descriptor).

Además: cuando el invitado cierra su socket, termina o se lo reinicia, el
puente manda `SOT_WL_TRANSPORT_RESET` (sot/wl.h) y el compositor cierra sus
ventanas. Un mensaje del invitado al objeto 0 corta la conexión en el puente:
ese pedido es del puente, no del invitado.

## Qué no cambia

El compositor no confía en el puente más que en cualquier cliente: valida cada
mensaje y cada buffer contra el tamaño de la región. Un puente comprometido
puede dibujar lo que quiera dentro de sus ventanas y nada fuera de ellas. El
marco `SOTBOX`, la etiqueta del slot y el prefijo `dice:` del título los pone
el compositor por el canal por el que llegan los mensajes.

`tests/check_sdf.py` (I9) comprueba que la región shm de cada slot la mapean
solo su servidor de ABI y el compositor: el sotBox no puede escribirla
salteándose la copia.

## Qué se probó y con qué

| Prueba | Cliente | Qué hay entre el cliente y el compositor |
|---|---|---|
| `tests/host/bridge_test.c` | la propia prueba, mensaje por mensaje | `bridge.c` + `wl_server.c` reales; el anfitrión del puente es de la prueba |
| `tests/wl_client_on_linux.py` | `wl_demo` bajo `qemu-aarch64` | nada nuestro: un servidor Wayland de socket mínimo. Muestra que el cliente es un cliente Linux real (AF_UNIX, SCM_RIGHTS, memfd) |
| `tests/wl_bridge_on_host.py` | `wl_demo` bajo `qemu-aarch64`, y la **libwayland-client real del host** por ctypes | socket Unix de Linux + `bridge.c` + `wl_server.c` (`tests/host/bridge_host.c`) |
| `tests/wl_keymap_check.py` | libxkbcommon del host | carga `keymap.xkb` y traduce teclas |
| `tests/smoke_qemu.py` | `wl_demo` dentro del sotBox del slot 1 | LucAs + `bridge.c` + el compositor, sobre seL4 en QEMU, con teclado y puntero reales |

## Lo que hay que decir sin vueltas

- **`wl_demo` no usa libwayland-client.** En el árbol no hay una libc de Linux
  aarch64 contra la cual enlazarla (el invitado se compila con el GCC
  *bare-metal* y una libc mínima propia). `wl_demo` escribe en el socket lo
  mismo que escribiría libwayland, con los opcodes de `wayland.xml` y
  `xdg-shell.xml`, y corre sin cambios contra un servidor Wayland de socket en
  Linux. Es "un cliente Wayland estándar"; no es "una aplicación sin modificar
  de una distribución".
- **Con la libwayland-client real se llegó hasta el pool.** En el host, por
  ctypes: conectar, registro, `bind`, `wl_shm.create_pool` con su descriptor,
  `create_buffer`, `attach`, `commit` (los píxeles cruzan) y
  `wl_keyboard.keymap` con descriptor. **No** se probó `xdg-shell` con
  libwayland (sus interfaces las genera `wayland-scanner`, que no está en esta
  máquina), ni libwayland dentro del sotBox.
- **No corre GTK ni SDL.** Ver la lista de abajo.

## Límites

- Mensajes de hasta 1024 bytes (`SOT_WL_MSG_MAX`); Wayland admite 4096.
- Un cliente por slot; hasta 4 pools y 64 objetos seguidos por el puente; hasta
  4 ventanas por cliente en el compositor.
- La suma de los pools de un cliente no pasa de 4 MiB (la región shm).
- Si el compositor detiene al cliente por un error de protocolo, el puente no
  se entera: el cliente queda esperando y la ventana muestra el motivo.
  `TODO(clementina)` en `bridge.h`: devolverle un `wl_display.error`.
- Un slot es de consola o gráfico, no las dos cosas: comparte un solo par de
  anillos con el compositor. En un slot gráfico, lo que el invitado imprime
  sale por el serie de depuración.
- En LucAs, todos los `mmap` de un mismo `memfd` devuelven la misma dirección
  y un `memfd` no se puede agrandar si tiene un vecino (`guest_shm.h`).

## Qué necesita cada entorno de ejecución

| | LucAs (hecho) | sotHyper (pendiente, P-09 + P-10) |
|---|---|---|
| Quién ofrece el socket | el servidor de ABI emula `connect`/`sendmsg`/`recvmsg` sobre `$XDG_RUNTIME_DIR/wayland-0` | el kernel Linux del invitado: el socket es real. Hace falta un **proxy dentro del invitado** que escuche en `wayland-0` |
| Cómo salen los mensajes del invitado | no salen: el puente vive en el mismo PD que atiende la llamada | un **dispositivo virtio** entre el proxy y el VMM (virtio-console alcanza para los bytes; virtio-wl o virtio-gpu con contexto cross-domain es lo que usa crosvm) |
| Dónde vive `bridge.c` | en `lucas_slot_N` | en el VMM (`execution/sothyper/`), igual: sus `wb_ops_t` son la única parte nueva |
| Memoria de un pool | un tramo de la memoria del invitado que LucAs administra (`guest_shm.c`); `pool_memory` es un puntero | páginas del invitado que el proxy fija y anuncia; `pool_memory` traduce direcciones físicas del invitado. Alternativa: que el proxy copie al dispositivo |
| Llamadas que hubo que agregar | `connect`, `sendmsg`, `recvmsg`, `ppoll`, `fcntl`, `memfd_create`, `ftruncate`, `mmap`, `munmap`, solo en el slot gráfico (`execution/lucas/lucas_gfx.c`) | ninguna: es Linux |
| Mapa de teclado | un `memfd` de LucAs | un `memfd` que crea el proxy con el texto que le manda el VMM |

## Por qué en LucAs, si el destino es sotHyper

La hoja de versiones dice que la compatibilidad con software Linux sin
modificar la da sotHyper, y que LucAs no se agranda para alcanzarla. El puente
se probó primero en LucAs porque sotHyper todavía no tiene dispositivos (P-09)
y hacía falta un cliente real del otro lado para validar el traductor y el
compositor. El costo son nueve llamadas y un módulo (`lucas_gfx.c`) que solo se
enlazan en el slot gráfico; el LucAs del slot 0 no cambió
(`tests/check_lucas_split.py`). Lo que queda de este trabajo cuando el puente
se mude al VMM es lo que importa: `bridge.c`, el compositor con puntero y
varias ventanas, `wl_demo` y las pruebas. El slot gráfico de LucAs es andamio.

## Próximos pasos hacia GTK o SDL

En orden; cada uno es verificable por separado. **El camino es sotHyper**: con
un kernel Linux en el invitado, GTK y SDL corren con la libc de su
distribución y no hay que emular nada.

1. **El puente en sotHyper** (depende de P-09): el proxy dentro del invitado y
   el dispositivo, según la tabla de arriba. `bridge.c` no cambia: se escriben
   otros `wb_ops_t`.
2. **`xdg-shell` con libwayland** en el host: generar las interfaces con
   `wayland-scanner` y repetir `tests/wl_bridge_on_host.py` con
   `weston-simple-shm`. No depende de sotHyper y encuentra lo que le falta al
   compositor antes de tener el invitado.
3. **Lo que un toolkit pide y el compositor no tiene:** `wl_output`,
   `wl_subcompositor`, `wl_data_device_manager`, `xdg_wm_base` versión 2 o más
   con popups (`xdg_positioner`), `wl_surface.set_buffer_scale`,
   `xdg_decoration` (para que el cliente no dibuje su propio marco), repetición
   de teclas (`wl_keyboard.repeat_info`) y cursores (`wl_pointer.set_cursor`
   hoy se ignora). SDL con el backend `wayland` y render por software necesita
   menos que GTK: es el primer objetivo razonable.
4. **Mensajes de 4096 bytes** (`SOT_WL_MSG_MAX`) y más de un cliente por slot
   (hoy el segundo `connect` recibe `ECONNREFUSED`).
5. **Rendimiento.** Cada `commit` copia el buffer; el compositor lo vuelve a
   copiar al scanout. Para video o juegos hace falta daño parcial de punta a
   punta (el compositor hoy repinta la ventana entera) o dmabuf.

Lo que **no** se planea: llevar libwayland, musl o un toolkit al slot gráfico
de LucAs. Pediría TLS, hilos, `futex`, `eventfd`, señales y decenas de
llamadas más, que es exactamente la cinta de correr que la hoja de versiones
descarta.
