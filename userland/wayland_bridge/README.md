# wayland_bridge · ventanas de un invitado en el compositor del host

**Contrato, sin implementación en v0.1.**

Hoy las ventanas de un sotBox las dibuja su servidor de ABI (LucAs proyecta la
consola del invitado). El puente es lo que falta para que una aplicación
gráfica *dentro* del invitado tenga una ventana propia sin ver el framebuffer.

## Qué ya está

El compositor habla el formato de cable de Wayland sobre dos anillos
(`core/ipc_contracts/include/sot/wl.h`). Cada slot tiene, fijados en el SDF:

| Región | Tamaño | Slot | Compositor |
|---|---|---|---|
| `mr_wl_slotN_ctrl` | 16 KiB | `rw` | `rw` |
| `mr_wl_slotN_shm` | 4 MiB | `rw` | **`r`** |

y un canal con id 20..29 del lado del compositor, que es lo que le da a la
ventana su marco de sotBox.

## Qué tiene que hacer el puente

Vive en el PD del slot (el servidor LucAs o el VMM de sotHyper), del lado
confiable respecto del invitado.

1. **Ofrecerle al invitado un servidor Wayland.**
   - LucAs: emular el socket `$XDG_RUNTIME_DIR/wayland-0` (`socket`, `connect`,
     `sendmsg`/`recvmsg` con `SCM_RIGHTS`) y `memfd_create`/`mmap` para los
     pools. El LucAs del sotOs anterior lo hacía (tag
     `archive/pre-clementina`: `src/lucas/handlers_net.c`).
   - sotHyper: un dispositivo virtio que transporte los mensajes, y un proxy
     mínimo dentro del invitado.
2. **Reenviar los mensajes** del cliente al anillo `ctrl`, y los eventos de
   vuelta, sin interpretarlos, con dos excepciones:
   - `wl_shm.create_pool(id, fd, size)` → `create_pool(id, size)`. El puente
     recuerda qué memoria del invitado respalda ese pool.
   - `wl_keyboard.keymap`: el compositor anuncia "sin mapa"; el puente le
     entrega al cliente un mapa xkb fijo.
3. **Copiar píxeles.** En cada `wl_surface.commit`, copiar la zona dañada del
   pool del invitado a `mr_wl_slotN_shm`. Esa copia es el único punto por el
   que salen píxeles del invitado.
4. **Acotar.** Un invitado no puede hacer que el puente reserve memoria: una
   superficie por slot en v0.1, pools limitados al tamaño de la región.

## Qué no cambia

El compositor no confía en el puente más que en cualquier cliente: valida cada
mensaje y cada buffer. Un puente comprometido puede dibujar lo que quiera
dentro de su ventana y nada fuera de ella.

Límites del compositor que el puente hereda: sin puntero, sin popups, sin
subsuperficies, una ventana por cliente.
