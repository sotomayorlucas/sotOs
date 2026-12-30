# LucAs · ABI de Linux en espacio de usuario (Nivel 2)

Corre un ejecutable Linux aarch64 sin modificar dentro de un sotBox.

| Archivo | Qué es |
|---|---|
| `lucas.c` | el servidor de ABI: un PD que atiende las llamadas al sistema de su hijo |
| `guest_loader.[ch]` | cargador ELF y pila inicial (con entorno); lógica pura, probada en el host |
| `lucas_gfx.c`, `lucas_priv.h` | el módulo gráfico: socket Wayland emulado, `memfd`, `mmap` y el puente. **Solo se enlaza en un slot gráfico** |
| `guest_shm.[ch]` | `memfd_create` y `mmap` sobre una arena de la memoria del invitado; lógica pura, probada en el host |
| `linux_abi.h` | los números de llamada y de error que se entienden |
| `stub.c` | la imagen vacía con la que arranca el PD hijo |
| `guest/` | los programas invitados: `modbus_server` (libmodbus sin modificar) y `wl_demo` (un cliente Wayland), con una libc mínima |

## Cómo se atrapa una llamada

Un slot son dos PDs. El hijo (`sotbox_0`) ejecuta el programa; el padre
(`lucas_slot_0`) es su manejador de faltas.

1. El programa hace `svc #0` con el número en x8.
2. seL4 busca el número en x7, no lo reconoce y genera `UnknownSyscall`.
3. Microkit entrega la falta en `fault()` del padre.
4. El padre lee los registros del hijo (`seL4_TCB_ReadRegisters`), atiende la
   llamada y lo reanuda con `seL4_TCB_WriteRegisters`. Si la llamada bloquea
   (`accept`, `recv`, `select`), no lo reanuda hasta que llegue algo de Mercury.

No hay ningún cambio en el kernel. El kernel de depuración imprime "Reply
object already has unexecuted reply" cada vez que el padre vuelve a esperar con
una falta sin responder; es el mismo aviso que produce el monitor de Microkit y
no indica un error.

**Limitación conocida, sin resolver (OPEN_PROBLEMS P-01):** si x7 contiene un
número de llamada válido de seL4, el kernel la ejecuta en vez de generar la
falta. El LucAs de sotOs dependía de un parche al kernel para evitarlo.

## Qué soporta

Un proceso, un hilo, ELF estático no PIE.

- **En todo slot, 17 llamadas** (las de v0.1): `write`, `brk`, `socket`,
  `bind`, `listen`, `accept`/`accept4`, `recvfrom`, `sendto`, `pselect6`,
  `setsockopt`, `shutdown`, `close`, `nanosleep`, `ioctl`, `exit`/`exit_group`.
- **Solo en un slot gráfico, 9 más** (v0.2, `lucas_gfx.c`): `connect`,
  `sendmsg`, `recvmsg`, `ppoll`, `fcntl`, `memfd_create`, `ftruncate`, `mmap`,
  `munmap`.

Cualquier otra devuelve `-ENOSYS` y queda contada en `slot N status`.

**Un desvío, aislado.** La hoja de versiones fija que LucAs es para servicios
chicos y que lo gráfico pesado va a sotHyper. El slot gráfico va contra eso:
existe porque era la forma más corta de tener un cliente Wayland real detrás
de `wayland_bridge` antes de que sotHyper tenga dispositivos. Por eso está en
un archivo aparte que el servidor del slot 0 y el del gemelo no enlazan
(`tests/check_lucas_split.py` lo comprueba sobre los binarios): los dos PDs
que abren cápsulas siguen siendo exactamente el LucAs de v0.1. **No se planea
agrandar el slot gráfico** (hilos, una libc completa, libwayland): eso es de
sotHyper. Si el puente se muda al VMM, `lucas_gfx.c`, `guest_shm.[ch]` y el
slot 1 se pueden borrar sin tocar lo demás.

- Los sockets no son sockets: `accept` entrega conexiones que Mercury ya
  aceptó y `recv` entrega el contenido de cápsulas verificadas.
- `stdout`/`stderr` van a una terminal que el servidor dibuja en su ventana.
- `bind` no elige nada: el puerto lo fija el SDF.
- Los timeouts de `select` y de `ppoll` se ignoran salvo el de valor cero.
- `mmap` y `memfd_create` reparten tramos de la memoria que el invitado ya
  tiene (un cuarto de su región, debajo de la pila): el sotBox no puede mapear
  nada nuevo. Diferencias con Linux en `guest_shm.h`.
- `fcntl` acepta los flags y no los guarda; `connect` solo conoce un destino.

## Slots de consola y slots gráficos

El mismo `lucas.c` se compila tres veces (ver el `Makefile`):

| PD | Programa | Ventana | Red |
|---|---|---|---|
| `lucas_slot_0` | `modbus_server` | una terminal que dibuja LucAs con lo que el programa imprime | por Mercury |
| `twin_slot_0` | `modbus_server` | ninguna | solo `mercury_shadow` |
| `lucas_slot_1` | `wl_demo` | las del programa: es un cliente Wayland | ninguna |

En un slot gráfico (`SLOT_WINDOW_BRIDGE`) el invitado encuentra en su entorno
`XDG_RUNTIME_DIR=/run/sot` y `WAYLAND_DISPLAY=wayland-0`. Al conectarse a ese
socket habla con [wayland_bridge](../../userland/wayland_bridge/README.md), que
vive en este PD: `sendmsg` le entrega bytes y descriptores (solo se pueden
pasar `memfd`), `recvmsg` le devuelve eventos y el descriptor del mapa de
teclado. Lo que el programa imprime sale por el serie con el prefijo `slot1|`.

`sotsh`: `slot 1 status|start|stop`. Detenerlo cierra sus ventanas.

El LucAs de sotOs (x86_64, ~250 llamadas, hilos, señales, VFS, enlazado
dinámico) no se portó: sus traps y su manejo de memoria dependían de sotKernel.
Lo que falta está en OPEN_PROBLEMS P-03.

## Los mismos binarios en Linux

```sh
qemu-aarch64 build/guest/modbus_server.elf 1502
```

`tests/guest_on_linux.py` hace ese intercambio y `tests/smoke_qemu.py` exige
las mismas respuestas dentro del sotBox. `tests/wl_client_on_linux.py` corre
`build/guest/wl_demo.elf` contra un servidor Wayland de socket, y
`tests/wl_bridge_on_host.py` contra el puente alojado en un proceso del host.
