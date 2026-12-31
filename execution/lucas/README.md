# LucAs · ABI de Linux en espacio de usuario (Nivel 2)

Corre un ejecutable Linux sin modificar dentro de un sotBox. Desde v0.5, de
dos arquitecturas: aarch64 y riscv64 (`make ARCH=riscv64`).

| Archivo | Qué es |
|---|---|
| `lucas.c` | el servidor de ABI: un PD que atiende las llamadas al sistema de su hijo |
| `guest_loader.[ch]` | cargador ELF y pila inicial; lógica pura, probada en el host |
| `capsule_intake.[ch]` | qué se hace con cada cápsula que llega (se abre siempre, exista o no su conexión); lógica pura, probada en el host |
| `linux_abi.h` | los números de llamada y de error que se entienden: los de la tabla genérica de Linux, la misma para las dos arquitecturas |
| `arch/<arquitectura>/guest_cpu.h` | **lo único del servidor que depende de la arquitectura**: en qué registros viaja una llamada y con qué instrucción se hace. Seis funciones sobre los registros del hilo invitado; `lucas.c` no nombra ninguno |
| `arch/<arquitectura>/guest_elf.h` | qué máquina tiene que declarar el ELF que se carga |
| `stub.c` | la imagen vacía con la que arranca el PD hijo |
| `guest/` | programas Linux estáticos con una libc mínima (cómo arrancan y cómo llaman al sistema, en `guest/arch/<arquitectura>/`): `modbus_server` (libmodbus sin modificar), que corre acá y también dentro de la nanoVM de sotHyper; `dnp3_outstation` (opendnp3 2.0.1 sin modificar, en C++ sin biblioteca estándar: [guest/dnp3/](guest/dnp3/README.md)), que corre en el slot 2; `kv_server` (el lector de hiredis 0.14.1 sin modificar, con un almacén clave-valor nuestro encima: [guest/resp/](guest/resp/)), que corre en el slot 3; y `wl_demo` (un cliente Wayland), que corre solo en la nanoVM |

## Cómo se atrapa una llamada

Un slot son dos PDs. El hijo (`sotbox_0`, o `sotbox_2` en el slot 2) ejecuta el
programa; el padre (`lucas_slot_0`, `lucas_slot_2`) es su manejador de faltas.

1. El programa hace su llamada: en aarch64, `svc #0` con el número en x8; en
   riscv64, `ecall` con el número en a7.
2. seL4 no reconoce el número y genera `UnknownSyscall`. En aarch64, porque
   busca el suyo en x7; en riscv64 lo busca en el mismo a7, pero los suyos son
   negativos y los de Linux no.
3. Microkit entrega la falta en `fault()` del padre.
4. El padre lee los registros del hijo (`seL4_TCB_ReadRegisters`), atiende la
   llamada y lo reanuda con `seL4_TCB_WriteRegisters`. Si la llamada bloquea
   (`accept`, `recv`, `select`), no lo reanuda hasta que llegue algo de Mercury.

No hay ningún cambio en el kernel. El kernel de depuración imprime "Reply
object already has unexecuted reply" cada vez que el padre vuelve a esperar con
una falta sin responder; es el mismo aviso que produce el monitor de Microkit y
no indica un error.

**Limitación conocida, sin resolver (OPEN_PROBLEMS P-01):** en aarch64, si x7
contiene un número de llamada válido de seL4, el kernel la ejecuta en vez de
generar la falta. El LucAs de sotOs dependía de un parche al kernel para
evitarlo. En riscv64 esa coincidencia accidental no puede darse (un número de
Linux nunca es uno de seL4); queda, en las dos, que un invitado haga una
llamada de seL4 a propósito, con las capacidades mínimas que tiene.

## Qué soporta

Un proceso, un hilo, ELF estático no PIE, y **17 llamadas al sistema**:
`write`, `brk`, `socket`, `bind`, `listen`, `accept`/`accept4`, `recvfrom`,
`sendto`, `pselect6`, `setsockopt`, `shutdown`, `close`, `nanosleep`, `ioctl`,
`exit`/`exit_group`. Cualquier otra devuelve `-ENOSYS` y queda contada en
`slot 0 status`.

Están todas en una tabla (`lucas_syscalls`, en `lucas.c`) y no hay otro camino
por el que se atienda una llamada. `tests/check_lucas_syscalls.py` lee esa
tabla **del binario** (los tres slots y sus tres gemelos) y falla si no son exactamente esas 17.
Llevar un segundo programa, en otro lenguaje y con otro protocolo, no agregó
ninguna: lo que el invitado DNP3 necesitaba se resolvió en su libc mínima. La cuenta es una decisión de alcance
([ROADMAP.md](../../docs/ROADMAP.md), principio 1): LucAs es para servicios
chicos y estáticos, donde importa que quien abre las cápsulas sea mínimo. Lo
que pide más que esto (sockets Unix, `mmap`, hilos, una libc completa) corre
en una nanoVM de [sotHyper](../sothyper/README.md), con un Linux de verdad.

- Los sockets no son sockets: `accept` entrega conexiones que Mercury ya
  aceptó y `recv` entrega el contenido de cápsulas verificadas.
- `stdout`/`stderr` van a una terminal que el servidor dibuja en su ventana.
- `bind` no elige nada: el puerto lo fija el SDF.
- Los timeouts de `select` se ignoran salvo el de valor cero.
- Un descriptor de conexión vale para UNA conexión. Mercury reusa el lugar de
  una conexión apenas se cierra del lado de la red, quizá antes de que el
  invitado cierre su descriptor; desde v0.5 el servidor distingue las dos
  (`fd_conn`, en `lucas.c`): el descriptor viejo lee un fin de flujo, no
  puede escribir, y su `close()` no toca la conexión nueva. Desde v0.7 lo
  que las distingue es la época que Mercury le pone a cada conexión
  (`sot/stream.h`), y viaja en cada registro: un cierre que sale tarde lleva
  la de la suya y el gate lo descarta, aunque en ese lugar ya haya otra.

## El slot gráfico que hubo en v0.2, y por qué ya no está

Mientras sotHyper no tenía dispositivos, `wayland_bridge` se integró primero
sobre LucAs: un segundo slot (`lucas_slot_1`, `lucas_gfx_slot.elf`) con nueve
llamadas más (`connect`, `sendmsg`, `recvmsg`, `ppoll`, `fcntl`,
`memfd_create`, `ftruncate`, `mmap`, `munmap`) y un cliente Wayland adentro.
Sirvió para validar el puente y el compositor con un cliente real, y se dejó
aislado y marcado como andamio. Al cerrar v0.2 el puente pasó al VMM de
sotHyper y el andamio se borró entero: `lucas_gfx.c`, `guest_shm.[ch]`,
`lucas_priv.h`, su binario y su PD. La historia está en git
(`git log -- execution/lucas/lucas_gfx.c`).

## Variantes

El mismo `lucas.c` se compila seis veces (ver el `Makefile`). Entre una
variante y otra cambian la identidad con que verifica cápsulas, el contrato
que esas cápsulas tienen que atestiguar, el tamaño de la memoria del invitado
y el programa; el código que atiende llamadas es el mismo.

| PD | Binario | Programa | Contrato de sus cápsulas | Ventana | Red |
|---|---|---|---|---|---|
| `lucas_slot_0` | `lucas_slot.elf` | `modbus_server` | `modbus.tcp.request` | una terminal que dibuja LucAs con lo que el programa imprime | por Mercury (slot 0, `:502`) |
| `twin_slot_0` | `twin_slot.elf` | `modbus_server` | `modbus.tcp.request` | ninguna | solo `mercury_shadow` |
| `lucas_slot_2` | `lucas_slot2.elf` | `dnp3_outstation` | `dnp3.request` | una terminal, igual | por Mercury (slot 2, `:20000`) |
| `twin_slot_2` | `twin_slot2.elf` | `dnp3_outstation` | `dnp3.request` | ninguna | solo `mercury_shadow` |
| `lucas_slot_3` | `lucas_slot3.elf` | `kv_server` | `resp.request` | ninguna | por Mercury (slot 3, `:6379`) |
| `twin_slot_3` | `twin_slot3.elf` | `kv_server` | `resp.request` | ninguna | solo `mercury_shadow` |

`sotsh`: `slot <n> status|start|stop`, con `n` 0, 2 o 3.

El LucAs de sotOs (x86_64, ~250 llamadas, hilos, señales, VFS, enlazado
dinámico) no se portó: sus traps y su manejo de memoria dependían de sotKernel.
Lo que falta está en OPEN_PROBLEMS P-03.

## Los mismos binarios en Linux

```sh
qemu-aarch64 build/guest/modbus_server.elf 1502
qemu-aarch64 build/guest/dnp3_outstation.elf 20001
```

`tests/guest_on_linux.py` hace ese intercambio y `tests/smoke_qemu.py` exige
las mismas respuestas dentro del sotBox (y dentro de la nanoVM, por el otro
puerto). `tests/dnp3_guest_on_linux.py` hace lo mismo con la estación DNP3 y
comprueba, con `qemu-aarch64 -strace`, que no usa ninguna llamada fuera de las
17. `tests/wl_client_on_linux.py` corre `build/guest/wl_demo.elf` contra
un servidor Wayland de socket; `tests/wl_bridge_on_host.py`, contra el puente
alojado en un proceso del host; y `tests/wl_tunnel_on_host.py`, contra el
proxy y el túnel de sotHyper.
