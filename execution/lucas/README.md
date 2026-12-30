# LucAs · ABI de Linux en espacio de usuario (Nivel 2)

Corre un ejecutable Linux aarch64 sin modificar dentro de un sotBox.

| Archivo | Qué es |
|---|---|
| `lucas.c` | el servidor de ABI: un PD que atiende las llamadas al sistema de su hijo |
| `guest_loader.[ch]` | cargador ELF y pila inicial; lógica pura, probada en el host |
| `linux_abi.h` | los números de llamada y de error que se entienden |
| `stub.c` | la imagen vacía con la que arranca el PD hijo |
| `guest/` | el programa de la demo: libmodbus sin modificar + una libc mínima |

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

## Qué soporta v0.1

Un proceso, un hilo, ELF estático no PIE. 17 llamadas: `write`, `brk`,
`socket`, `bind`, `listen`, `accept`/`accept4`, `recvfrom`, `sendto`,
`pselect6`, `setsockopt`, `shutdown`, `close`, `nanosleep`, `ioctl`,
`exit`/`exit_group`. Cualquier otra devuelve `-ENOSYS` y queda contada en
`slot 0 status`.

- Los sockets no son sockets: `accept` entrega conexiones que Mercury ya
  aceptó y `recv` entrega el contenido de cápsulas verificadas.
- `stdout`/`stderr` van a una terminal que el servidor dibuja en su ventana.
- `bind` no elige nada: el puerto lo fija el SDF.
- Los timeouts de `select` se ignoran salvo el de valor cero.

El LucAs de sotOs (x86_64, ~250 llamadas, hilos, señales, VFS, enlazado
dinámico) no se portó: sus traps y su manejo de memoria dependían de sotKernel.
Lo que falta está en OPEN_PROBLEMS P-03.

## El mismo binario en Linux

```sh
qemu-aarch64 build/guest/modbus_server.elf 1502
```

`tests/guest_on_linux.py` hace ese intercambio y `tests/smoke_qemu.py` exige
las mismas respuestas dentro del sotBox.
