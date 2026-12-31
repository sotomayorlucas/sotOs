# dnp3_outstation · el invitado DNP3

El programa que corre en el slot 2 y en su gemelo: una estación remota
(*outstation*) DNP3 sobre TCP. Es un ejecutable Linux estático, igual que
`modbus_server`, de la arquitectura para la que se construya (aarch64 o, desde
v0.5, riscv64), y se puede correr fuera del sistema:

    qemu-aarch64 build/guest/dnp3_outstation.elf 20001
    qemu-riscv64 build/riscv64/guest/dnp3_outstation.elf 20001

## Qué es de quién

| | Origen | Licencia |
|---|---|---|
| Capa de enlace, capa de transporte y outstation | **opendnp3 2.0.1, sin modificar** (`third_party/pins.lock`; los 112 archivos de `opendnp3_sources.mk`) | Apache-2.0 |
| `dnp3_outstation.cpp` | este repositorio: lo que opendnp3 le pide a la plataforma (ejecutor, salida por socket, registro, comandos) y `main` | MIT |
| `cxx_support.cpp`, `cxx/` | este repositorio: lo mínimo de C++ para enlazar sin libstdc++ | MIT |
| `../linux_libc.c`, `../include/` | la libc mínima de los invitados | MIT |

Lo nuestro es del mismo tamaño y de la misma forma que el ejemplo para AVR que
trae opendnp3 (`embedded/atmelavr/demooutstation`): opendnp3 2.0 está pensado
para que la plataforma le dé un ejecutor y un canal, y nada más.

Ningún archivo de opendnp3 se toca. El `Makefile` comprueba, antes de compilar,
que el árbol es el commit de `pins.lock` y que no tiene cambios.

## Por qué esta versión

Un slot LucAs atiende 17 llamadas al sistema: sockets, `write`, `brk`. No tiene
hilos, ni `mmap`, ni archivos, ni dónde correr la biblioteca estándar de C++.
opendnp3 3.x necesita todo eso. La serie 2.0 no: su núcleo (`openpal` y
`opendnp3`, sin el maestro) se compila con `-fno-exceptions -fno-rtti` y solo
incluye `<cstdint>`, `<cstring>` y poco más, que acá resuelven las cabeceras de
`cxx/` sobre la libc mínima.

Es, entonces, código de 2014 que no se puede arreglar sin cambiarlo: el caso
para el que existe sotOs.

## Límites

- **Tiempo lógico.** LucAs no le da reloj al slot. El ejecutor cuenta un
  milisegundo por vuelta de su lazo, así que los plazos de opendnp3 no miden
  tiempo real.
- **Sin respuestas no solicitadas ni confirmación de enlace**: quedan fuera del
  contrato de v0.4 (`docs/OPEN_PROBLEMS.md`, P-13).
- **Un maestro por vez.**
- **La memoria no se devuelve.** `new` usa el asignador de la libc mínima, que
  solo avanza. Alcanza porque opendnp3 2.0 reserva al construirse.
- **Nada de este directorio depende de la arquitectura.** Las opciones de
  compilación de los invitados salen de la placa (`GUEST_ARCH_CFLAGS` en
  `system/board/<placa>/board.mk`) y lo que cambia de un procesador a otro,
  el arranque y la llamada al sistema, está en `../arch/<arquitectura>/`.
  `cxx_support.cpp` nombra símbolos de la ABI de C++ que son los mismos en
  aarch64 y en riscv64: v0.5 lo compiló para las dos sin tocarlo.

## Pruebas

`tests/dnp3_guest_on_linux.py` lo corre bajo la emulación de usuario de QEMU
para su arquitectura (`qemu-aarch64` o `qemu-riscv64`), le hace por TCP lo
mismo que se le hace en el sotBox y comprueba, con `-strace`, que no usa
ninguna llamada fuera de las 17 de LucAs. Ahí queda fijado también lo que este
legado hace con las tramas que el contrato de Mercury rechaza, que es la línea
de base del diferencial de Shadow Twin.
