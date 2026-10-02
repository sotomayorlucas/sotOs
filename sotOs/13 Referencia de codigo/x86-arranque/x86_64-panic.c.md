---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/panic.c
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/panic.c

**Propósito del archivo:** destino de un `KASSERT` fallido y de las fallas irrecuperables: informa en la consola, avisa al arnés de pruebas y detiene la CPU. Anillo 0. Usa `kvprintf` y la bandera `boot_proto_kernel` de [[x86_64-memmap.c]].

## Estructuras y constantes

`QEMU_EXIT_PORT` = `0xF4`: puerto del dispositivo `isa-debug-exit` de QEMU (`-device isa-debug-exit,iobase=0xf4,iosize=4`).

## Funciones

### `panic`
`void panic(const char *fmt, ...)`  ·  `panic.c:13`

**Qué hace:** ejecuta `cli`; imprime `"\nPANIC: "`, el mensaje formateado con `kvprintf(fmt, ap)` y `"\n"`; si `boot_proto_kernel != 2` (es decir, PVH/QEMU, o todavía sin protocolo, valor 0) escribe `0x11` en el puerto `0xF4` (QEMU sale con estado 35); luego entra en bucle infinito `hlt`. En Multiboot2 (hardware real) no hay puerto de salida: se queda en `hlt` con el mensaje en pantalla.
**Parámetros:** `fmt` — formato de `kprintf` (admite `%c %s %d %u %x %lx %llx %p %%`) y los argumentos variables.
**Devuelve:** no retorna.
**Estado que toca:** IF (se deshabilita en esta CPU), consola, puerto `0xF4`.
**Precondiciones e invariantes:** no toma cerrojos ni asigna memoria; solo detiene la CPU que entra (las demás siguen: no se envía IPI de parada).
**Usa:** `kprintf`, `kvprintf`, `outb` · **La usan:** `KASSERT` (`kassert.h`), `trap_dispatch`, `kmain`, y los demás sitios de pánico.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
