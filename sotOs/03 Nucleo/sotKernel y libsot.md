---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotkernel, libsot, migracion]
estado: en-curso
---

# sotKernel y libsot

**sotKernel** (`sotkernel/core`, ≤10 000 líneas en el núcleo de confianza) es el kernel propio de sotOs: reemplaza a seL4. Los programas lo usan a través de **libsot** (`sotkernel/include/sot/`, cabeceras sin dependencias) y del runtime **sotrt** (`sotkernel/rt`).

> **Sobre "verificado":** no se afirma verificación sin nivel. Cada módulo declara el suyo: **L0** tests y fuzz (con mutantes), **L1** CBMC, **L2** Frama-C.

## El modelo

- **Capacidades, arenas y BKL.** Las operaciones van por una sola entrada (`SOT_SYS_OBJ`): `RETYPE2`, `COPY` (con badge), `CNODE_COPY`, `MAP`/`UNMAP`, `DEVFRAME`, `UT_SPLIT`/`UT_RESET`, `TCB_CONFIGURE`/`RESUME`/`SUSPEND`/`FLAGS`, `REGS_READ`/`WRITE`, `SAVE_CALLER`, `ISSUE` (puertos e IRQ).
- **Presupuestos que no vuelven.** `UT_SPLIT` es permanente; lo que se libera es lo construido (`UT_RESET`).
- **IPC nativo.** Un mensaje es un valor (`sot_msg_t`): palabras 0-2 por registros, el resto y las capacidades por el buffer IPC de cada hilo. Una entrada al kernel por llamada.

## libsot (cabeceras)

| Cabecera | Qué da |
|---|---|
| `slots.h`, `vareserve.h` | slots libres y rangos de direcciones |
| `mem.h` | frames, devframes, `sot_obj_new`, ventanas de lectura (`sot_peek_frame_r`) |
| `proc.h`, `spawn.h`, `cspace.h`, `stack.h`, `elf.h`, `load.h` | crear y lanzar procesos (dos fases: configurar, lanzar) |
| `space.h`, `guest.h` | páginas de un invitado: tabla, memoria, reciclaje con puesta a cero |
| `ipc.h` | mensajes (`sot_msg_*`) |
| `io.h` | puertos, IRQ, consola de depuración |
| `cpio.h` | lector de archivos `newc` |
| `types.h` | tipos, derechos, atributos de mapeo, registros, constantes del marco de fallo |

Todo con pruebas de host bajo ASan/UBSan (`tests/host/libsot`).

## sotrt y sotsys

- **sotrt**: arranque de un programa (pila de arranque, TLS estático del primer hilo, buffer IPC por hilo, constructores, salida).
- **sotsys**: la capa de llamadas de sistema que musl pide (`__sysinfo`): heap estático (brk y mmap anónimo), escritura a consola en trozos de 128 bytes (el kernel descarta lo que pase de eso), salida por el kernel.

## Cómo se construye

Build propio en `cmake/` (`environment.cmake`, `musl.cmake`, `cpio.cmake`). musl y lwIP se compilan desde sus fuentes; el único cambio a musl es el gancho de llamadas (`sotkernel/rt/musl/syscall_arch.h`).

## Estado de la migración (2026-10-01)

| Hito | Estado |
|---|---|
| M1 tipos · M2 IPC | hechos |
| M3 memoria (root, orch, drivers y invitados sobre libsot) | hecho |
| M4 root (partición de memoria y untypeds por su cuenta) | hecho |
| M5 fallos | **a medias:** IPC nativo y bucles de fallos con `sot_msg_t`; el marco de fallo sigue en el formato heredado (falta el marco compartido) |
| M6 E/S (`sot/io.h`) | hecho |
| M7 limpieza | hecho: borrados `vendor`, `compat`, `kernel/`, `patches/{kernel,seL4,seL4_libs}` y el cmake-tool; build desde cero |

**Pendiente:** repetir el barrido de 30 gates sobre el último commit; merge a `sotkernel/f0` y `main`; re-fijar `external/musllibc` y `external/lwip` a upstream; limpiar los comentarios y documentos que aún dicen seL4; marco de fallo compartido; CBMC de `MUT_DELETE_ORPHANS`.

Ver [[root]], [[orch]], [[Modelo de capacidades]], [[Gates]].
