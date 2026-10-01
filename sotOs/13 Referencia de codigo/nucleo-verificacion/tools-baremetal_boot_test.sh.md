---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/baremetal_boot_test.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/baremetal_boot_test.sh

**Propósito del archivo:** ensayo del camino de arranque en hardware real: GRUB (UEFI, OVMF) → Multiboot2 → sotKernel → benchmark, con el resultado leído DE LA PANTALLA (captura del framebuffer), no del puerto serie. Lo que NO cubre: peculiaridades del firmware, el framebuffer de una GPU real, CPUs que no se comportan como las de QEMU. Lo invoca [[tools-qemu_test.sh]] al final.

**Argumentos:** `baremetal_boot_test.sh [cpus]` (por defecto 2). Si faltan `grub-mkrescue`, `xorriso`, `qemu-system-x86_64`, los firmwares OVMF (`/usr/share/OVMF/OVMF_CODE_4M.fd` y `OVMF_VARS_4M.fd`) o PIL de Python, imprime `SKIP · ...` y sale 0.
**Qué hace:** construye el benchmark ([[tools-build_bench.sh]]) y la ISO ([[tools-make_baremetal_iso.sh]]) en un directorio temporal (falla con `FAIL · build the ISO` y sale 1); lanza QEMU con KVM, `-cpu host`, `-machine q35`, `-m 1024`, pflash OVMF, la ISO, `-vga std`, `-display none`, serie a archivo y monitor por socket; espera hasta 120 s a que aparezca la línea `C SYSRET` en el log serie y 8 s más; pide `screendump` por el monitor y analiza la imagen.
**Qué comprueba (cada uno imprime `OK`/`FAIL`):** el log serie contiene `boot: multiboot2`; contiene `smp: N of N CPUs online`; contiene `bench: done` y `C SYSRET`; y hay más de 1500 píxeles claros (>100 en escala de grises) en el cuadrante superior izquierdo (ancho/2 x alto/4) de la captura: el resultado está EN PANTALLA. Sale 0 si todo pasa.
**Qué defecto detecta:** que el kernel no arranque por Multiboot2/UEFI, que no detecte las CPUs desde el MADT en la información de arranque, que el benchmark no termine, o que la consola de framebuffer no dibuje.
**Notas:** el `trap` mata el QEMU en segundo plano (`kill $QP`) y borra el directorio temporal. Los dos fragmentos Python van embebidos como `heredoc`.

## Funciones

### `check`
`def check(c, msg)` (dentro del segundo heredoc de Python)  ·  `baremetal_boot_test.sh:34`

**Qué hace:** imprime `OK   · <msg>` o `FAIL · <msg>` y acumula `ok = ok and c` en una global.
**Parámetros:** `c` — condición; `msg` — descripción.
**La usa:** las cuatro comprobaciones finales del bloque Python.
