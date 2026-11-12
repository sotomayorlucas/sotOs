---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/baremetal_boot_test.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/baremetal_boot_test.sh

**Propósito del archivo:** ensayo del camino de arranque en hardware real: GRUB (UEFI, OVMF) → Multiboot2 → sotKernel → benchmark, con el resultado leído DE LA PANTALLA (captura del framebuffer), no del puerto serie. Lo que NO cubre: peculiaridades del firmware, el framebuffer de una GPU real, CPUs que no se comportan como las de QEMU. Lo invoca [[tools-qemu_test.sh]] al final.

**Argumentos:** `baremetal_boot_test.sh [cpus] [modo]` (CPUs por defecto 2, modo por defecto `normal`). Modos: `normal` (el benchmark corre hasta el final y el resultado está en pantalla); `nox2apic` (`-cpu host,-x2apic`, 1 CPU: una CPU sin x2APIC; el kernel debe DECIRLO en pantalla y detenerse, no colgarse en silencio); `pitdead` (1 CPU, `-DSELFTEST_PIT_DEAD`: sin CPUID 0x15 y con un temporizador heredado que nunca responde; el arranque sigue con la frecuencia de CPUID 0x16 y lo dice); `notsc` (1 CPU, `-DSELFTEST_PIT_DEAD -DSELFTEST_NO_LEAF16`: además sin CPUID 0x16; sigue con la frecuencia por defecto y la anuncia como `UNCALIBRATED`). Un modo desconocido imprime `unknown mode` y sale 2. Los flags de kernel de cada modo se suman a `SOTK_KFLAGS` y se pasan a `make_baremetal_iso.sh`. Si faltan `grub-mkrescue`, `xorriso`, `qemu-system-x86_64`, los firmwares OVMF (`/usr/share/OVMF/OVMF_CODE_4M.fd` y `OVMF_VARS_4M.fd`) o PIL de Python, imprime `SKIP · ...` y sale 0.
**Qué hace:** construye el benchmark ([[tools-build_bench.sh]]) y la ISO ([[tools-make_baremetal_iso.sh]], con los flags del modo) en un directorio temporal (falla con `FAIL · build the ISO` y sale 1); lanza QEMU con KVM, `-cpu host` (o `-cpu host,-x2apic` en `nox2apic`), `-machine q35`, `-m 1024`, pflash OVMF, la ISO, `-vga std`, `-display none`, serie a archivo y monitor por socket; espera hasta 150 s a que aparezca `C SYSRET` o `PANIC` en el log serie y 8 s más; pide `screendump` por el monitor y analiza la imagen.
**Qué comprueba (cada uno imprime `OK`/`FAIL`):** en todos los modos: el log serie contiene `boot: multiboot2` y hay más de 1500 píxeles claros (>100 en escala de grises) en el cuadrante superior izquierdo de la captura (el resultado está EN PANTALLA). Por modo: `normal` — `smp: N of N CPUs online`, `bench: done` con `C SYSRET`, y la línea `fbcon:` con «early output worked» (la consola de framebuffer arrancó TEMPRANO, por el mapeo de arranque, no solo tras la paginación); `nox2apic` — «this CPU has no x2APIC» y `PANIC` en el log; `pitdead` — `ASSUMED` (la frecuencia supuesta se anuncia) y `bench: done`; `notsc` — `UNCALIBRATED` y `bench: done`. Si algo falla imprime las líneas `tsc:` y las últimas 8 líneas del kernel. Sale 0 si todo pasa.
**Qué defecto detecta:** que el kernel no arranque por Multiboot2/UEFI, que no detecte las CPUs desde el MADT en la información de arranque, que el benchmark no termine, que la consola de framebuffer no dibuje (o no lo haga temprano), que una CPU sin x2APIC o sin fuente de reloj deje la máquina colgada y muda en vez de decir qué pasa.
**Notas:** el `trap` mata el QEMU en segundo plano (`kill $QP`) y borra el directorio temporal. Los dos fragmentos Python (captura de pantalla y análisis) van embebidos como `heredoc`.

## Funciones

### `check`
`def check(c, msg)` (dentro del segundo heredoc de Python)  ·  `baremetal_boot_test.sh:46`

**Qué hace:** imprime `OK   · <msg>` o `FAIL · <msg>` y acumula `ok = ok and c` en una global.
**Parámetros:** `c` — condición; `msg` — descripción.
**La usa:** las comprobaciones del bloque Python (comunes y por modo).

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
