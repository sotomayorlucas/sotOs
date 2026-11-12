---
tipo: referencia-codigo
area: nucleo-verificacion
fuente: sotkernel/tools/make_baremetal_iso.sh
tags: [referencia, codigo, nucleo-verificacion, herramientas]
estado: completo
---

# tools/make_baremetal_iso.sh

**Propósito del archivo:** crea una ISO arrancable (UEFI, GRUB + Multiboot2) de sotKernel con una imagen root, para hardware real. Los resultados aparecen en pantalla (consola de framebuffer); la máquina queda detenida con ellos mostrados; no se exige puerto serie.

**Argumentos:** `make_baremetal_iso.sh [out.iso] [root.elf] [cpus]` (por defecto `/tmp/sotk-bench.iso`, benchmark de syscall de guest vía [[tools-build_bench.sh]], 1 CPU). Variable `SOTK_KFLAGS`: flags extra para [[tools-build_kernel.sh]].
**Qué hace:** en un directorio temporal arma `boot/sotk.elf` (kernel), `boot/root.elf` (el root dado o el benchmark) y `boot/grub/grub.cfg` con `timeout=3`, `all_video`, `gfxmode=auto`, `gfxpayload=keep` y la entrada `multiboot2 /boot/sotk.elf cpus=<N>` + `module2 /boot/root.elf root`; `grub-mkrescue -o out.iso` e imprime `wrote ... bytes`.
**Para usarla:** `dd if=out.iso of=/dev/sdX bs=4M conv=fsync` (verificar el dispositivo con `lsblk`) y arrancar en modo UEFI con Secure Boot DESACTIVADO (el GRUB de la ISO no está firmado).
**Qué comprueba:** nada por sí sola; la ensaya [[tools-baremetal_boot_test.sh]].
**Funciones:** ninguna.

---
Dónde encaja esto: [[Gates]] · [[11 Formal/Indice|Formal]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
