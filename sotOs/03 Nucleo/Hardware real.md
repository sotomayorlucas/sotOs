---
tipo: componente
area: nucleo
tags: [componente, nucleo, sotkernel, hardware, arranque]
estado: completo
---

# Hardware real

> **Sobre "verificado":** esto está **ensayado en QEMU con firmware UEFI (OVMF)**, nivel L0. **Probado una vez en una máquina física** (Core Ultra 7 155H): arrancó por UEFI + Multiboot2 y el benchmark corrió hasta el final. Syscall de guest, mediana en ticks de TSC: A 3 822 · B 3 236 (−15,3 %) · C 3 042 (−20,4 %); una sola corrida. Si en otra máquina no arranca, la foto de la pantalla dice en qué punto falla.

[[sotKernel y libsot|sotKernel]] arranca en una PC por **GRUB (UEFI) + Multiboot2**, además del arranque PVH de QEMU, y escribe en el **framebuffer** porque una laptop moderna no tiene puerto serie. Documento de referencia: `sotkernel/docs/baremetal.md`.

## Piezas

| Pieza | Fuente | Para qué |
|---|---|---|
| Cabecera y entrada Multiboot2 | `entry.S`, `linker.ld` | la misma entrada de 32 bits que PVH; pide un framebuffer de 32 bpp |
| Información de arranque | `memmap.c` | mapa de memoria, módulos, línea de comandos, RSDP y framebuffer, copiados antes de que GRUB pueda pisarlos |
| Consola de framebuffer | `fbcon.c`, `font8x16.h` | texto sin serie; la página se limpia al llenarse (`\f` a pedido); lo previo se reproduce al mapear |
| Mapa libre | `memmap.c` | la RAM sin la imagen ni los módulos; el heap sale del rango libre más grande |
| Módulos en memoria baja | `main.c` | GRUB puede dejar un módulo a 0x8000, donde el kernel no mapea y vive el trampolín de los AP: se copia al heap, y `smp_prepare` va después |
| `cpus=N` | `main.c`, `smp.c` | limita las CPU (el benchmark usa 1) |
| Parada | `main.c`, `panic.c` | sin el puerto de salida de QEMU (0xF4): se detiene con la pantalla como quedó |
| ACPI | `acpi.c` | el RSDP que da el cargador nunca se escaneaba (corregido) |

## Si falla en la máquina

El kernel intenta decir qué pasó en pantalla (consola de framebuffer **temprana**, antes de las tablas propias, si el framebuffer está bajo 4 GiB): CPU sin x2APIC, PIT que no responde (calibración con tope y alternativas, anunciada como `ASSUMED` o `UNCALIBRATED`). Cada caso tiene su modo en `tools/baremetal_boot_test.sh`. La última línea visible dice hasta dónde llegó el arranque. Tabla completa en `sotkernel/docs/baremetal.md`.

## Cómo medir

1. `bash sotkernel/tools/make_baremetal_iso.sh <ruta absoluta>.iso` (una CPU, el benchmark `root_bench`). Hay una ya hecha en `build/sotk-bench.iso`.
2. `sudo dd if=<iso> of=/dev/sdX bs=4M conv=fsync` — **verificá `sdX` con `lsblk`**.
3. Arrancar desde el pendrive en **UEFI con Secure Boot desactivado** (el GRUB de la ISO no está firmado).
4. A los pocos segundos queda una página con la mediana de una syscall de guest con tres respuestas (original, `SOT_REPLY_SYSRET`, con página compartida), en ticks de TSC. Sacar una foto.

## Qué no está cubierto

El GPU real (dirección y mapeo del framebuffer), el mapa de memoria real, `x2apic_init` en ese firmware, la calibración de TSC (CPUID 0x15 o PIT), el temporizador del APIC y los núcleos híbridos P/E. Antes de mapear el framebuffer no se ve nada. La consola es sin caché y lenta. Solo UEFI.

## Prueba

`tools/baremetal_boot_test.sh` (parte de `qemu_test.sh`): ISO con OVMF, comprueba Multiboot2, las CPU esperadas, que el benchmark termina y que **el resultado está en la pantalla** (captura del framebuffer). Con el mutante `MUT_FBCON_OFF` falla.

Ver [[sotKernel y libsot]], [[Gates]].

**El código:** la entrada y las tablas de arranque en [[x86_64-entry.S]], la lectura de la información del cargador en [[x86_64-memmap.c]], la consola de framebuffer en [[x86_64-fbcon.c]] y el reloj en [[x86_64-tsc.c]] · [[Referencia de codigo|referencia de código]].
