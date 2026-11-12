---
tipo: referencia-codigo
area: x86-arranque
fuente: sotkernel/core/arch/x86_64/memmap.h
tags: [referencia, codigo, x86-arranque]
estado: completo
---

# core/arch/x86_64/memmap.h

**Propósito del archivo:** tipos y variables globales del mapa de memoria físico que entrega el protocolo de arranque (PVH o Multiboot2), módulos, framebuffer, línea de comandos y mapa libre. Definidas en [[x86_64-memmap.c]]. Sin funciones definidas (solo declaraciones; documentadas en la nota de `memmap.c`).

## Estructuras y constantes

- `MEMMAP_MAX` = 128: capacidad de `memmap[]`. `MEM_RAM` = 1: tipo de región usable.
- `struct mem_region`: `base` (dirección física inicial), `size` (bytes), `type` (`MEM_RAM` = usable; otro = reservado).
- `memmap[MEMMAP_MAX]`, `memmap_n`: la tabla de regiones y cuántas hay. `rsdp_hint`: dirección de la RSDP de ACPI (física en PVH; en Multiboot2, dirección de la copia `rsdp_copy`); 0 si no hay.
- `MODULES_MAX` = 4; `struct boot_module { uint64_t base, size; }` (dirección física y tamaño en bytes); `modules[]`, `nmodules`.
- `struct fb_info`: `addr` (dirección física del framebuffer), `pitch` (bytes por línea), `width`, `height` (píxeles), `bpp` (bits por píxel), `valid` (1 si es utilizable: RGB directo de 32 bpp con `pitch >= width*4`). `fbinfo` es la instancia global.
- `FREEMAP_MAX` = `MEMMAP_MAX * 3` = 384. `freemap[]`, `freemap_n`, `freemap_heap` (índice del rango elegido para el heap). Representa la RAM que no es imagen del kernel ni un módulo de arranque; el asignador de arranque toma su heap de uno de los rangos y la tarea raíz recibe el resto.
- `boot_cmdline[128]`: línea de comandos del núcleo (solo Multiboot2). `boot_proto_kernel`: 1 = PVH (QEMU, Xen), 2 = Multiboot2 (GRUB en hardware real).
- Prototipos: `freemap_build(uint64_t kernel_end)`, `memmap_parse(uint64_t start_info, uint32_t proto)` (0 = ok, copia todo lo necesario a memoria del kernel), `memmap_print(void)`.

---
Dónde encaja esto: [[sotKernel y libsot]] · [[Hardware real]] · índice de la sección: [[Referencia de codigo|referencia de código]] · rarezas halladas: [[Hallazgos de la documentación]]
