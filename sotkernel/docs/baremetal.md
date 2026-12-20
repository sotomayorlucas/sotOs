# sotKernel en hardware real

**Resultado en una máquina física** (2026-10-01, Core Ultra 7 155H, UEFI, ISO de `make_baremetal_iso.sh`): arrancó y corrió el benchmark completo. Syscall de guest, mediana en ticks de TSC: A 3 822 · B 3 236 (−15,3 %) · C 3 042 (−20,4 %). Una sola corrida; comparación con KVM en `native-api-design.md`.

Estado: el camino de arranque de hardware real está implementado y **ensayado en QEMU con firmware UEFI (OVMF)**: GRUB → Multiboot2 → sotKernel → benchmark, y el resultado se lee de la pantalla (framebuffer), no del puerto serie. **Probado una vez en una máquina física** (el benchmark corrió; nada más se ha medido ahí): ver «Qué no está cubierto».

## Qué se agregó para poder arrancar en metal

| Pieza | Dónde | Qué hace |
|---|---|---|
| Cabecera y entrada Multiboot2 | `core/arch/x86_64/entry.S`, `linker.ld` | la misma entrada de 32 bits que PVH, con `eax`/`ebx` de Multiboot2; pide un framebuffer de 32 bpp (opcional) y módulos alineados a página |
| Lectura de la información de arranque | `memmap.c` | mapa de memoria, módulos, línea de comandos, RSDP de ACPI y framebuffer, copiados a memoria del kernel antes de que la información de GRUB pueda pisarse |
| Consola de framebuffer | `fbcon.c`, `font8x16.h` | texto sobre el framebuffer UEFI (sin puerto serie), fuente 8×16 generada con `tools/gen_font.py`, escalada según la resolución; sin desplazamiento: al llenarse la página se limpia (`\f` la limpia a pedido); lo impreso antes de mapear el framebuffer se reproduce |
| Mapa libre de memoria | `memmap.c: freemap_build` | la RAM sin la imagen del kernel ni los módulos; el heap de arranque sale del rango libre más grande (en una PC, GRUB deja los módulos pegados al kernel) |
| Módulos en memoria baja | `main.c` | si GRUB deja un módulo debajo de 1 MiB (donde el kernel no mapea y vive el trampolín de los AP) se copia al heap |
| `cpus=N` | `main.c`, `smp.c` | limita las CPU que se levantan (el benchmark usa 1); no toca la memoria baja si es 1 |
| Parada en hardware | `main.c`, `panic.c` | sin `isa-debug-exit` (puerto 0xF4): al terminar, el kernel se detiene con la pantalla como quedó |
| Corrección de ACPI | `acpi.c` | el RSDP que da el cargador nunca se escaneaba (el bucle pedía 20 bytes en un rango de 16): con PVH no se notaba porque QEMU lo encuentra por el área del BIOS |

## Para que una falla en la máquina real dé información

La primera prueba física no se puede repetir barato, así que el kernel intenta **decir qué falló en la pantalla** en vez de quedarse en negro. Cada caso está ensayado con `tools/baremetal_boot_test.sh` (parte de `qemu_test.sh`):

| Situación en la máquina | Qué hace el kernel | Modo de prueba |
|---|---|---|
| framebuffer por debajo de 4 GiB | empieza a escribir en pantalla **justo después de leer la información de arranque**, antes de las tablas propias; un `panic` o una detención temprana se ven | `normal` |
| framebuffer por encima de 4 GiB | no se puede mostrar nada antes de `paging_init`; el mensaje `fbcon:` lo dice | (por lectura) |
| CPU sin x2APIC | imprime `apic: this CPU has no x2APIC ...` y se detiene | `nox2apic` |
| APIC desactivado por el firmware | lo activa en dos pasos (el SDM no deja pasar de «desactivado» a x2APIC de golpe) | (por lectura) |
| el PIT no responde | la calibración tiene tope; cae a la frecuencia base de CPUID 0x16, y si tampoco existe usa 2,5 GHz y lo anuncia como `UNCALIBRATED` | `pitdead`, `notsc` |

Cómo leer una foto: la última línea que se ve dice hasta dónde llegó. El mensaje `fbcon: ... early output worked` confirma que el texto temprano funciona; si falta, el framebuffer estaba por encima de 4 GiB o su mapeo temprano (write-back) no llegó a la pantalla.

## Cómo medir en una máquina real

1. `bash sotkernel/tools/make_baremetal_iso.sh /tmp/sotk-bench.iso` (por defecto 1 CPU, el benchmark `root/root_bench.c`).
2. Escribirlo en un pendrive. **Verificá el dispositivo con `lsblk` antes**: `sudo dd if=/tmp/sotk-bench.iso of=/dev/sdX bs=4M conv=fsync`.
3. Arrancar la máquina desde el pendrive en **modo UEFI con Secure Boot desactivado** (el GRUB de la ISO no está firmado).
4. GRUB muestra una entrada y arranca sola a los 3 s. Con 1 CPU los autotests del kernel tardan unos segundos y al final aparece una página con:

```
bench: guest syscall round trip, TSC ticks (fault + recv + answer + resume), N=8192
A original (REGS_WRITE + Reply)   : min .. p50 .. p90 .. p99 ..
B SOT_REPLY_SYSRET                : min .. p50 .. p90 .. p99 ..
C SYSRET + shared fault frame     : min .. p50 .. p90 .. p99 ..
p50 vs A: B .. per mille faster, C .. per mille faster
```

La máquina queda detenida mostrando eso: sacá una foto. Los valores son ticks de TSC (a la frecuencia del TSC, no del reloj del núcleo: con turbo no coinciden).

## Cómo medir un invitado Linux sobre el módulo de VM en una máquina real

Para lo que anidado bajo KVM no se puede medir: el coste que un proceso del invitado ve en `rdtsc; cpuid; rdtsc` (invariante 2 de
sotHyper, ítem H-015 de `tools/night/backlog.md`).

1. `GUEST_BZIMAGE=<bzImage> bash sotkernel/tools/make_baremetal_iso.sh /tmp/sothyper-metal.iso`. Construye el kernel con `SOTK_VMX=1`
   y, como tarea raíz, el VMM con ese Linux y el `init` de `sotkernel/guest/init.c`, con `VMM_RESULTS_PAGE`.
2. Pendrive y arranque como arriba (UEFI, Secure Boot desactivado, VT-x activado en el firmware).
3. Durante el arranque solo se ven las líneas `init:` del invitado. Al final queda una página que empieza con
   `--- sotHyper: what the Linux guest's init measured in this boot ---`, con los bits de CPUID que ve el invitado y las dos medidas del
   reloj, y debajo el cierre del kernel. La máquina queda detenida: foto y apagar con el botón.

Qué mirar: `after a pause, ten times: median .. mean .. worst .. backwards ..`. pafish exige `0 < mean < 1000`; `backwards` debe ser 0.
Cada arranque son diez muestras: conviene repetir varios arranques. Solo Intel: en AMD el módulo no tiene el ancla del TSC.

Ensayo: `tools/baremetal_guest_test.sh <bzImage>` (parte de `qemu_test.sh`), bajo OVMF, comprueba que esas líneas están en la última
página y que, con el cierre del kernel, cabe en 33 filas. Mutante `MUT_RESULTS_KEEP_ALL`.

Primer intento en la máquina física (2026-12-20, Core Ultra 7 155H): menú de GRUB y después **pantalla en negro**, sin texto. Causa
hallada bajo QEMU al darle más de 4 GiB de RAM: `freemap_build` tomaba el montón de arranque del rango libre más grande, que con tanta
memoria queda por encima de 4 GiB, donde el mapa de arranque no llega: fallo de página en la primera asignación. Corregido (el montón
va por debajo de 4 GiB; mutante `MUT_HEAP_ABOVE_4G`), y el ensayo corre ahora con 6 GiB. Con el arreglo, la misma máquina arrancó
hasta la página de resultados (un arranque). Los números están en `hybrid-guest-plan.md`, W1.

## Qué no está cubierto

- **Una sola máquina física probada** (Core Ultra 7 155H): funcionó el arranque, el mapa de memoria, el framebuffer, ACPI y el benchmark. Lo que el ensayo UEFI y esa única máquina no pueden decir de las demás: GOP del GPU real (dirección, mapeo), mapa de memoria real (si GRUB no logra cargar el kernel en 1 MiB), `x2apic_init` en el firmware de esa máquina, calibración de TSC (CPUID 0x15 o PIT: si ninguna de las dos responde, el kernel se queda), el temporizador del APIC y los núcleos híbridos (P/E). Si la pantalla queda en negro o en el menú de GRUB, esa es la información que falta.
- Sin salida por serie si la máquina no la tiene: ante un fallo antes de `fbcon_init` (mapear el framebuffer) no se ve nada.
- La consola de framebuffer es sin caché (UC) y lenta: no es para volumen de texto.
- Arranque en BIOS heredado: la ISO es solo UEFI (`grub-mkrescue` con `x86_64-efi`).

## Pruebas

`tools/baremetal_boot_test.sh [cpus]` (parte de `qemu_test.sh`): construye la ISO, arranca con OVMF, y comprueba que el kernel arrancó por Multiboot2, que están las CPU esperadas, que el benchmark terminó y que **el resultado está en la pantalla** (píxeles encendidos en una captura del framebuffer). Con el mutante `MUT_FBCON_OFF` (`SOTK_KFLAGS=-DMUT_FBCON_OFF`) la comprobación de pantalla falla.
