# Evaluación del trabajo de VMI sobre el módulo de hipervisor

Fecha: 2026-11-13.  Reproducible: `tools/bench_syscall.sh` (costo), `tools/loc.py --modules` y el conteo de abajo (tamaño).

Esto responde a «¿para qué hacer un hipervisor propio y no modificar uno que ya existe?» (pregunta de Diego).  Aquí van **lo medido, lo que no se midió y lo que no se puede afirmar**.  La
justificación no descansa en rendimiento: descansa en la base de confianza, en la integración con el resto de sotOs y en la fidelidad frente a la emulación.  El rendimiento es un costo que hay que declarar.

## 1. Costo por syscall (medido)

Mismo kernel Linux 6.18 (Alpine `virt`), mismo `init` (`guest/init.c` con `INIT_BENCH`: 3000 llamadas a `getpid`, 300 de calentamiento, tiempo por el TSC del propio proceso), 3 corridas por fila, mediana.
Máquina: Intel Core Ultra 7 155H, el monitor **corre anidado** (sotKernel es un guest de QEMU/KVM, el Linux medido es su guest); TSC ≈ 3 GHz.  Un punto de partida: `plain` es Linux directamente sobre QEMU/KVM, un nivel menos de anidamiento; una syscall no sale de la VM, así que el número es comparable.

| Fila | Qué es | Ciclos por syscall | ≈ µs | Contra plain |
|---|---|---|---|---|
| plain | QEMU/KVM sin monitor | 202 | 0,07 | ×1 |
| none | este monitor, sin vigilancia | 203 | 0,07 | ×1 |
| intercept | cada syscall provoca la salida y se completa; no se escribe nada | 78.652 | 26 | ×389 |
| text | `TRACE=1`: cada llamada como texto en la consola | 639.212 | 213 | ×3.164 |
| json | `TRACE=json`: cada llamada como una línea OCSF | 7.229.279 | 2.400 | ×35.789 |
| json-quiet | `TRACE=json` con el proceso en `TRACE_QUIET` (se procesa, no se escribe) | 83.240 | 28 | ×412 |

Lectura:
- **Sin vigilancia no cuesta nada** (203 contra 202): el costo es opt-in, como dice la regla 3 de `docs/vmi-design.md`.
- **El mecanismo** (dos salidas a ring 3 por syscall, SYSCALL y SYSRET) cuesta ~79 mil ciclos **en este entorno anidado**.  Una salida simple atendida por el kernel cuesta aquí ~17 mil ciclos (`qemu_test.sh`, «exit cost»), así que una syscall equivale a unas 4,6 salidas.  En hardware real, sin anidamiento, el costo sería mucho menor; **no está medido**.
- **Escribir la traza domina**: el texto cuesta 8 veces el mecanismo y el JSON, 92 veces.  Cada evento sale byte a byte por la consola serie.  Es el cuello de botella real, y es de ingeniería: la salida es lo que hay que cambiar (buffer circular, canal fuera de banda, formato binario), no la intercepción.
- Esto explica que Ubuntu con traza completa arrancara tan lento que systemd vencía por timeout (`docs/vmi-design.md`).

**No se comparó con DRAKVUF ni LibVMI**: necesitan Xen o un KVM parcheado, que no están en esta máquina.  Sin esa fila, no se puede decir que somos más rápidos ni más lentos que ellos.

## 2. Tamaño de la base de confianza (medido)

Regla de conteo de `tools/loc.py`: líneas no vacías y que no son sólo comentario.  Misma regla para todos.

| Qué | Líneas |
|---|---|
| sotKernel de producción (sin hipervisor) | 7.116 (tope 10.000) |
| + módulo VMX/SVM (opcional, `SOTK_VMX=1`) | +2.420 = **9.536** |
| VMM en ring 3 (`root/vmm_*`: discos, ACPI, red, traza, consola), **fuera** de la base | 7.920 |
| Linux KVM: `arch/x86/kvm` + `virt/kvm` (commit `2800868` de torvalds/linux) | 77.310 (VMX 18.537, SVM 11.074) |
| Firecracker (`src/`, Rust; clon superficial del día) | 103.016 (`src/vmm` 87.295) |

Qué **no** dice:
- **No son equivalentes en funciones.** KVM trae paginación en sombra, virtualización anidada, emulación de Hyper-V y de Xen, PMU, SEV/TDX; nosotros no.
- **No cuenta el resto del núcleo.** KVM y Firecracker corren sobre un Linux completo y éste también es parte de la base de confianza; no está contado (la copia es parcial) y es de órdenes de magnitud mayor.  Nuestro kernel no depende de uno.
- **Que el VMM esté fuera de la base es por diseño, no probado**: no se probó qué pasa si un guest compromete al VMM.
- Una base más chica **no** equivale a más segura, ni a «verificada»: ninguno de nuestros módulos de hipervisor tiene un nivel de verificación (`docs/tcb-budget.md`).

Corrección de lo que dije antes en la conversación: el módulo VMX se cuenta **aparte** del total de 7.116 (2.420 líneas más), y la cifra de «unas 2.000» era una suma cruda que incluía comentarios.

## 3. Lo que ve un guest (inventario leído del código; no medido en un guest)

| Rastro | Nosotros | QEMU/KVM por defecto | Estado |
|---|---|---|---|
| bit de hipervisor y hoja `0x40000000` de CPUID | ocultos (medido en la suite: el guest dice `hypervisor=0`) | visibles (`KVMKVMKVM`) | cubierto |
| costo de una salida visto con `rdtsc` | oculto en el mejor caso (mín. 142), pero la media de 256 muestras es ~2.000 ciclos | visible | **parcial**: la media delata las salidas |
| IDs de OEM en ACPI | **`SOTK` / `SOTVMM`** (propios) | `BOCHS`/`BXPC` | **delata**: un nombre único del proyecto; se arregla eligiendo IDs realistas |
| SMBIOS/DMI | **no hay** | hay, con cadenas de «QEMU» | **delata**: una máquina sin DMI |
| chipset PCI | i440FX / PIIX3 / PIIX4 (los de QEMU por defecto) | los mismos | igual de reconocible que QEMU |
| NIC | e1000 82540EM, subsistema Intel, MAC de un fabricante real | virtio o e1000 | plausible |

Hallazgo de esta evaluación: **tenemos rastros propios** (los IDs `SOTK`/`SOTVMM` y la ausencia de DMI) que la suite no ve.  Corregirlos es barato; no se hizo en este trabajo.

## 4. Qué se puede afirmar y qué no

Se puede afirmar:
1. El monitor ve las syscalls, los procesos y los archivos de un Linux real (Alpine, Ubuntu 26.04) y de un Windows 10 real, sin perfiles preparados para cada guest (BTF del kernel de Linux; exportaciones de `ntoskrnl` en Windows), y los saca en el formato de sotOs.
2. Sin vigilancia no hay costo; con ella el costo es alto en este entorno y lo domina la salida de la traza.
3. La base de confianza con el módulo es de 9.536 líneas, frente a 77.310 sólo del módulo KVM de x86.

No se puede afirmar:
- que sea más rápido, más seguro o más completo que KVM, Xen, DRAKVUF o LibVMI;
- que la técnica sea nueva (apagar `EFER.SCE` y recorrer las estructuras del kernel desde afuera son técnicas conocidas);
- que el hipervisor esté verificado, ni que sea indetectable (§3);
- nada sobre hardware real ni sobre AMD (todo es KVM anidado en un solo equipo, y SVM sin hardware para probarlo).

## 5. Lo que falta para cerrar el argumento

1. La fila DRAKVUF/LibVMI en el mismo equipo (o su costo publicado, citado).
2. Medir sin anidamiento (hardware real) para separar el costo del mecanismo del costo del anidamiento.
3. Una salida de traza que no cueste 90 veces el mecanismo.  (Lo que sí se hizo: la traza bajo demanda, `TRACE_START=off` y `trace on|off`, que quita el costo durante el arranque; `docs/vmi-design.md`.)
4. Arreglar los rastros propios de §3 y medir con un conjunto de pruebas de evasión contra QEMU/KVM.
