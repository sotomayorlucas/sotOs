---
name: sothyper
description: Guía de trabajo de sotHyper, el hipervisor de sotOs - el módulo de VM de sotKernel (VMX en Intel, SVM en AMD) y su VMM de espacio de usuario con el modelo de dispositivos. Mapa de archivos, cómo se compila, qué se prueba, invariantes y qué no puede comprobar esta máquina. Úsala antes de leer, cambiar o verificar vmx*, svm*, vm_cpu*, vmm_*, o cuando se hable del hipervisor, de invitados Linux/Windows sobre sotKernel o de SOTK_VMX.
---

# sotHyper

«sotHyper» es el hipervisor de sotOs. En el árbol no hay un directorio con ese nombre: son
dos piezas dentro de `sotkernel/`.

## Mapa

| Pieza | Archivos | Anillo | Cuenta en el TCB |
| --- | --- | --- | --- |
| Arranque del módulo, elección por CPU | `core/arch/x86_64/vm.c`, `vm_cpu.c`, `vm_cpu.h` | 0 | módulo «VMX root», aparte del total |
| Intel | `vmx.c`, `vmx_vm.c`, `vmx.S`, `vmx_guest.S`, `vmx.h`, `vmx_priv.h` | 0 | ídem |
| AMD | `svm.c`, `svm_vm.c`, `svm.S`, `svm_guest.S`, `svm_priv.h` | 0 | ídem |
| Objeto VM y sus operaciones | `core/arch/x86_64/objs.c`; `include/sotk/abi.h` (`SOT_OBJ_VM_MAP/SET/GET/RUN`, `struct sot_vm_state`, `struct sot_vm_run`) | 0 | sí |
| VMM (monitor) | `root/vmm_monitor.c`, `vmm.h`; `root/vmm_main.c` lo arranca como tarea raíz de prueba | 3 | no |
| Modelo de dispositivos | `root/vmm_apic.c`, `vmm_acpi.c`, `vmm_mmio.c` (accesos a memoria de dispositivo, HPET), `vmm_mmio_decode.c` (decodificador de instrucciones, función pura), `vmm_pc.c`, `vmm_ide.c`, `vmm_ahci.c`, `vmm_blk.c` | 3 | no |
| Invitado de prueba | `guest/init.c` (initramfs del Linux invitado) | invitado | no |

El módulo es opcional: `SOTK_VMX=1` lo enlaza. Una sola imagen corre en Intel y en AMD: sube
el módulo que corresponde a la CPU y el otro se omite solo.

Diseño y decisiones: `sotkernel/docs/tcb-budget.md` (enmienda del 2026-10-29 y «Spike de VMX
root»), `sotkernel/docs/threat-model.md`. El historial `git log --grep 'K3 ·'` cuenta el
camino hacia Linux y Windows paso por paso; léelo antes de tocar un dispositivo.

## Compilar

```
bash sotkernel/tools/build_kernel.sh /tmp/k.elf                      # sin el módulo
SOTK_VMX=1 bash sotkernel/tools/build_kernel.sh /tmp/kv.elf          # con el módulo
SOTK_VMX=1 bash sotkernel/tools/build_kernel.sh /tmp/km.elf -DMUT_VMX_NO_HIDE   # un mutante
bash sotkernel/tools/build_vmm.sh <bzImage> /tmp/vmm.elf             # VMM con un Linux invitado
```

Se compila con `-Wall -Wextra -Werror -Wvla -Wframe-larger-than=1024`. Un cambio tiene que
compilar **con y sin** `SOTK_VMX=1`.

## Probar

`just test-sotkernel-boot` (es `QEMU_KVM=1 bash sotkernel/tools/qemu_test.sh`). Las etapas del
hipervisor:

| Etapa | Condición para que corra | Qué exige |
| --- | --- | --- |
| VMX root | `kvm_intel` con `nested=Y` | el invitado ve `hypervisor=0 vmx=0`, hoja `0x40000000` vacía, y corre hasta el final |
| Costo oculto | ídem | `rdtsc; cpuid; rdtsc` cuesta ≤ 300 ticks al invitado y la salida real cuesta al menos el triple; se mide el **mínimo** |
| Mutantes | ídem | `MUT_VMX_NO_HIDE` y `MUT_VMX_NO_TSC` deben ser detectados |
| Linux sobre VMX | además `LINUX_BZIMAGE=<bzImage>`, con su suma en `sotkernel/tools/guest-kernel.lock` | la tanda dice qué kernel arranca; un Linux real arranca hasta su init, y un proceso suyo no ve el hipervisor |
| Las mismas en SVM | `kvm_amd` con `nested=1` | ídem, con el bit SVM |

Comprueba antes qué puede correr la máquina:

```
cat /sys/module/kvm_intel/parameters/nested /sys/module/kvm_amd/parameters/nested 2>/dev/null
echo "${LINUX_BZIMAGE:-sin definir}"
```

**Toda etapa que diga `SKIP` es una etapa sin verificar.** En una máquina Intel, un cambio en
`svm*.c` solo está comprobado en que compila; en una AMD, al revés. La imagen del núcleo
invitado no está en el repositorio: sin `LINUX_BZIMAGE` la etapa de Linux no corre, y con un
kernel cuya suma no está en `guest-kernel.lock` la tanda falla. Con el kernel de referencia de
ese archivo corre, y su línea dice que no es el de las etapas: una tanda así no vale como la
tanda del cambio. Dilo
siempre en el informe con esas palabras.

`tools/run_linux.sh` y `tools/run_windows.sh` son sesiones a mano (una consola serie, una ISO
local). No se usan en un turno desatendido.

## Invariantes

1. **El invitado no ve el hipervisor.** CPUID.1:ECX bit 31, el bit VMX (bit 5) o SVM
   (0x80000001:ECX bit 2), y las hojas `0x40000000…`. Cualquier hoja o MSR nuevo que se sirva
   al invitado se revisa contra esto.
2. **El costo de una salida no se nota en el reloj, mientras el núcleo que corre a la vCPU
   mantiene su paso.** El TSC que ve el invitado descuenta el tiempo del manejador. Todo
   camino de salida nuevo tiene que pasar por esa compensación. La condición es del ADR 0011
   (`docs/decisions/0011-invariant-2-and-the-hosts-pace.md`): lo que se descuenta son mínimos
   guardados, y cuando el núcleo cambia de paso de reloj, el hilo pasa a otro núcleo o el hilo
   hermano está ocupado, el invitado puede ver la diferencia y eso no es un fallo del módulo.
3. **Nada del invitado se usa sin validar.** Direcciones físicas de invitado, longitudes de
   E/S, índices de registros de dispositivo, tablas que el invitado escribe. En el VMM un
   fallo es un proceso caído; en el anillo 0 es el sistema.
4. **Intel y AMD se comportan igual.** `vmx_vm.c` y `svm_vm.c` atienden las mismas salidas
   con el mismo resultado visible para el VMM (`struct sot_vm_run`). Una diferencia es un
   defecto o una decisión escrita.
5. **El presupuesto se mide.** `just sotkernel-loc` reporta el módulo «VMX root» aparte, con
   un tope nominal de 3000 líneas. El modelo de dispositivos no cuenta porque no está en el
   anillo 0: esa es la razón para que siga fuera.

## Cómo conviene trabajar

- **Sacar lógica pura a una prueba de host.** El decodificador de instrucciones MMIO
  (`vmm_mmio_decode.c`, hecho así en H-001), las máquinas
  de estados de IDE/AHCI, el comparador del HPET, la construcción de tablas ACPI: todo eso se
  puede compilar con `clang -fsanitize=address,undefined` y ejercitar sin QEMU, con su
  mutante. Es la verificación que no depende del fabricante de la CPU. Las pruebas de host
  viven en `tests/host/source/` y se registran en el `justfile`.
- **Un dispositivo, un commit.** Los commits `K3 ·` son el modelo: qué hacía el invitado, qué
  esperaba, qué se cambió.
- **Los umbrales no se tocan.** `SOTK_HIDE_MAX` y `SOTK_GUEST_HIDE_MAX` existen para máquinas
  con un hipervisor debajo que mete su propio ruido; ahí el resultado se informa como fallo,
  no se relaja.
- **Los números llevan su máquina.** Una medición de ticks dice en qué CPU y bajo qué
  (KVM anidado, hardware) se tomó.

## Informe de un cambio

Qué etapa corrió y con qué resultado; qué etapas dijeron `SKIP`; líneas del módulo antes y
después; y si el cambio es de anillo 0 o del VMM.
