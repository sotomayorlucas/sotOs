/* SPDX-License-Identifier: MIT
 * sotHyper · VMM de espacio de usuario para nanoVMs (Nivel 3), sobre libvmm.
 *
 * En sotOs, sotHyper era un módulo VMX/SVM dentro de sotKernel (ring 0) más un
 * VMM con modelo de dispositivos de PC. Nada de eso se trajo. Acá sotHyper es
 * un PD común de Microkit: seL4, sin modificar y en modo hipervisor, le da un
 * vCPU y una tabla de etapa 2; cada acceso del invitado a algo que no tiene
 * mapeado (MMIO, registros del GIC) es una falta que Microkit entrega en
 * fault(), y libvmm la emula. La introspección que sotOs hacía con salidas de
 * VM en ring 0 pasa a ser, acá, mirar esas faltas y la RAM del invitado, que
 * este PD tiene mapeada.
 *
 * ESTADO EN v0.1, sin adornos:
 *  - Arranca un Linux sin modificar (el kernel e initrd de referencia de
 *    libvmm) hasta su shell, en el perfil system/profiles/nanovm.system.
 *  - Para ese arranque el invitado tiene el UART de la plataforma mapeado
 *    directamente. Es el mismo UART de depuración de seL4: sirve para ver que
 *    arranca, no es una consola confinada.
 *  - El invitado NO tiene red ni pantalla. No hay bypass posible porque no hay
 *    dispositivo, pero tampoco hay todavía camino a través de Mercury.
 *  - No está integrado al escritorio (system/clementina.system).
 *
 * TODO(clementina) para v0.2, en este orden (contratos en README.md):
 *  1. virtio-console de libvmm hacia un anillo sot/ring.h, y sacar el UART.
 *  2. virtio-net de libvmm con su backend conectado a mercury_gate por
 *     sot/stream.h: el invitado ve una NIC, Mercury ve mensajes.
 *  3. wayland_bridge: superficie del invitado al compositor.
 *  4. Introspección: ganchos en fault() expuestos por el canal de control.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <microkit.h>
#include <libvmm/libvmm.h>

/* Disposición de la memoria física del invitado. Tiene que coincidir con el
 * device tree (guest/overlay.dts) y con el SDF. */
#define GUEST_RAM_START   0x40000000ull
#define GUEST_RAM_SIZE    0x10000000ull    /* 256 MiB */
#define GUEST_DTB_ADDR    0x4f000000ull
#define GUEST_INITRD_ADDR 0x4d000000ull

#define SERIAL_IRQ_CH 1
#define SERIAL_IRQ    33

/* Las imágenes van embebidas en este PD (libvmm tools/package_guest_images.S). */
extern char _guest_kernel_image[], _guest_kernel_image_end[];
extern char _guest_initrd_image[], _guest_initrd_image_end[];
extern char _guest_dtb_image[], _guest_dtb_image_end[];

uintptr_t guest_ram_vaddr;     /* setvar_vaddr en el SDF */

void init(void)
{
    arch_guest_init_t guest = {
        .pci_init.mmio_aperature_size = 0,      /* sin bus PCI virtual */
        .num_vcpus = 1,
        .num_guest_ram_regions = 1,
        .guest_ram_regions = { { .gpa_start = GUEST_RAM_START, .size = GUEST_RAM_SIZE,
                                 .vmm_vaddr = (void *)guest_ram_vaddr } },
    };
    if (!guest_init(guest)) {
        LOG_VMM_ERR("sotHyper: no se pudo inicializar el invitado\n");
        return;
    }

    size_t kernel_size = (size_t)(_guest_kernel_image_end - _guest_kernel_image);
    size_t initrd_size = (size_t)(_guest_initrd_image_end - _guest_initrd_image);
    size_t dtb_size = (size_t)(_guest_dtb_image_end - _guest_dtb_image);
    uintptr_t kernel_pc = linux_setup_images(GUEST_RAM_START, (uintptr_t)_guest_kernel_image, kernel_size,
                                             (uintptr_t)_guest_dtb_image, GUEST_DTB_ADDR, dtb_size,
                                             (uintptr_t)_guest_initrd_image, GUEST_INITRD_ADDR, initrd_size);
    if (!kernel_pc) {
        LOG_VMM_ERR("sotHyper: las imagenes del invitado no son validas\n");
        return;
    }

    /* Solo para el arranque de v0.1: la IRQ del UART pasa directo al invitado. */
    if (!virq_register_passthrough(ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, SERIAL_IRQ), SERIAL_IRQ_CH)) {
        LOG_VMM_ERR("sotHyper: no se pudo registrar la IRQ del UART\n");
        return;
    }
    LOG_VMM("sotHyper: arrancando la nanoVM\n");
    guest_start(kernel_pc, GUEST_DTB_ADDR, GUEST_INITRD_ADDR);
}

void notified(microkit_channel ch)
{
    if (ch == SERIAL_IRQ_CH) {
        if (!virq_handle_passthrough(ch)) {
            LOG_VMM_ERR("sotHyper: IRQ del UART perdida\n");
        }
    }
}

/* Toda salida del invitado llega acá. Es el punto donde se cuelga la
 * introspección: antes de emular se puede mirar qué intentó hacer. */
seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    (void)reply_msginfo;
    return fault_handle(child, msginfo) ? seL4_True : seL4_False;
}
