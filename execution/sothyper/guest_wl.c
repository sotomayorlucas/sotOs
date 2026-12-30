/* SPDX-License-Identifier: MIT
 * guest_wl · ver guest_wl.h.
 */
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <sddf/serial/queue.h>
#include "vm_layout.h"
#include "guest_wl.h"

/* Capacidad de cada cola serie privada: potencias de 2, como las usa sDDF.
 * Este PD vacía entera la que recibe del invitado después de cada salida
 * suya, así que nunca acumula más que una tanda de tramas. */
#define WL_FROM_GUEST_BYTES 16384u
#define WL_TO_GUEST_BYTES 8192u

static serial_queue_t from_guest_queue, to_guest_queue;
static char from_guest_data[WL_FROM_GUEST_BYTES], to_guest_data[WL_TO_GUEST_BYTES];
static serial_queue_handle_t from_guest, to_guest;
static struct virtio_console_device device;
static guest_wl_stats_t stats;

static void queues_clear(void)
{
    memset(&from_guest_queue, 0, sizeof from_guest_queue);
    memset(&to_guest_queue, 0, sizeof to_guest_queue);
    serial_queue_init(&from_guest, &from_guest_queue, WL_FROM_GUEST_BYTES, from_guest_data);
    serial_queue_init(&to_guest, &to_guest_queue, WL_TO_GUEST_BYTES, to_guest_data);
}

bool guest_wl_init(int notify_ch)
{
    queues_clear();
    return virtio_mmio_console_init(&device, VM_WL_BASE, VM_VIRTIO_SIZE,
                                    ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, VM_WL_IRQ),
                                    &to_guest, &from_guest, notify_ch, notify_ch);
}

void guest_wl_reset(void)
{
    device.virtio_device.funs->device_reset(&device.virtio_device);
    queues_clear();
}

uint32_t guest_wl_read(uint8_t *bytes, uint32_t max)
{
    uint32_t n = 0;
    while (n < max && serial_dequeue(&from_guest, (char *)&bytes[n]) == 0) {
        n++;
    }
    stats.bytes_from_guest += n;
    return n;
}

uint32_t guest_wl_write(const uint8_t *bytes, uint32_t len)
{
    uint32_t n = 0;
    while (n < len && serial_enqueue(&to_guest, (char)bytes[n]) == 0) {
        n++;
    }
    stats.bytes_to_guest += n;
    return n;
}

void guest_wl_kick(void)
{
    virtio_console_queue_notify(&device);
}

const guest_wl_stats_t *guest_wl_stats(void)
{
    return &stats;
}
