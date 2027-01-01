/* SPDX-License-Identifier: MIT
 * guest_wl · ver guest_wl.h.
 */
#include <string.h>
#include <microkit.h>
#include "vm_layout.h"
#include "guest_wl.h"

static const struct { uintptr_t base; int irq; } PLACES[VM_WL_CLIENTS] = {
    { VM_WL_BASE, VM_WL_IRQ }, { VM_WL2_BASE, VM_WL2_IRQ }, { VM_WL3_BASE, VM_WL3_IRQ },
};

static void queues_clear(guest_wl_t *g)
{
    memset(&g->from_queue, 0, sizeof g->from_queue);
    memset(&g->to_queue, 0, sizeof g->to_queue);
    serial_queue_init(&g->from_guest, &g->from_queue, GUEST_WL_FROM_BYTES, g->from_data);
    serial_queue_init(&g->to_guest, &g->to_queue, GUEST_WL_TO_BYTES, g->to_data);
}

bool guest_wl_init(guest_wl_t *g, unsigned which, int notify_ch)
{
    queues_clear(g);
    return virtio_mmio_console_init(&g->device, PLACES[which].base, VM_VIRTIO_SIZE,
                                    ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, PLACES[which].irq),
                                    &g->to_guest, &g->from_guest, notify_ch, notify_ch);
}

void guest_wl_reset(guest_wl_t *g)
{
    g->device.virtio_device.funs->device_reset(&g->device.virtio_device);
    queues_clear(g);
}

uint32_t guest_wl_read(guest_wl_t *g, uint8_t *bytes, uint32_t max)
{
    uint32_t n = 0;
    while (n < max && serial_dequeue(&g->from_guest, (char *)&bytes[n]) == 0) {
        n++;
    }
    g->stats.bytes_from_guest += n;
    return n;
}

uint32_t guest_wl_write(guest_wl_t *g, const uint8_t *bytes, uint32_t len)
{
    uint32_t n = 0;
    while (n < len && serial_enqueue(&g->to_guest, (char)bytes[n]) == 0) {
        n++;
    }
    g->stats.bytes_to_guest += n;
    return n;
}

void guest_wl_kick(guest_wl_t *g)
{
    virtio_console_queue_notify(&g->device);
}
