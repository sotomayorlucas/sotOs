/* SPDX-License-Identifier: MIT
 * guest_console · ver guest_console.h.
 */
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <sddf/serial/queue.h>
#include <sot/ring.h>
#include "layout.h"
#include "vm_layout.h"
#include "guest_console.h"

/* Capacidad de cada cola serie privada. Potencia de 2: los índices de sDDF
 * crecen sin tope y se reducen módulo la capacidad. libvmm exige que una
 * escritura del invitado entre entera. */
#define CONSOLE_QUEUE_BYTES 8192u
#define CONSOLE_CHUNK 256u

static serial_queue_t out_queue, in_queue;
static char out_data[CONSOLE_QUEUE_BYTES], in_data[CONSOLE_QUEUE_BYTES];
static serial_queue_handle_t out_handle, in_handle;
static struct virtio_console_device device;
static sot_duplex_t ring;       /* tx: hacia sotsh_orch; rx: desde sotsh_orch */
static guest_console_stats_t stats;

static void queues_clear(void)
{
    memset(&out_queue, 0, sizeof out_queue);
    memset(&in_queue, 0, sizeof in_queue);
    serial_queue_init(&out_handle, &out_queue, CONSOLE_QUEUE_BYTES, out_data);
    serial_queue_init(&in_handle, &in_queue, CONSOLE_QUEUE_BYTES, in_data);
}

bool guest_console_init(void *ring_base, int notify_ch)
{
    sot_duplex_open(&ring, ring_base, L_CON_RING, 1);
    queues_clear();
    return virtio_mmio_console_init(&device, VM_CONSOLE_BASE, VM_VIRTIO_SIZE,
                                    ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, VM_CONSOLE_IRQ),
                                    &in_handle, &out_handle, notify_ch, notify_ch);
}

void guest_console_reset(void)
{
    device.virtio_device.funs->device_reset(&device.virtio_device);
    queues_clear();
}

/* Saca hasta `max` bytes de la cola de salida del invitado. */
static uint32_t take_output(char *chunk, uint32_t max)
{
    uint32_t n = 0;
    while (n < max && serial_dequeue(&out_handle, &chunk[n]) == 0) {
        n++;
    }
    return n;
}

bool guest_console_pump_out(void)
{
    char chunk[CONSOLE_CHUNK];
    bool wrote = false;
    uint32_t n;
    while ((n = take_output(chunk, sizeof chunk)) > 0) {
        uint32_t fits = sot_ring_space(&ring.tx);
        if (fits > n) {
            fits = n;
        }
        if (fits > 0 && sot_ring_write(&ring.tx, chunk, fits)) {
            stats.bytes_out += fits;
            wrote = true;
        } else {
            fits = 0;
        }
        stats.bytes_out_dropped += n - fits;
    }
    return wrote;
}

void guest_console_pump_in(void)
{
    char chunk[CONSOLE_CHUNK];
    uint32_t n;
    bool any = false;
    while ((n = sot_ring_read(&ring.rx, chunk, sizeof chunk)) > 0) {
        for (uint32_t i = 0; i < n; i++) {
            if (serial_enqueue(&in_handle, chunk[i]) == 0) {
                stats.bytes_in++;
                any = true;
            } else {
                stats.bytes_in_dropped++;
            }
        }
    }
    if (any) {
        virtio_console_queue_notify(&device);
    }
}

const guest_console_stats_t *guest_console_stats(void)
{
    return &stats;
}
