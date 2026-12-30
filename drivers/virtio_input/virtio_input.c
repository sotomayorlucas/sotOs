/* SPDX-License-Identifier: BSD-2-Clause
 * Driver virtio-input (teclado) sobre virtio-mmio, al estilo sDDF.
 *
 * sDDF 0.7.0 no trae una clase "input". Este driver sigue su patrón (un PD,
 * `device_resources` en una sección ELF que se rellena en el build, transporte
 * `sddf/virtio/transport`, salida por un anillo en memoria compartida y una
 * notificación) para que pueda proponerse upstream. No hace interpretación:
 * entrega los eventos evdev crudos (sot/input.h) al único consumidor.
 *
 * Recursos esperados en `device_resources`:
 *   regions[0]  registros virtio-mmio (vaddr ya incluye el offset del slot)
 *   regions[1]  página DMA para la virtqueue y los buffers (io_addr = paddr)
 *   irqs[0]     IRQ del dispositivo
 */
#include <stdint.h>
#include <stdbool.h>
#include <microkit.h>
#include <sddf/util/util.h>
#include <sddf/util/printf.h>
#include <sddf/resources/device.h>
#include <sddf/virtio/transport/common.h>
#include <sddf/virtio/queue.h>
#include <sddf/virtio/feature.h>
#include <sot/ring.h>
#include <sot/input.h>

#define VIRTIO_DEVICE_ID_INPUT 18
#define EVENTQ 0
#define QSZ 64
#define CONSUMER_CH 1

__attribute__((__section__(".device_resources"))) device_resources_t device_resources;

/* setvar_vaddr / setvar_size en el SDF */
uintptr_t input_ring_vaddr;
uintptr_t input_ring_size = 0x2000;

static virtio_device_handle_t dev;
static struct virtq vq;
static sot_ring_t out;
static sot_input_event_t *bufs;
static uint64_t bufs_paddr;

static void provide(uint16_t id)
{
    vq.desc[id].addr = bufs_paddr + (uint64_t)id * sizeof(sot_input_event_t);
    vq.desc[id].len = sizeof(sot_input_event_t);
    vq.desc[id].flags = VIRTQ_DESC_F_WRITE;
    vq.desc[id].next = 0;
    vq.avail->ring[vq.avail->idx % vq.num] = id;
    __atomic_store_n(&vq.avail->idx, vq.avail->idx + 1, __ATOMIC_RELEASE);
}

static void drain(void)
{
    bool any = false;
    while (vq.used_head != __atomic_load_n(&vq.used->idx, __ATOMIC_ACQUIRE)) {
        struct virtq_used_elem e = vq.used->ring[vq.used_head % vq.num];
        vq.used_head++;
        if (e.id < vq.num) {
            sot_input_event_t ev = bufs[e.id];
            if (sot_ring_write(&out, &ev, sizeof ev)) any = true;
            else out.h->dropped++;
            provide((uint16_t)e.id);
        }
    }
    __asm__ volatile("dmb sy");   /* avail->idx visible antes del doorbell */
    virtio_transport_queue_notify(&dev, EVENTQ);
    if (any) microkit_notify(CONSUMER_CH);
}

void init(void)
{
    assert(device_resources_check_magic(&device_resources));
    assert(device_resources.num_regions == 2 && device_resources.num_irqs == 1);
    uintptr_t dma = (uintptr_t)device_resources.regions[1].region.vaddr;
    uint64_t dma_p = device_resources.regions[1].io_addr;

    sot_ring_init(&out, (void *)input_ring_vaddr, input_ring_size);

    if (!virtio_transport_probe(&device_resources, &dev, VIRTIO_DEVICE_ID_INPUT)) {
        sddf_dprintf("virtio_input: no hay dispositivo virtio-input en el slot\n");
        return;
    }
    virtio_transport_set_status(&dev, 0);
    virtio_transport_set_status(&dev, VIRTIO_DEVICE_STATUS_ACKNOWLEDGE);
    virtio_transport_set_status(&dev, VIRTIO_DEVICE_STATUS_DRIVER);
    virtio_transport_set_driver_features(&dev, 0, 0);
    virtio_transport_set_driver_features(&dev, 1, 1u << (VIRTIO_F_VERSION_1 - 32));
    virtio_transport_set_status(&dev, VIRTIO_DEVICE_STATUS_FEATURES_OK);
    if (!(virtio_transport_get_status(&dev) & VIRTIO_DEVICE_STATUS_FEATURES_OK)) {
        sddf_dprintf("virtio_input: FEATURES_OK rechazado\n");
        return;
    }
    uint16_t cap = virtio_transport_queue_get_capacity(&dev, EVENTQ);
    vq.num = cap < QSZ ? cap : QSZ;
    size_t desc_off = 0;
    size_t avail_off = ALIGN(desc_off + 16 * vq.num, 2);
    size_t used_off = ALIGN(avail_off + 6 + 2 * vq.num, 4);
    size_t bufs_off = ALIGN(used_off + 6 + 8 * vq.num, 8);
    assert(bufs_off + vq.num * sizeof(sot_input_event_t) <= device_resources.regions[1].region.size);
    vq.desc = (struct virtq_desc *)(dma + desc_off);
    vq.avail = (struct virtq_avail *)(dma + avail_off);
    vq.used = (struct virtq_used *)(dma + used_off);
    vq.used_head = 0;
    bufs = (sot_input_event_t *)(dma + bufs_off);
    bufs_paddr = dma_p + bufs_off;
    for (uint16_t i = 0; i < vq.num; i++) provide(i);
    bool ok = virtio_transport_queue_setup(&dev, EVENTQ, vq.num, dma_p + desc_off, dma_p + avail_off, dma_p + used_off);
    if (!ok) { sddf_dprintf("virtio_input: queue_setup fallo\n"); return; }
    virtio_transport_set_status(&dev, VIRTIO_DEVICE_STATUS_DRIVER_OK);
    virtio_transport_queue_notify(&dev, EVENTQ);
    sddf_dprintf("virtio_input: listo, eventq=%u\n", vq.num);
}

void notified(microkit_channel ch)
{
    if (ch == device_resources.irqs[0].id) {
        uint32_t isr = virtio_transport_read_isr(&dev);
        virtio_transport_write_isr(&dev, isr);
        drain();
        microkit_irq_ack(ch);
    }
}
