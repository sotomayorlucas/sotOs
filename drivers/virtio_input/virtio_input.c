/* SPDX-License-Identifier: BSD-2-Clause
 * Driver virtio-input (teclado y puntero) sobre virtio-mmio, al estilo sDDF.
 *
 * sDDF 0.7.0 no trae una clase "input". Este driver sigue su patrón (un PD,
 * `device_resources` en una sección ELF que se rellena en el build, transporte
 * `sddf/virtio/transport`, salida por un anillo en memoria compartida y una
 * notificación) para que pueda proponerse upstream.
 *
 * Atiende hasta L_INPUT_NDEV dispositivos y junta sus eventos en UN anillo,
 * del que es el único escritor (sot/ring.h). Por qué un PD y no uno por
 * dispositivo: teclado y puntero tienen el mismo y único consumidor (el
 * compositor) y la misma confianza; separarlos obligaría a un segundo anillo o
 * a un multiplexor, sin aislar nada que importe. Los dos dispositivos quedan
 * en la misma página de MMIO (bus.0 y bus.1), así que la regla "un driver por
 * página" se mantiene.
 *
 * Qué hace con los eventos: nada, salvo una cosa. Entrega el evento evdev tal
 * cual (sot/input.h), y a los de posición absoluta los normaliza a
 * [0, SOT_ABS_MAX] con el rango que el propio dispositivo declara en su
 * configuración (VIRTIO_INPUT_CFG_ABS_INFO). Así el consumidor no depende del
 * modelo de tableta.
 *
 * Qué no hace: LEDs y demás eventos hacia el dispositivo (la statusq no se
 * usa), multitouch, ni hotplug. Un slot vacío no es un error: se informa por
 * el serie y el otro dispositivo sigue.
 *
 * Recursos esperados en `device_resources`, por cada dispositivo k:
 *   regions[2k]    registros virtio-mmio (vaddr ya incluye el offset del slot)
 *   regions[2k+1]  página DMA para la virtqueue y los buffers (io_addr = paddr)
 *   irqs[k]        IRQ del dispositivo
 */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <microkit.h>
#include <sddf/util/util.h>
#include <sddf/util/printf.h>
#include <sddf/resources/device.h>
#include <sddf/virtio/transport/common.h>
#include <sddf/virtio/queue.h>
#include <sddf/virtio/feature.h>
#include <sot/ring.h>
#include <sot/input.h>
#include "layout.h"

#define VIRTIO_DEVICE_ID_INPUT 18
#define EVENTQ 0
#define QSZ 64
#define CONSUMER_CH 1

/* Espacio de configuración de virtio-input (VIRTIO 1.2, sección 5.8.4). */
#define VIRTIO_INPUT_CFG_ID_NAME 0x01
#define VIRTIO_INPUT_CFG_ABS_INFO 0x12
#define NAME_MAX 32

typedef struct virtio_input_config {
    uint8_t select;
    uint8_t subsel;
    uint8_t size;
    uint8_t reserved[5];
    union {
        char string[128];
        struct {
            uint32_t min, max, fuzz, flat, res;
        } abs;
    } u;
} virtio_input_config_t;

/* Rango declarado de un eje absoluto. `valid` es falso si el dispositivo no lo tiene. */
typedef struct abs_range {
    bool valid;
    uint32_t min, max;
} abs_range_t;

typedef struct input_device {
    device_resources_t res;         /* vista de un solo dispositivo para el transporte */
    virtio_device_handle_t dev;
    struct virtq vq;
    sot_input_event_t *bufs;
    uint64_t bufs_paddr;
    uint8_t irq;
    bool ready;
    abs_range_t axis[2];            /* SOT_ABS_X, SOT_ABS_Y */
    char name[NAME_MAX];
} input_device_t;

__attribute__((__section__(".device_resources"))) device_resources_t device_resources;

/* setvar_vaddr en el SDF */
uintptr_t input_ring_vaddr;

static input_device_t devices[L_INPUT_NDEV];
static sot_ring_t out;

/* ------------------------------------------------------------------ */
/* Configuración del dispositivo                                       */
/* ------------------------------------------------------------------ */

/* Selecciona una entrada de configuración y devuelve su tamaño (0 = no existe). */
static uint8_t config_select(input_device_t *d, uint8_t select, uint8_t subsel)
{
    volatile virtio_input_config_t *cfg = virtio_transport_get_device_config(&d->dev);
    cfg->select = select;
    cfg->subsel = subsel;
    return cfg->size;
}

static void read_name(input_device_t *d)
{
    volatile virtio_input_config_t *cfg = virtio_transport_get_device_config(&d->dev);
    uint8_t size = config_select(d, VIRTIO_INPUT_CFG_ID_NAME, 0);
    uint8_t n = 0;
    for (; n < size && n < NAME_MAX - 1; n++) {
        char c = cfg->u.string[n];
        if (c == 0) break;
        d->name[n] = (c >= 32 && c < 127) ? c : '?';
    }
    d->name[n] = 0;
}

static void read_axis(input_device_t *d, uint8_t axis)
{
    volatile virtio_input_config_t *cfg = virtio_transport_get_device_config(&d->dev);
    abs_range_t *r = &d->axis[axis];
    r->valid = false;
    if (config_select(d, VIRTIO_INPUT_CFG_ABS_INFO, axis) < 8) return;
    r->min = cfg->u.abs.min;
    r->max = cfg->u.abs.max;
    r->valid = r->max > r->min;
}

/* ------------------------------------------------------------------ */
/* Eventos                                                             */
/* ------------------------------------------------------------------ */

/* Lleva un valor crudo de un eje a [0, SOT_ABS_MAX]. Lo que cae fuera del
 * rango declarado se recorta: el dispositivo no es de confianza. */
static uint32_t normalize(const abs_range_t *r, uint32_t raw)
{
    if (raw < r->min) {
        raw = r->min;
    }
    if (raw > r->max) {
        raw = r->max;
    }
    return (uint32_t)(((uint64_t)(raw - r->min) * SOT_ABS_MAX) / (r->max - r->min));
}

/* false = el evento no se entrega (eje absoluto que el dispositivo no declaró). */
static bool translate(const input_device_t *d, sot_input_event_t *ev)
{
    if (ev->type != SOT_EV_ABS) return true;
    if (ev->code > SOT_ABS_Y || !d->axis[ev->code].valid) return false;
    ev->value = normalize(&d->axis[ev->code], ev->value);
    return true;
}

static void provide(input_device_t *d, uint16_t id)
{
    struct virtq *vq = &d->vq;
    vq->desc[id].addr = d->bufs_paddr + (uint64_t)id * sizeof(sot_input_event_t);
    vq->desc[id].len = sizeof(sot_input_event_t);
    vq->desc[id].flags = VIRTQ_DESC_F_WRITE;
    vq->desc[id].next = 0;
    vq->avail->ring[vq->avail->idx % vq->num] = id;
    __atomic_store_n(&vq->avail->idx, vq->avail->idx + 1, __ATOMIC_RELEASE);
}

/* Pasa al anillo todo lo que el dispositivo dejó. Devuelve si entregó algo. */
static bool drain(input_device_t *d)
{
    struct virtq *vq = &d->vq;
    bool any = false;
    while (vq->used_head != __atomic_load_n(&vq->used->idx, __ATOMIC_ACQUIRE)) {
        struct virtq_used_elem e = vq->used->ring[vq->used_head % vq->num];
        vq->used_head++;
        if (e.id >= vq->num) continue;
        sot_input_event_t ev = d->bufs[e.id];
        if (translate(d, &ev)) {
            if (sot_ring_write(&out, &ev, sizeof ev)) {
                any = true;
            } else {
                sot_ring_count_drop(&out);
            }
        }
        provide(d, (uint16_t)e.id);
    }
    /* avail->idx visible antes del doorbell. Es la barrera completa del compilador, no una
     * instrucción de una arquitectura: `dmb ish` en AArch64, `fence iorw,iorw` en RISC-V. */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    virtio_transport_queue_notify(&d->dev, EVENTQ);
    return any;
}

/* ------------------------------------------------------------------ */
/* Arranque de un dispositivo                                          */
/* ------------------------------------------------------------------ */

static bool negotiate(input_device_t *d)
{
    virtio_transport_set_status(&d->dev, 0);
    virtio_transport_set_status(&d->dev, VIRTIO_DEVICE_STATUS_ACKNOWLEDGE);
    virtio_transport_set_status(&d->dev, VIRTIO_DEVICE_STATUS_DRIVER);
    virtio_transport_set_driver_features(&d->dev, 0, 0);
    virtio_transport_set_driver_features(&d->dev, 1, 1u << (VIRTIO_F_VERSION_1 - 32));
    virtio_transport_set_status(&d->dev, VIRTIO_DEVICE_STATUS_FEATURES_OK);
    return (virtio_transport_get_status(&d->dev) & VIRTIO_DEVICE_STATUS_FEATURES_OK) != 0;
}

/* Ubica la virtqueue y los buffers de eventos en la página DMA del dispositivo. */
static bool setup_queue(input_device_t *d)
{
    struct virtq *vq = &d->vq;
    uintptr_t dma = (uintptr_t)d->res.regions[1].region.vaddr;
    uint64_t dma_p = d->res.regions[1].io_addr;
    uint16_t cap = virtio_transport_queue_get_capacity(&d->dev, EVENTQ);
    vq->num = cap < QSZ ? cap : QSZ;
    if (vq->num == 0) return false;
    size_t desc_off = 0;
    size_t avail_off = ALIGN(desc_off + 16 * vq->num, 2);
    size_t used_off = ALIGN(avail_off + 6 + 2 * vq->num, 4);
    size_t bufs_off = ALIGN(used_off + 6 + 8 * vq->num, 8);
    if (bufs_off + vq->num * sizeof(sot_input_event_t) > d->res.regions[1].region.size) return false;
    vq->desc = (struct virtq_desc *)(dma + desc_off);
    vq->avail = (struct virtq_avail *)(dma + avail_off);
    vq->used = (struct virtq_used *)(dma + used_off);
    vq->used_head = 0;
    d->bufs = (sot_input_event_t *)(dma + bufs_off);
    d->bufs_paddr = dma_p + bufs_off;
    for (uint16_t i = 0; i < vq->num; i++) {
        provide(d, i);
    }
    return virtio_transport_queue_setup(&d->dev, EVENTQ, vq->num, dma_p + desc_off, dma_p + avail_off,
                                        dma_p + used_off);
}

/* Arma la vista de un solo dispositivo que espera el transporte de sDDF. */
static void device_view(input_device_t *d, unsigned k)
{
    memset(&d->res, 0, sizeof d->res);
    memcpy(d->res.magic, device_resources.magic, sizeof d->res.magic);
    d->res.num_regions = 2;
    d->res.regions[0] = device_resources.regions[2 * k];
    d->res.regions[1] = device_resources.regions[2 * k + 1];
    d->res.num_irqs = 1;
    d->res.irqs[0] = device_resources.irqs[k];
    d->irq = device_resources.irqs[k].id;
}

static void device_start(input_device_t *d, unsigned k)
{
    device_view(d, k);
    if (!virtio_transport_probe(&d->res, &d->dev, VIRTIO_DEVICE_ID_INPUT)) {
        sddf_dprintf("virtio_input: slot %u sin dispositivo virtio-input\n", k);
        return;
    }
    if (!negotiate(d)) {
        sddf_dprintf("virtio_input: slot %u: FEATURES_OK rechazado\n", k);
        return;
    }
    read_name(d);
    read_axis(d, SOT_ABS_X);
    read_axis(d, SOT_ABS_Y);
    if (!setup_queue(d)) {
        sddf_dprintf("virtio_input: slot %u: queue_setup fallo\n", k);
        return;
    }
    virtio_transport_set_status(&d->dev, VIRTIO_DEVICE_STATUS_DRIVER_OK);
    virtio_transport_queue_notify(&d->dev, EVENTQ);
    d->ready = true;
    bool pointer = d->axis[SOT_ABS_X].valid && d->axis[SOT_ABS_Y].valid;
    sddf_dprintf("virtio_input: slot %u listo: %s (%s), eventq=%u\n", k, d->name,
                 pointer ? "puntero absoluto" : "teclado", d->vq.num);
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

void init(void)
{
    assert(device_resources_check_magic(&device_resources));
    assert(device_resources.num_regions == 2 * L_INPUT_NDEV && device_resources.num_irqs == L_INPUT_NDEV);
    sot_ring_init(&out, (void *)input_ring_vaddr, L_INPUT_RING);
    for (unsigned k = 0; k < L_INPUT_NDEV; k++) {
        device_start(&devices[k], k);
    }
}

void notified(microkit_channel ch)
{
    for (unsigned k = 0; k < L_INPUT_NDEV; k++) {
        input_device_t *d = &devices[k];
        if (ch != d->irq) continue;
        if (d->ready) {
            uint32_t isr = virtio_transport_read_isr(&d->dev);
            virtio_transport_write_isr(&d->dev, isr);
            if (drain(d)) {
                microkit_notify(CONSUMER_CH);
            }
        }
        microkit_irq_ack(ch);
    }
}
