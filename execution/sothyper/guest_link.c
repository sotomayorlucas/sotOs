/* SPDX-License-Identifier: MIT
 * guest_link · ver guest_link.h.
 */
#include <string.h>
#include <microkit.h>
#include <libvmm/libvmm.h>
#include <sddf/network/queue.h>
#include <sddf/network/constants.h>
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/etharp.h"
#include "netif/ethernet.h"
#include "vm_layout.h"
#include "guest_link.h"

#define LINK_NBUF 64u                   /* buffers por sentido; potencia de 2 */
#define LINK_QUEUE_BYTES (sizeof(net_queue_t) + LINK_NBUF * sizeof(net_buff_desc_t))
#define LINK_DATA_BYTES (LINK_NBUF * NET_BUFFER_SIZE)
#define LINK_MTU 1500u

/* Memoria de las colas y de los datos. Es BSS de este PD: nadie más la mapea. */
typedef union queue_mem {
    net_queue_t queue;
    uint8_t bytes[LINK_QUEUE_BYTES];
} queue_mem_t;
static queue_mem_t to_guest_free, to_guest_active, from_guest_free, from_guest_active;
static uint8_t to_guest_data[LINK_DATA_BYTES], from_guest_data[LINK_DATA_BYTES];

static net_queue_handle_t to_guest, from_guest;
static struct virtio_net_device device;
static struct netif netif;
static bool kick_pending;
static guest_link_stats_t stats;

static const tunnel_policy_t policy = {
    .guest_mac = VM_GUEST_MAC,
    .vmm_mac = VM_VMM_MAC,
    .guest_ip = VM_TUNNEL_GUEST_IP,
    .vmm_ip = VM_TUNNEL_VMM_IP,
    .guest_port = VM_TUNNEL_PORT,
};

/* ------------------------------------------------------------------ */
/* Colas privadas                                                      */
/* ------------------------------------------------------------------ */

/* Deja las dos colas vacías y todos los buffers en las colas "free". La de
 * activos hacia el VMM se marca "ya señalada": libvmm no tiene a quién avisar,
 * este PD las revisa después de cada salida del invitado. */
static void queues_clear(void)
{
    memset(&to_guest_free, 0, sizeof to_guest_free);
    memset(&to_guest_active, 0, sizeof to_guest_active);
    memset(&from_guest_free, 0, sizeof from_guest_free);
    memset(&from_guest_active, 0, sizeof from_guest_active);
    net_queue_init(&to_guest, &to_guest_free.queue, &to_guest_active.queue, LINK_NBUF);
    net_queue_init(&from_guest, &from_guest_free.queue, &from_guest_active.queue, LINK_NBUF);
    net_buffers_init(&to_guest, 0);
    net_buffers_init(&from_guest, 0);
    net_cancel_signal_active(&from_guest);
    kick_pending = false;
}

/* ------------------------------------------------------------------ */
/* Interfaz de lwIP                                                    */
/* ------------------------------------------------------------------ */

/* lwIP transmite: la trama va a un buffer libre de la cola hacia el invitado. */
static err_t link_output(struct netif *interface, struct pbuf *frame)
{
    (void)interface;
    net_buff_desc_t buffer;
    if (frame->tot_len > NET_BUFFER_SIZE || net_dequeue_free(&to_guest, &buffer) != 0) {
        stats.dropped_to_guest++;
        return ERR_MEM;
    }
    pbuf_copy_partial(frame, to_guest_data + buffer.io_or_offset, frame->tot_len, 0);
    buffer.len = frame->tot_len;
    net_enqueue_active(&to_guest, buffer);
    stats.frames_to_guest++;
    kick_pending = true;
    return ERR_OK;
}

static err_t link_setup(struct netif *interface)
{
    static const uint8_t mac[6] = VM_VMM_MAC;
    memcpy(interface->hwaddr, mac, sizeof mac);
    interface->hwaddr_len = sizeof mac;
    interface->mtu = LINK_MTU;
    interface->name[0] = 's';
    interface->name[1] = 'h';
    interface->output = etharp_output;
    interface->linkoutput = link_output;
    interface->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET;
    return ERR_OK;
}

/* Una trama que pasó el filtro entra a lwIP. */
static void deliver(const uint8_t *frame, uint16_t len)
{
    struct pbuf *p = pbuf_alloc(PBUF_RAW, len, PBUF_RAM);
    if (!p) {
        stats.dropped_no_memory++;
        return;
    }
    pbuf_take(p, frame, len);
    if (netif.input(p, &netif) != ERR_OK) {
        pbuf_free(p);
        stats.dropped_no_memory++;
    }
}

/* ------------------------------------------------------------------ */
/* Interfaz del módulo                                                 */
/* ------------------------------------------------------------------ */

bool guest_link_init(void)
{
    uint8_t guest_mac[6] = VM_GUEST_MAC;
    queues_clear();
    bool registered = virtio_mmio_net_init(&device, VM_NET_BASE, VM_VIRTIO_SIZE,
                                           ARM_GIC_IRQ_ROUTE(GUEST_BOOT_VCPU_ID, VM_NET_IRQ), &to_guest, &from_guest,
                                           (uintptr_t)to_guest_data, (uintptr_t)from_guest_data, 0, 0, guest_mac,
                                           false);
    if (!registered) return false;

    ip4_addr_t address, netmask, gateway;
    ip4_addr_set_u32(&address, lwip_htonl(VM_TUNNEL_VMM_IP));
    ip4_addr_set_u32(&netmask, lwip_htonl(VM_TUNNEL_NETMASK));
    ip4_addr_set_zero(&gateway);            /* sin ruta por defecto: solo existe la subred del túnel */
    lwip_init();
    if (!netif_add(&netif, &address, &netmask, &gateway, NULL, link_setup, ethernet_input)) return false;
    netif_set_default(&netif);
    netif_set_up(&netif);
    netif_set_link_up(&netif);
    return true;
}

void guest_link_reset(void)
{
    device.virtio_device.funs->device_reset(&device.virtio_device);
    queues_clear();
}

void guest_link_poll(void)
{
    net_buff_desc_t buffer;
    while (net_dequeue_active(&from_guest, &buffer) == 0) {
        stats.frames_from_guest++;
        /* Ni el offset ni el largo se dan por buenos: se acotan contra la región local. */
        bool in_bounds = buffer.io_or_offset <= LINK_DATA_BYTES - NET_BUFFER_SIZE && buffer.len <= NET_BUFFER_SIZE;
        const uint8_t *frame = from_guest_data + buffer.io_or_offset;
        tunnel_verdict_t verdict = in_bounds ? tunnel_filter_from_guest(&policy, frame, buffer.len)
                                             : TUNNEL_DROP_SHORT;
        if (verdict == TUNNEL_PASS) {
            deliver(frame, buffer.len);
        } else {
            stats.dropped[verdict]++;
        }
        buffer.len = 0;
        net_enqueue_free(&from_guest, buffer);
    }
}

void guest_link_flush(void)
{
    if (!kick_pending) return;
    kick_pending = false;
    virtio_net_handle_rx(&device);
}

const guest_link_stats_t *guest_link_stats(void)
{
    return &stats;
}

guest_link_state_t guest_link_state(void)
{
    const struct virtio_device *dev = &device.virtio_device;
    return (guest_link_state_t){ .device_status = dev->regs.Status, .interrupt_status = dev->regs.InterruptStatus,
                                 .rx_ready = dev->vqs[0].ready, .tx_ready = dev->vqs[1].ready };
}

uint64_t guest_link_dropped_total(void)
{
    uint64_t total = 0;
    for (int verdict = 0; verdict < TUNNEL_VERDICTS; verdict++) {
        total += stats.dropped[verdict];
    }
    return total;
}
