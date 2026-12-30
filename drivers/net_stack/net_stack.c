/* SPDX-License-Identifier: MIT
 * net_stack · terminación TCP/IP (lwIP) entre el pipeline de red de sDDF y Mercury.
 *
 * Este PD está del lado NO confiable de la frontera, a propósito. lwIP son
 * decenas de miles de líneas de C sin verificar que procesan bytes del
 * atacante; si se comprometen, lo más que obtiene el atacante es la capacidad
 * de mandarle a mercury_gate un flujo de bytes arbitrario por conexión, que es
 * exactamente lo que ya puede hacer desde la red. Por eso net_stack no forma
 * parte del TCB de la propiedad de confinamiento (ver docs/ARCHITECTURE.md).
 *
 * Hace una sola cosa: aceptar conexiones TCP en los puertos de servicio y
 * reenviar bytes en ambos sentidos como registros sot/stream.h. Escucha en un
 * puerto por slot (L_SLOT_PORTS, system/include/layout.h) y le informa al gate
 * a cuál llegó cada conexión; a qué slot corresponde lo decide el gate.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sddf/network/lib_sddf_lwip.h>
#include <sddf/network/queue.h>
#include <sddf/network/config.h>
#include <sddf/timer/client.h>
#include <sddf/timer/config.h>
#include <sot/ring.h>
#include <sot/stream.h>
#include "lwip/tcp.h"
#include "lwip/pbuf.h"
#include "layout.h"

__attribute__((__section__(".timer_client_config"))) timer_client_config_t timer_config;
__attribute__((__section__(".net_client_config"))) net_client_config_t net_config;
__attribute__((__section__(".lib_sddf_lwip_config"))) lib_sddf_lwip_config_t lib_sddf_lwip_config;

#define LWIP_TICK_MS 100

static net_queue_handle_t rx_h, tx_h;
static sot_duplex_t gate;       /* tx: hacia mercury_gate; rx: desde mercury_gate */
static bool gate_dirty;

typedef struct conn { struct tcp_pcb *pcb; bool used; } conn_t;
static conn_t conns[SOT_STREAM_MAX_CONNS];

static bool to_gate(uint8_t type, uint16_t conn, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = conn, .len = len };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&gate.tx, rec, (uint32_t)sizeof h + len)) return false;
    gate_dirty = true;
    return true;
}

static void conn_free(conn_t *c)
{
    c->used = false;
    c->pcb = 0;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    conn_t *c = (conn_t *)arg;
    uint16_t id = (uint16_t)(c - conns);
    if (!p) {                                   /* el par cerró */
        to_gate(SOT_STREAM_CLOSE, id, 0, 0);
        tcp_arg(pcb, 0); tcp_recv(pcb, 0); tcp_err(pcb, 0);
        tcp_close(pcb);
        conn_free(c);
        return ERR_OK;
    }
    /* Todo o nada: si no entra entero, lwIP lo retiene y lo vuelve a entregar. */
    uint32_t need = 0;
    for (struct pbuf *q = p; q; q = q->next)
        need += q->len + ((q->len + SOT_STREAM_CHUNK - 1) / SOT_STREAM_CHUNK) * (4 + (uint32_t)sizeof(sot_stream_hdr_t));
    if (need > sot_ring_space(&gate.tx)) return ERR_MEM;
    for (struct pbuf *q = p; q; q = q->next) {
        const uint8_t *d = (const uint8_t *)q->payload;
        for (uint32_t off = 0; off < q->len; off += SOT_STREAM_CHUNK) {
            uint32_t n = q->len - off;
            if (n > SOT_STREAM_CHUNK) n = SOT_STREAM_CHUNK;
            to_gate(SOT_STREAM_DATA, id, d + off, n);
        }
    }
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static void on_err(void *arg, err_t err)
{
    conn_t *c = (conn_t *)arg;
    if (!c) return;
    to_gate(SOT_STREAM_CLOSE, (uint16_t)(c - conns), 0, 0);
    conn_free(c);                               /* lwIP ya liberó el pcb */
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    if (err != ERR_OK || !pcb) return ERR_VAL;
    conn_t *c = 0;
    for (unsigned i = 0; i < SOT_STREAM_MAX_CONNS; i++) if (!conns[i].used) { c = &conns[i]; break; }
    if (!c) { tcp_abort(pcb); return ERR_ABRT; }
    sot_stream_open_t o = { .peer_ip = ip4_addr_get_u32(ip_2_ip4(&pcb->remote_ip)), .peer_port = pcb->remote_port,
                            .local_port = pcb->local_port };
    if (!to_gate(SOT_STREAM_OPEN, (uint16_t)(c - conns), &o, sizeof o)) { tcp_abort(pcb); return ERR_ABRT; }
    c->used = true; c->pcb = pcb;
    tcp_arg(pcb, c);
    tcp_recv(pcb, on_recv);
    tcp_err(pcb, on_err);
    tcp_nagle_disable(pcb);
    return ERR_OK;
}

static void from_gate(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&gate.rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_stream_hdr_t)) continue;
        sot_stream_hdr_t h;
        memcpy(&h, rec, sizeof h);
        if (h.conn >= SOT_STREAM_MAX_CONNS || h.len > (uint32_t)n - sizeof h) continue;
        conn_t *c = &conns[h.conn];
        if (!c->used) continue;
        if (h.type == SOT_STREAM_DATA) {
            if (tcp_write(c->pcb, rec + sizeof h, (u16_t)h.len, TCP_WRITE_FLAG_COPY) == ERR_OK) {
                tcp_output(c->pcb);
            } else {
                sddf_dprintf("net_stack: tcp_write falló, respuesta descartada (conn %u)\n", h.conn);
            }
        } else if (h.type == SOT_STREAM_CLOSE) {
            struct tcp_pcb *pcb = c->pcb;
            tcp_arg(pcb, 0); tcp_recv(pcb, 0); tcp_err(pcb, 0);
            if (tcp_close(pcb) != ERR_OK) tcp_abort(pcb);
            conn_free(c);
        }
    }
}

static const uint16_t service_ports[L_SLOT_COUNT] = L_SLOT_PORTS;

static void netif_up(char *ip)
{
    sddf_dprintf("net_stack: interfaz arriba, %s\n", ip);
}

/* Abre un puerto de servicio. Todas las conexiones comparten la tabla conns[]. */
static void listen_on(uint16_t port)
{
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V4);
    err_t e = l ? tcp_bind(l, IP_ANY_TYPE, port) : ERR_MEM;
    if (e == ERR_OK) {
        l = tcp_listen_with_backlog_and_err(l, SOT_STREAM_MAX_CONNS, &e);
    }
    if (e != ERR_OK || !l) {
        sddf_dprintf("net_stack: no se pudo escuchar en %d (err %d)\n", port, e);
        return;
    }
    tcp_accept(l, on_accept);
    sddf_dprintf("net_stack: escuchando en :%d\n", port);
}

void init(void)
{
    sot_duplex_open(&gate, (void *)L_NETSTACK_GATE_VADDR, L_STREAM_RING, 0);
    net_queue_init(&rx_h, net_config.rx.free_queue.vaddr, net_config.rx.active_queue.vaddr, net_config.rx.num_buffers);
    net_queue_init(&tx_h, net_config.tx.free_queue.vaddr, net_config.tx.active_queue.vaddr, net_config.tx.num_buffers);
    net_buffers_init(&tx_h, 0);
    sddf_lwip_init(&lib_sddf_lwip_config, &net_config, &timer_config, rx_h, tx_h, L_NET_IP, NULL, netif_up, NULL, NULL, NULL);
    sddf_timer_set_timeout(timer_config.driver_id, LWIP_TICK_MS * NS_IN_MS);

    for (unsigned i = 0; i < L_SLOT_COUNT; i++) {
        listen_on(service_ports[i]);
    }
    sddf_lwip_maybe_notify();
}

void notified(microkit_channel ch)
{
    if (ch == net_config.rx.id) {
        sddf_lwip_process_rx();
    } else if (ch == timer_config.driver_id) {
        sddf_lwip_process_timeout();
        sddf_timer_set_timeout(timer_config.driver_id, LWIP_TICK_MS * NS_IN_MS);
    } else if (ch == L_NETSTACK_CH_GATE) {
        from_gate();
    }
    if (gate_dirty) { gate_dirty = false; microkit_notify(L_NETSTACK_CH_GATE); }
    sddf_lwip_maybe_notify();
}
