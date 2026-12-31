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
 *
 * Cupos. Cada puerto tiene su tabla de L_SLOT_CONNS conexiones, y el id con
 * que una conexión se nombra ante el gate sale de esa tabla (puerto *
 * L_SLOT_CONNS + lugar). Una conexión de más a un puerto lleno se aborta sin
 * mirar las tablas de los otros. Para que la cuenta valga también dentro de
 * lwIP, un lugar no se libera mientras su conexión pueda seguir reteniendo un
 * bloque que la pila no recicla sola: cuando el gate pide cerrar se cierra
 * solo el sentido de salida, el lugar queda en `drenando`, y se libera cuando
 * el par cierra o, si no lo hace en DRAIN_TICKS, abortando. El fondo de
 * bloques de lwIP está dimensionado para todos los cupos a la vez
 * (include/lwipopts.h).
 *
 * Lo que los cupos NO aíslan: los puertos comparten este PD, su presupuesto de
 * CPU, los fondos de segmentos y de buffers de lwIP y el anillo hacia el gate.
 * Una inundación sobre un puerto puede demorar al otro; no puede quitarle sus
 * lugares.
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

/* ------------------------------------------------------------------ */
/* Tabla de conexiones: un cupo por puerto                             */
/* ------------------------------------------------------------------ */

#define DRAIN_TICKS 20          /* de LWIP_TICK_MS: cuánto se espera a que el par cierre */

typedef enum { CONN_FREE = 0, CONN_OPEN, CONN_DRAINING } conn_state_t;

typedef struct conn {
    struct tcp_pcb *pcb;
    conn_state_t state;
    uint8_t drain_left;         /* ticks que le quedan a una conexión que drena */
    uint32_t epoch;             /* cuántas se abrieron en este lugar (sot/stream.h); no se borra al liberarlo */
} conn_t;

static const uint16_t service_ports[L_SLOT_COUNT] = L_SLOT_PORTS;
static conn_t conns[L_NET_CONNS];           /* el cupo del puerto p: [p * L_SLOT_CONNS, (p + 1) * L_SLOT_CONNS) */
static uint64_t refused[L_SLOT_COUNT];      /* conexiones abortadas por cupo lleno, por puerto */

static bool to_gate(uint8_t type, const conn_t *c, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = (uint16_t)(c - conns), .len = len, .epoch = c->epoch };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&gate.tx, rec, (uint32_t)sizeof h + len)) return false;
    gate_dirty = true;
    return true;
}

/* El índice del puerto en L_SLOT_PORTS, o -1. */
static int port_index(uint16_t port)
{
    for (int i = 0; i < L_SLOT_COUNT; i++) {
        if (service_ports[i] == port) return i;
    }
    return -1;
}

/* Un lugar libre del cupo del puerto `index`, o NULL si está lleno. */
static conn_t *conn_alloc(int index)
{
    conn_t *quota = &conns[index * L_SLOT_CONNS];
    for (unsigned i = 0; i < L_SLOT_CONNS; i++) {
        if (quota[i].state == CONN_FREE) return &quota[i];
    }
    return NULL;
}

static void conn_free(conn_t *c)
{
    c->state = CONN_FREE;
    c->pcb = 0;
}

/* Suelta el bloque de lwIP de una conexión cuyo par ya cerró (o que hay que
 * tirar) y libera su lugar. Después de esto `pcb` no se vuelve a tocar. */
static void conn_release(conn_t *c, bool abort)
{
    struct tcp_pcb *pcb = c->pcb;
    tcp_arg(pcb, 0);
    tcp_recv(pcb, 0);
    tcp_err(pcb, 0);
    if (abort || tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
    }
    conn_free(c);
}

/* Bytes de anillo que hacen falta para entregar entera la cadena `p`. */
static uint32_t ring_bytes_for(const struct pbuf *p)
{
    uint32_t need = 0;
    for (const struct pbuf *q = p; q; q = q->next) {
        uint32_t records = (q->len + SOT_STREAM_CHUNK - 1) / SOT_STREAM_CHUNK;
        need += q->len + records * (4 + (uint32_t)sizeof(sot_stream_hdr_t));
    }
    return need;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    conn_t *c = (conn_t *)arg;
    if (!p) {                                   /* el par cerró */
        if (c->state == CONN_OPEN) {
            to_gate(SOT_STREAM_CLOSE, c, 0, 0);
        }
        conn_release(c, false);
        return ERR_OK;
    }
    if (c->state == CONN_DRAINING) {            /* el gate ya la cerró: lo que llegue se descarta */
        tcp_recved(pcb, p->tot_len);
        pbuf_free(p);
        return ERR_OK;
    }
    /* Todo o nada: si no entra entero, lwIP lo retiene y lo vuelve a entregar. */
    if (ring_bytes_for(p) > sot_ring_space(&gate.tx)) return ERR_MEM;
    for (struct pbuf *q = p; q; q = q->next) {
        const uint8_t *d = (const uint8_t *)q->payload;
        for (uint32_t off = 0; off < q->len; off += SOT_STREAM_CHUNK) {
            uint32_t n = q->len - off;
            if (n > SOT_STREAM_CHUNK) {
                n = SOT_STREAM_CHUNK;
            }
            to_gate(SOT_STREAM_DATA, c, d + off, n);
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
    if (c->state == CONN_OPEN) {
        to_gate(SOT_STREAM_CLOSE, c, 0, 0);
    }
    conn_free(c);                               /* lwIP ya liberó el bloque */
}

/* Cupo lleno: se cuenta y se avisa por el serie de depuración, sin inundarlo
 * (la primera vez y después cada 64). */
static void count_refusal(int index)
{
    refused[index]++;
    if (refused[index] % 64 == 1) {
        sddf_dprintf("net_stack: cupo de :%u lleno, conexion abortada (%lu hasta ahora)\n",
                     service_ports[index], refused[index]);
    }
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    if (err != ERR_OK || !pcb) return ERR_VAL;
    int index = port_index(pcb->local_port);
    if (index < 0) return ERR_VAL;              /* lwIP aborta la conexión */
    conn_t *c = conn_alloc(index);
    if (!c) {
        count_refusal(index);
        return ERR_VAL;
    }
    sot_stream_open_t o = { .peer_ip = ip4_addr_get_u32(ip_2_ip4(&pcb->remote_ip)), .peer_port = pcb->remote_port,
                            .local_port = pcb->local_port };
    c->epoch++;                                 /* otra conexión en este lugar */
    if (!to_gate(SOT_STREAM_OPEN, c, &o, sizeof o)) return ERR_VAL;
    c->state = CONN_OPEN;
    c->pcb = pcb;
    tcp_arg(pcb, c);
    tcp_recv(pcb, on_recv);
    tcp_err(pcb, on_err);
    tcp_nagle_disable(pcb);
    return ERR_OK;
}

/* El gate cerró la conexión: se cierra el sentido de salida (lo ya escrito
 * todavía sale) y el lugar queda ocupado hasta que el par cierre o venza. */
static void conn_drain(conn_t *c)
{
    if (tcp_shutdown(c->pcb, 0, 1) != ERR_OK) {
        conn_release(c, true);
        return;
    }
    c->state = CONN_DRAINING;
    c->drain_left = DRAIN_TICKS;
}

/* Una vez por tick de lwIP: las conexiones que drenan y vencieron se abortan. */
static void drain_tick(void)
{
    for (unsigned i = 0; i < L_NET_CONNS; i++) {
        conn_t *c = &conns[i];
        if (c->state != CONN_DRAINING) continue;
        if (c->drain_left > 0) {
            c->drain_left--;
        } else {
            conn_release(c, true);
        }
    }
}

static void from_gate(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&gate.rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_stream_hdr_t)) continue;
        sot_stream_hdr_t h;
        memcpy(&h, rec, sizeof h);
        if (h.conn >= L_NET_CONNS || h.len > (uint32_t)n - sizeof h) continue;
        conn_t *c = &conns[h.conn];
        if (c->state != CONN_OPEN || h.epoch != c->epoch) continue;     /* ya no existe, o es de la anterior en ese lugar */
        if (h.type == SOT_STREAM_DATA) {
            if (tcp_write(c->pcb, rec + sizeof h, (u16_t)h.len, TCP_WRITE_FLAG_COPY) == ERR_OK) {
                tcp_output(c->pcb);
            } else {
                sddf_dprintf("net_stack: tcp_write falló, respuesta descartada (conn %u)\n", h.conn);
            }
        } else if (h.type == SOT_STREAM_CLOSE) {
            conn_drain(c);
        }
    }
}

static void netif_up(char *ip)
{
    sddf_dprintf("net_stack: interfaz arriba, %s\n", ip);
}

/* Abre un puerto de servicio. Su cola de conexiones a medio abrir es de L_SLOT_CONNS. */
static void listen_on(uint16_t port)
{
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V4);
    err_t e = l ? tcp_bind(l, IP_ANY_TYPE, port) : ERR_MEM;
    if (e == ERR_OK) {
        l = tcp_listen_with_backlog_and_err(l, L_SLOT_CONNS, &e);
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
        drain_tick();
        sddf_timer_set_timeout(timer_config.driver_id, LWIP_TICK_MS * NS_IN_MS);
    } else if (ch == L_NETSTACK_CH_GATE) {
        from_gate();
    }
    if (gate_dirty) { gate_dirty = false; microkit_notify(L_NETSTACK_CH_GATE); }
    sddf_lwip_maybe_notify();
}
