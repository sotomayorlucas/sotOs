/* SPDX-License-Identifier: MIT
 * web_lane · ver web_lane.h. */
#include <microkit.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/stream.h>
#include "lwip/ip.h"
#include "lwip/tcp.h"
#include "layout.h"
#include "web_lane.h"

#define WEB_QUIET_TICKS 100u    /* ticks de lwIP (100 ms) sin movimiento: la conexión se aborta */
#define WEB_UNSENT_MAX 4096u    /* bytes escritos y todavía sin confirmar, por conexión: el resto espera en el anillo */

typedef struct wconn {
    struct tcp_pcb *pcb;        /* NULL: el lugar está libre */
    uint32_t epoch;             /* cuántas se abrieron en este lugar (sot/stream.h) */
    uint32_t quiet;             /* ticks desde el último byte que entró o salió */
} wconn_t;

/* Lo pone el SDF. 0: este sistema no tiene sotWeb (el mínimo de la nanoVM), y el puerto no se abre. */
uintptr_t web_vaddr;

static wconn_t conns[L_WEB_CONNS];
static sot_duplex_t web;        /* tx: hacia sot_web; rx: desde sot_web */
static bool dirty, up;
static bool more;               /* TCP confirmó bytes: hay que volver a mirar el anillo, fuera del aviso de lwIP */
static uint64_t refused, expired;

static bool to_web(uint8_t type, const wconn_t *c, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = (uint16_t)(c - conns), .len = len, .epoch = c->epoch };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&web.tx, rec, (uint32_t)sizeof h + len)) return false;
    dirty = true;
    return true;
}

/* Suelta el bloque de lwIP y libera el lugar. `tell`: sot_web todavía cree que está abierta.
 * Devuelve true si la conexión se ABORTÓ (a pedido, o porque no se la pudo cerrar bien): quien llame
 * desde un aviso de lwIP sobre ese mismo bloque tiene que devolverle ERR_ABRT, porque ya no existe. */
static bool drop(wconn_t *c, bool abort, bool tell)
{
    struct tcp_pcb *pcb = c->pcb;
    if (tell) to_web(SOT_STREAM_CLOSE, c, 0, 0);
    c->pcb = NULL;
    if (!pcb) return false;
    tcp_arg(pcb, 0);
    tcp_recv(pcb, 0);
    tcp_sent(pcb, 0);
    tcp_err(pcb, 0);
    if (abort || tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
        return true;
    }
    return false;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    wconn_t *c = (wconn_t *)arg;
    (void)err;
    if (!p) {                                   /* el par cerró */
        return drop(c, false, true) ? ERR_ABRT : ERR_OK;
    }
    /* Todo o nada: si no entra entero en el anillo, lwIP lo retiene y lo vuelve a entregar. */
    uint32_t need = 0;
    for (struct pbuf *q = p; q; q = q->next) {
        need += q->len + ((q->len + SOT_STREAM_CHUNK - 1) / SOT_STREAM_CHUNK) * (4 + (uint32_t)sizeof(sot_stream_hdr_t));
    }
    if (need > sot_ring_space(&web.tx)) return ERR_MEM;
    for (struct pbuf *q = p; q; q = q->next) {
        const uint8_t *d = (const uint8_t *)q->payload;
        for (uint32_t off = 0; off < q->len; off += SOT_STREAM_CHUNK) {
            uint32_t n = q->len - off > SOT_STREAM_CHUNK ? SOT_STREAM_CHUNK : q->len - off;
            to_web(SOT_STREAM_DATA, c, d + off, n);
        }
    }
    c->quiet = 0;
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static void on_err(void *arg, err_t err)
{
    wconn_t *c = (wconn_t *)arg;
    (void)err;
    if (!c || !c->pcb) return;
    c->pcb = NULL;                              /* lwIP ya liberó el bloque */
    to_web(SOT_STREAM_CLOSE, c, 0, 0);
}

/* TCP confirmó bytes: hay lugar para seguir sacando registros del anillo. No se hace acá: sacar un
 * registro puede cerrar esta misma conexión, y eso no se hace desde adentro de su aviso. Se anota, y
 * web_lane_flush lo hace cuando lwIP ya terminó. */
static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    wconn_t *c = (wconn_t *)arg;
    (void)pcb;
    (void)len;
    c->quiet = 0;
    more = true;
    return ERR_OK;
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || !pcb) return ERR_VAL;
    wconn_t *c = NULL;
    for (unsigned i = 0; i < L_WEB_CONNS && !c; i++) {
        if (!conns[i].pcb) c = &conns[i];
    }
    if (!c) {
        if (refused++ % 64 == 0) {
            sddf_dprintf("net_stack: cupo de :%u (sotWeb) lleno, conexion abortada (%lu hasta ahora)\n", L_WEB_PORT, refused);
        }
        return ERR_VAL;                         /* lwIP aborta la conexión */
    }
    sot_stream_open_t o = { .peer_ip = ip4_addr_get_u32(ip_2_ip4(&pcb->remote_ip)), .peer_port = pcb->remote_port,
                            .local_port = pcb->local_port };
    c->epoch++;
    if (!to_web(SOT_STREAM_OPEN, c, &o, sizeof o)) return ERR_VAL;
    c->pcb = pcb;
    c->quiet = 0;
    tcp_arg(pcb, c);
    tcp_recv(pcb, on_recv);
    tcp_sent(pcb, on_sent);
    tcp_err(pcb, on_err);
    tcp_nagle_disable(pcb);
    return ERR_OK;
}

void web_lane_from_peer(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    if (!up) return;
    for (;;) {
        uint32_t len;
        sot_stream_hdr_t h;
        if (sot_ring_used(&web.rx) > web.rx.cap || sot_ring_peek(&web.rx, 0, &len, 4) != 4) break;
        if (len < sizeof h || len > sizeof rec) {       /* no es un registro de este contrato: se saca como venga */
            if (sot_ring_get_rec(&web.rx, rec, sizeof rec) == 0) break;
            continue;
        }
        if (sot_ring_peek(&web.rx, 4, rec, len) != len) break;      /* todavía incompleto */
        memcpy(&h, rec, sizeof h);
        wconn_t *c = h.conn < L_WEB_CONNS ? &conns[h.conn] : NULL;
        bool mine = c && c->pcb && h.epoch == c->epoch && h.len <= len - sizeof h;
        if (mine && h.type == SOT_STREAM_DATA && h.len) {
            /* Solo se saca del anillo lo que TCP acepta. Lo que no entra espera: on_sent vuelve acá. */
            uint32_t unsent = TCP_SND_BUF - tcp_sndbuf(c->pcb);
            if (unsent + h.len > WEB_UNSENT_MAX || tcp_write(c->pcb, rec + sizeof h, (u16_t)h.len, TCP_WRITE_FLAG_COPY) != ERR_OK) break;
            tcp_output(c->pcb);
        } else if (mine && h.type == SOT_STREAM_CLOSE) {
            drop(c, false, false);              /* lo ya escrito sale antes del FIN */
        }
        sot_ring_skip(&web.rx, 4 + len);        /* de una conexión que ya no existe: se descarta */
        dirty = true;                           /* sot_web puede seguir escribiendo */
    }
}

void web_lane_tick(void)
{
    if (!up) return;
    for (unsigned i = 0; i < L_WEB_CONNS; i++) {
        wconn_t *c = &conns[i];
        if (c->pcb && ++c->quiet > WEB_QUIET_TICKS) {
            expired++;
            drop(c, true, true);
        }
    }
    web_lane_from_peer();       /* si la que trababa el anillo venció, las demás siguen */
}

void web_lane_flush(void)
{
    if (more) {
        more = false;
        web_lane_from_peer();
    }
    if (dirty) {
        dirty = false;
        microkit_notify(L_NETSTACK_CH_WEB);
    }
}

void web_lane_init(void)
{
    ip_addr_t ip;
    err_t e;
    if (!web_vaddr) return;
    sot_duplex_open(&web, (void *)web_vaddr, L_STREAM_RING, 0);
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V4);
    ipaddr_aton(L_NET_IP, &ip);
    e = l ? tcp_bind(l, &ip, L_WEB_PORT) : ERR_MEM;     /* solo en la dirección de producción: un señuelo no lo muestra */
    if (e == ERR_OK) {
        l = tcp_listen_with_backlog_and_err(l, L_WEB_CONNS, &e);
    }
    if (e != ERR_OK || !l) {
        sddf_dprintf("net_stack: no se pudo escuchar en %s:%d (sotWeb, err %d)\n", L_NET_IP, L_WEB_PORT, e);
        return;
    }
    tcp_accept(l, on_accept);
    up = true;
    sddf_dprintf("net_stack: escuchando en %s:%d (sotWeb, gestion)\n", L_NET_IP, L_WEB_PORT);
}
