/* SPDX-License-Identifier: MIT
 * split_tcp · ver split_tcp.h.
 */
#include <string.h>
#include <sot/ring.h>
#include <sot/stream.h>
#include "lwip/tcp.h"
#include "lwip/pbuf.h"
#include "layout.h"
#include "capsule.h"
#include "gate_slot1_pk.h"      /* clave pública del enlace gate -> slot 1; este PD no tiene ninguna privada */
#include "modbus_tcp_request.h"
#include "vm_layout.h"
#include "split_tcp.h"

/* Mensajes verificados que esperan a que TCP los acepte. El gate admite hasta
 * 8 pedidos pendientes de respuesta por conexión (PEND_MAX en gate.c). */
#define OUTBOX_BYTES (8u * MC_CAPSULE_MAX_PAYLOAD)

typedef enum { BRIDGE_FREE, BRIDGE_CONNECTING, BRIDGE_UP } bridge_state_t;

typedef struct bridge_conn {
    bridge_state_t state;
    uint32_t epoch;             /* la que le puso el gate al abrirla; se le repite en cada registro (sot/stream.h) */
    struct tcp_pcb *pcb;
    uint8_t outbox[OUTBOX_BYTES];
    uint32_t outbox_len;
} bridge_conn_t;

static bridge_conn_t conns[SOT_STREAM_MAX_CONNS];
static sot_duplex_t gate;       /* rx: cápsulas del gate; tx: bytes del invitado */
static mc_capsule_ctx_t capsule_rx;
static bool gate_dirty;
static split_tcp_stats_t stats;

/* ------------------------------------------------------------------ */
/* Hacia mercury_gate                                                  */
/* ------------------------------------------------------------------ */

static bool to_gate(uint8_t type, const bridge_conn_t *c, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t header = { .type = type, .conn = (uint16_t)(c - conns), .len = len, .epoch = c->epoch };
    memcpy(rec, &header, sizeof header);
    if (len) {
        memcpy(rec + sizeof header, data, len);
    }
    if (!sot_ring_put_rec(&gate.tx, rec, (uint32_t)sizeof header + len)) return false;
    gate_dirty = true;
    return true;
}

/* Espacio que ocupa en el anillo reenviar `bytes` partidos en registros. */
static uint32_t ring_bytes_for(uint32_t bytes)
{
    uint32_t records = (bytes + SOT_STREAM_CHUNK - 1) / SOT_STREAM_CHUNK;
    return bytes + records * (4u + (uint32_t)sizeof(sot_stream_hdr_t));
}

/* ------------------------------------------------------------------ */
/* Conexión local hacia el invitado                                    */
/* ------------------------------------------------------------------ */

/* Desengancha el pcb de la conexión: lwIP ya no llamará a este módulo por él. */
static void pcb_detach(struct tcp_pcb *pcb)
{
    tcp_arg(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_sent(pcb, NULL);
    tcp_err(pcb, NULL);
}

/* Libera la entrada. Con `abort`, el invitado recibe RST en vez de FIN.
 * Devuelve true si el pcb se abortó (dentro de una llamada de lwIP eso obliga
 * a devolverle ERR_ABRT). */
static bool conn_release(bridge_conn_t *c, bool abort)
{
    struct tcp_pcb *pcb = c->pcb;
    c->pcb = NULL;
    c->state = BRIDGE_FREE;
    c->outbox_len = 0;
    if (!pcb) return false;
    pcb_detach(pcb);
    if (!abort && tcp_close(pcb) == ERR_OK) return false;
    tcp_abort(pcb);
    return true;
}

/* Escribe en la conexión lo que TCP acepte de lo ya verificado. */
static void outbox_flush(bridge_conn_t *c)
{
    if (c->state != BRIDGE_UP || c->outbox_len == 0) return;
    uint32_t n = tcp_sndbuf(c->pcb);
    if (n > c->outbox_len) {
        n = c->outbox_len;
    }
    if (n == 0 || tcp_write(c->pcb, c->outbox, (u16_t)n, TCP_WRITE_FLAG_COPY) != ERR_OK) return;
    memmove(c->outbox, c->outbox + n, c->outbox_len - n);
    c->outbox_len -= n;
    stats.bytes_to_guest += n;
    tcp_output(c->pcb);
}

static err_t on_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)pcb;
    (void)err;
    bridge_conn_t *c = arg;
    c->state = BRIDGE_UP;
    stats.tcp_established++;
    outbox_flush(c);
    return ERR_OK;
}

static err_t on_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)pcb;
    (void)len;
    outbox_flush(arg);
    return ERR_OK;
}

/* Bytes del invitado: van crudos al gate, que decide si son una respuesta
 * válida. Todo o nada: si no entran en el anillo, lwIP los retiene. */
static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    (void)err;
    bridge_conn_t *c = arg;
    if (!p) {                                   /* el invitado cerró */
        to_gate(SOT_STREAM_CLOSE, c, NULL, 0);
        return conn_release(c, false) ? ERR_ABRT : ERR_OK;
    }
    if (ring_bytes_for(p->tot_len) > sot_ring_space(&gate.tx)) return ERR_MEM;
    for (struct pbuf *q = p; q; q = q->next) {
        const uint8_t *data = q->payload;
        for (uint32_t off = 0; off < q->len; off += SOT_STREAM_CHUNK) {
            uint32_t n = q->len - off;
            if (n > SOT_STREAM_CHUNK) {
                n = SOT_STREAM_CHUNK;
            }
            to_gate(SOT_STREAM_DATA, c, data + off, n);
        }
    }
    stats.bytes_from_guest += p->tot_len;
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

/* lwIP ya liberó el pcb: conexión rechazada, reseteada o vencida. */
static void on_error(void *arg, err_t err)
{
    (void)err;
    bridge_conn_t *c = arg;
    if (!c) return;
    c->pcb = NULL;
    conn_release(c, false);
    stats.tcp_failed++;
    to_gate(SOT_STREAM_CLOSE, c, NULL, 0);
}

/* ------------------------------------------------------------------ */
/* Registros que llegan de mercury_gate                                */
/* ------------------------------------------------------------------ */

static void refuse(const bridge_conn_t *c)
{
    to_gate(SOT_STREAM_CLOSE, c, NULL, 0);
}

static void on_open(bridge_conn_t *c, uint32_t epoch, bool guest_running)
{
    if (c->state != BRIDGE_FREE) {
        conn_release(c, true);                  /* el gate reusó el índice: la anterior ya no existe */
    }
    c->epoch = epoch;
    if (!guest_running) {
        stats.refused_not_running++;
        refuse(c);
        return;
    }
    ip_addr_t guest;
    ip4_addr_set_u32(ip_2_ip4(&guest), lwip_htonl(VM_TUNNEL_GUEST_IP));
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    if (!pcb) {
        stats.tcp_failed++;
        refuse(c);
        return;
    }
    c->pcb = pcb;
    c->state = BRIDGE_CONNECTING;
    c->outbox_len = 0;
    tcp_arg(pcb, c);
    tcp_recv(pcb, on_recv);
    tcp_sent(pcb, on_sent);
    tcp_err(pcb, on_error);
    tcp_nagle_disable(pcb);
    stats.tcp_opened++;
    if (tcp_connect(pcb, &guest, VM_TUNNEL_PORT, on_connected) != ERR_OK) {
        conn_release(c, true);
        stats.tcp_failed++;
        refuse(c);
    }
}

/* Una cápsula para `c`: solo si verifica, su contenido queda en camino al
 * invitado. La que no verifica se descarta y se cuenta.
 *
 * Se verifica SIEMPRE, exista o no todavía su conexión (`current`): la
 * secuencia de las cápsulas es del enlace, no de la conexión. Si una cápsula
 * que llega tarde (el invitado ya cerró, o el slot estaba detenido) se
 * descartara sin abrirla, este extremo quedaría un número atrás del gate y
 * rechazaría todas las siguientes. */
static void on_capsule(bridge_conn_t *c, bool current, const uint8_t *capsule, uint32_t len)
{
    const uint8_t *payload;
    size_t payload_len;
    int rc = mc_capsule_open(&capsule_rx, capsule, len, &payload, &payload_len);
    if (rc != MC_CAP_OK) {
        stats.capsules_bad++;
        stats.last_capsule_error = rc;
        return;
    }
    if (!current) {
        stats.capsules_orphan++;
        return;
    }
    if (payload_len > OUTBOX_BYTES - c->outbox_len) {
        stats.overflowed++;
        refuse(c);
        conn_release(c, true);
        return;
    }
    stats.capsules_ok++;
    memcpy(c->outbox + c->outbox_len, payload, payload_len);
    c->outbox_len += (uint32_t)payload_len;
    outbox_flush(c);
}

void split_tcp_from_gate(bool guest_running)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&gate.rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_stream_hdr_t)) continue;
        sot_stream_hdr_t header;
        memcpy(&header, rec, sizeof header);
        if (header.conn >= SOT_STREAM_MAX_CONNS || header.len > (uint32_t)n - sizeof header) continue;
        bridge_conn_t *c = &conns[header.conn];
        bool current = c->state != BRIDGE_FREE && header.epoch == c->epoch;
        if (header.type == SOT_STREAM_OPEN) {
            on_open(c, header.epoch, guest_running);
        } else if (header.type == SOT_STREAM_DATA) {
            on_capsule(c, current, rec + sizeof header, header.len);
        } else if (header.type == SOT_STREAM_CLOSE && current) {
            conn_release(c, false);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Interfaz del módulo                                                 */
/* ------------------------------------------------------------------ */

void split_tcp_init(void *gate_base)
{
    sot_duplex_open(&gate, gate_base, L_STREAM_RING, 1);
    mc_node_id("sotos/slot/1", capsule_rx.self_id);
    mc_node_id("sotos/pd/mercury_gate", capsule_rx.peer_id);
    memcpy(capsule_rx.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32);
    capsule_rx.link_public = MC_LINK_PUBLIC;
}

void split_tcp_abort_all(void)
{
    for (unsigned i = 0; i < SOT_STREAM_MAX_CONNS; i++) {
        if (conns[i].state == BRIDGE_FREE) continue;
        to_gate(SOT_STREAM_CLOSE, &conns[i], NULL, 0);
        conn_release(&conns[i], true);
    }
}

bool split_tcp_take_gate_dirty(void)
{
    bool dirty = gate_dirty;
    gate_dirty = false;
    return dirty;
}

uint32_t split_tcp_active(void)
{
    uint32_t active = 0;
    for (unsigned i = 0; i < SOT_STREAM_MAX_CONNS; i++) {
        if (conns[i].state != BRIDGE_FREE) {
            active++;
        }
    }
    return active;
}

const split_tcp_stats_t *split_tcp_stats(void)
{
    return &stats;
}
