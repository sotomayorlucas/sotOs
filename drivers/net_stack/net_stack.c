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
#include "persona.h"
#include "web_lane.h"
#include <sot/ring.h>
#include <sot/stream.h>
#include "lwip/tcp.h"
#include "lwip/prot/tcp.h"
#include "lwip/pbuf.h"
#include "lwip/netif.h"
#include "lwip/etharp.h"
#include "lwip/prot/ethernet.h"
#include "lwip/prot/ip4.h"
#include "lwip/inet_chksum.h"
#include "netif/ethernet.h"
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
    /* Solo en un slot señuelo (persona.h): una respuesta retenida hasta su hora. */
    const persona_t *who;       /* NULL en un slot de producción */
    uint16_t held_len;
    uint64_t release_ns;
    uint8_t held[SOT_STREAM_CHUNK];
} conn_t;

static const uint16_t service_ports[L_SLOT_COUNT] = L_SLOT_PORTS;
static const uint8_t service_personas[L_SLOT_COUNT] = L_SLOT_PERSONAS;
static const char *const service_ips[L_SLOT_COUNT] = L_SLOT_IPS;
static unsigned held;                       /* respuestas retenidas en este momento, entre todas las conexiones */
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
    c->who = NULL;
    held -= c->held_len ? 1u : 0u;
    c->held_len = 0;
}

/* ------------------------------------------------------------------ */
/* Slots señuelo: huella de red y demora de las respuestas (persona.h) */
/* ------------------------------------------------------------------ */

/* Lo que hace falta saber de una conexión señuelo en cada segmento: qué perfil tiene y qué
 * ofreció el par en su SYN (lwIP se compila acá sin escala de ventanas ni SACK, y no lo anota). Va en el lugar
 * que lwIP le reserva a quien lo use en cada bloque de conexión (ext_args), que nace en cero:
 * en un bloque de un slot de producción queda en cero, y los ganchos de abajo no hacen nada. */
#define TAG_PEER 0xffu              /* lo que ofreció el par (PERSONA_PEER_*) */
#define TAG_PERSONA_SHIFT 8         /* y de ahí para arriba, el L_PERSONA_* */
static u8_t persona_slot;           /* el id de ese lugar */
static uint8_t syn_peer;            /* lo que ofreció el SYN que lwIP está atendiendo */

static const persona_t *persona_of(const struct tcp_pcb *pcb, unsigned *peer)
{
    if (!pcb || pcb->state == LISTEN) return NULL;
    uintptr_t tag = (uintptr_t)tcp_ext_arg_get(pcb, persona_slot);
    *peer = (unsigned)(tag & TAG_PEER);
    return tag ? persona_by_id((unsigned)(tag >> TAG_PERSONA_SHIFT)) : NULL;
}

/* lwIP recibió un segmento para un bloque suyo, ya comprobó su suma y pasó sus campos al orden
 * de la máquina. Si es un SYN a un puerto que escucha, se mira qué opciones trae: si el puerto es
 * señuelo, on_decoy_syn las anota enseguida. Si es de una conexión señuelo que acordó escalar
 * ventanas, se desescala la del par: lwIP, compilado sin escala, la leería tal cual. */
signed char net_persona_in(struct tcp_pcb *pcb, struct tcp_hdr *hdr, unsigned short optlen, unsigned short opt1len, unsigned char *opt2,
                           struct pbuf *p)
{
    (void)optlen;
    (void)opt2;
    (void)p;
    if (pcb->state == LISTEN) {
        if (tcp_ext_arg_get(pcb, persona_slot)) {               /* un puerto señuelo: listen_on */
            syn_peer = (uint8_t)persona_peer_offers((const uint8_t *)hdr + TCP_HLEN, opt1len);
        }
        return ERR_OK;
    }
    unsigned peer;
    const persona_t *who = persona_of(pcb, &peer);
    if (who && !(TCPH_FLAGS(hdr) & TCP_SYN)) {
        hdr->wnd = persona_peer_window(who, peer, hdr->wnd);
    }
    return ERR_OK;
}

/* Una conexión nueva a un puerto señuelo, antes de que lwIP le conteste el SYN: se anota qué
 * perfil es y qué ofreció el par. Solo los puertos señuelo tienen esto registrado, y su perfil
 * anotado en el bloque que escucha (listen_on). El TTL no se pone acá: lo pone shaped_output a
 * todo lo que sale con la dirección de un señuelo, sea de una conexión o no. */
static err_t on_decoy_syn(u8_t id, struct tcp_pcb_listen *lpcb, struct tcp_pcb *npcb)
{
    uintptr_t persona = (uintptr_t)tcp_ext_arg_get((const struct tcp_pcb *)lpcb, id) >> TAG_PERSONA_SHIFT;
    const persona_t *who = persona_by_id((unsigned)persona);
    if (!who) return ERR_OK;
    tcp_ext_arg_set(npcb, id, (void *)((persona << TAG_PERSONA_SHIFT) | syn_peer));
    return ERR_OK;
}
static const struct tcp_ext_arg_callbacks decoy_callbacks = { .passive_open = on_decoy_syn };

/* Cuántos bytes de opciones lleva un segmento. lwIP solo le pone opciones (el MSS, 4 bytes) a
 * un SYN: a ese se le suman las del perfil. */
unsigned char net_persona_optlen(const struct tcp_pcb *pcb, unsigned char internal_len)
{
    unsigned peer;
    const persona_t *who = persona_of(pcb, &peer);
    if (!who || internal_len != 4) return internal_len;         /* producción: lwIP, tal cual */
    return (unsigned char)(internal_len + persona_syn_extra(who, peer));
}

/* lwIP terminó de armar un segmento y todavía no calculó su suma: acá toma la forma del perfil. */
unsigned int *net_persona_shape(struct pbuf *p, struct tcp_hdr *hdr, const struct tcp_pcb *pcb, unsigned int *opts)
{
    (void)p;
    unsigned peer;
    const persona_t *who = persona_of(pcb, &peer);
    if (!who) return opts;
    unsigned done = (unsigned)((const uint8_t *)opts - (const uint8_t *)hdr) - TCP_HLEN;
    return (unsigned int *)((uint8_t *)opts + persona_shape(who, peer, (uint8_t *)hdr, done));
}

static void send_now(conn_t *c, const uint8_t *data, uint32_t len)
{
    if (tcp_write(c->pcb, data, (u16_t)len, TCP_WRITE_FLAG_COPY) == ERR_OK) {
        tcp_output(c->pcb);
    } else {
        sddf_dprintf("net_stack: tcp_write falló, respuesta descartada (conn %u)\n", (unsigned)(c - conns));
    }
}

static void release(conn_t *c)
{
    if (!c->held_len) return;
    send_now(c, c->held, c->held_len);
    c->held_len = 0;
    held--;
}

/* El tick de lwIP por hora absoluta. 0: el modo de siempre (ver on_timer). */
static uint64_t tick_due_ns;
static uint64_t rearm_from_ns;      /* hay que volver a pedir el temporizador; la hora de cuando se supo */

/* Retiene una respuesta de un slot señuelo hasta su hora. Una por conexión: si llega otra antes,
 * la anterior sale ya, para no cambiar el orden. No frena a nadie: net_stack sigue atendiendo. */
static void hold(conn_t *c, const uint8_t *data, uint32_t len)
{
    uint32_t delay = persona_delay_ms(c->who, data, len);
    release(c);
    if (delay == 0 || len > sizeof c->held) {
        send_now(c, data, len);
        return;
    }
    uint64_t now = sddf_timer_time_now(timer_config.driver_id);
    memcpy(c->held, data, len);
    c->held_len = (uint16_t)len;
    c->release_ns = now + (uint64_t)delay * NS_IN_MS;
    held++;
    if (!tick_due_ns) {
        tick_due_ns = now + LWIP_TICK_MS * NS_IN_MS;
    }
    rearm_from_ns = now;
}

static void release_due(uint64_t now)
{
    for (unsigned i = 0; held && i < L_NET_CONNS; i++) {
        if (conns[i].held_len && conns[i].release_ns <= now) {
            release(&conns[i]);
        }
    }
}

/* Pide el temporizador para lo que venza primero: una respuesta retenida o el tick de lwIP.
 * Pedirlo reemplaza al pedido anterior. */
static void rearm(uint64_t now)
{
    uint64_t next = tick_due_ns;
    for (unsigned i = 0; held && i < L_NET_CONNS; i++) {
        if (conns[i].held_len && conns[i].release_ns < next) {
            next = conns[i].release_ns;
        }
    }
    sddf_timer_set_timeout(timer_config.driver_id, next > now ? next - now : NS_IN_MS / 4);
}

static void drain_tick(void);

/* El temporizador. Sin respuestas retenidas es lo de siempre: un tick de lwIP cada LWIP_TICK_MS,
 * sin mirar la hora. Solo desde que hay alguna retenida (slots señuelo) y hasta el tick
 * siguiente se mira el reloj: el temporizador se acorta hasta la que venza primero, y el tick de
 * lwIP se lleva por hora absoluta para no perderlo (como mucho se atrasa una vez, menos de un
 * tick). */
static void on_timer(void)
{
    if (tick_due_ns) {
        uint64_t now = sddf_timer_time_now(timer_config.driver_id);
        release_due(now);
        if (now < tick_due_ns) {
            rearm(now);
            return;
        }
        tick_due_ns = held ? now + LWIP_TICK_MS * NS_IN_MS : 0;
        rearm_from_ns = held ? now : 0;
    }
    sddf_lwip_process_timeout();
    drain_tick();
    web_lane_tick();
    if (!tick_due_ns) {
        sddf_timer_set_timeout(timer_config.driver_id, LWIP_TICK_MS * NS_IN_MS);
    }
}

/* Suelta el bloque de lwIP de una conexión cuyo par ya cerró (o que hay que
 * tirar) y libera su lugar. Después de esto `pcb` no se vuelve a tocar.
 * Devuelve true si la conexión se ABORTÓ (a pedido, o porque no se pudo cerrar bien): quien llame
 * desde un aviso de lwIP sobre ese bloque le tiene que devolver ERR_ABRT, porque ya no existe. */
static bool conn_release(conn_t *c, bool abort)
{
    struct tcp_pcb *pcb = c->pcb;
    bool aborted = false;
    tcp_arg(pcb, 0);
    tcp_recv(pcb, 0);
    tcp_err(pcb, 0);
    if (abort || tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
        aborted = true;
    }
    conn_free(c);
    return aborted;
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
        return conn_release(c, false) ? ERR_ABRT : ERR_OK;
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
    c->who = persona_by_id(service_personas[index]);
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
        if (h.type == SOT_STREAM_DATA && c->who) {
            hold(c, rec + sizeof h, h.len);             /* slot señuelo: sale a su hora */
        } else if (h.type == SOT_STREAM_DATA) {
            send_now(c, rec + sizeof h, h.len);         /* producción: sale ya */
        } else if (h.type == SOT_STREAM_CLOSE) {
            release(c);                                 /* lo retenido sale antes de cerrar */
            conn_drain(c);
        }
    }
}

static void netif_up(char *ip)
{
    sddf_dprintf("net_stack: interfaz arriba, %s\n", ip);
}

/* Abre un puerto de servicio. Su cola de conexiones a medio abrir es de L_SLOT_CONNS. */
/* ------------------------------------------------------------------ */
/* Un host por slot señuelo (v1.3)                                     */
/* ------------------------------------------------------------------ */

/* Cada slot señuelo tiene su dirección IP (L_SLOT_IPS), y para lwIP una interfaz propia sobre la
 * misma placa. Con eso un señuelo es, desde la red, otro host: contesta ARP por su dirección,
 * atiende solo su puerto, y todo lo que sale con su dirección lleva el TTL de su perfil, también
 * lo que lwIP contesta sin conexión (el RST de un puerto cerrado, la respuesta a un ping).
 *
 * Lo que comparten con los demás es la placa: la misma dirección MAC. Está en ARCHITECTURE.md,
 * sección 6. Los slots de producción no tienen nada de esto: siguen en la interfaz de siempre. */
static struct netif decoy_if[L_SLOT_COUNT];         /* solo las de los slots señuelo están en uso */
static const persona_t *decoy_who[L_SLOT_COUNT];    /* NULL: ese slot es de producción */
static netif_input_fn plain_input;                  /* la entrada de la interfaz de siempre */
static netif_linkoutput_fn plain_output;            /* y su salida: la placa */

/* Por dónde sale un paquete: por la interfaz que tiene su dirección de origen. */
struct netif *net_route_by_source(const struct ip4_addr *src, const struct ip4_addr *dest)
{
    (void)dest;
    for (unsigned i = 0; src && i < L_SLOT_COUNT; i++) {
        if (decoy_who[i] && ip4_addr_eq(src, netif_ip4_addr(&decoy_if[i]))) return &decoy_if[i];
    }
    return netif_default;
}

/* Lo último antes de la placa. A un paquete IP que sale con la dirección de un señuelo y con el
 * TTL de la pila (lo que lwIP arma sin conexión) se le pone el TTL del perfil. */
static err_t shaped_output(struct netif *netif, struct pbuf *p)
{
    (void)netif;
    struct eth_hdr *eth = (struct eth_hdr *)p->payload;
    if (p->len >= SIZEOF_ETH_HDR + IP_HLEN && eth->type == PP_HTONS(ETHTYPE_IP)) {
        struct ip_hdr *ip = (struct ip_hdr *)((uint8_t *)p->payload + SIZEOF_ETH_HDR);
        for (unsigned i = 0; i < L_SLOT_COUNT; i++) {
            if (decoy_who[i] && IPH_TTL(ip) == IP_DEFAULT_TTL && ip4_addr_eq(&ip->src, netif_ip4_addr(&decoy_if[i]))) {
                IPH_TTL_SET(ip, decoy_who[i]->ttl);
                IPH_CHKSUM_SET(ip, 0);
                IPH_CHKSUM_SET(ip, inet_chksum(ip, IPH_HL_BYTES(ip)));
            }
        }
    }
    return plain_output(netif_default, p);
}

/* Lo primero después de la placa. Un pedido ARP por la dirección de un señuelo lo contesta su
 * interfaz. Lo demás sigue por la de siempre: lwIP acepta un paquete IP si alguna interfaz tiene
 * esa dirección de destino. */
static err_t host_input(struct pbuf *p, struct netif *inp)
{
    struct eth_hdr *eth = (struct eth_hdr *)p->payload;
    if (p->len >= SIZEOF_ETH_HDR + SIZEOF_ETHARP_HDR && eth->type == PP_HTONS(ETHTYPE_ARP)) {
        struct etharp_hdr *arp = (struct etharp_hdr *)((uint8_t *)p->payload + SIZEOF_ETH_HDR);
        ip4_addr_t asked;
        IPADDR_WORDALIGNED_COPY_TO_IP4_ADDR_T(&asked, &arp->dipaddr);
        for (unsigned i = 0; i < L_SLOT_COUNT; i++) {
            if (decoy_who[i] && ip4_addr_eq(&asked, netif_ip4_addr(&decoy_if[i]))) return ethernet_input(p, &decoy_if[i]);
        }
    }
    return plain_input(p, inp);
}

static err_t decoy_if_init(struct netif *n)
{
    memcpy(n->hwaddr, netif_default->hwaddr, netif_default->hwaddr_len);
    n->hwaddr_len = netif_default->hwaddr_len;
    n->mtu = netif_default->mtu;
    n->output = etharp_output;
    n->linkoutput = shaped_output;
    n->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

/* Levanta la interfaz de cada slot señuelo y se pone entre lwIP y la placa. */
static void hosts_up(void)
{
    ip4_addr_t mask, none;
    ip4addr_aton(L_NET_MASK, &mask);
    ip4_addr_set_zero(&none);
    plain_input = netif_default->input;
    plain_output = netif_default->linkoutput;
    netif_default->input = host_input;
    netif_default->linkoutput = shaped_output;
    for (unsigned i = 0; i < L_SLOT_COUNT; i++) {
        const persona_t *who = persona_by_id(service_personas[i]);
        ip4_addr_t ip;
        if (!who) continue;
        ip4addr_aton(service_ips[i], &ip);
        decoy_if[i].name[0] = 'd';
        decoy_if[i].name[1] = (char)('0' + i);
        if (!netif_add(&decoy_if[i], &ip, &mask, &none, NULL, decoy_if_init, ethernet_input)) {
            sddf_dprintf("net_stack: no se pudo levantar la interfaz del slot %u\n", i);
            continue;
        }
        decoy_who[i] = who;
        netif_set_up(&decoy_if[i]);
        sddf_dprintf("net_stack: el slot %u es otro host, %s (senuelo: huella %s)\n", i, service_ips[i], who->name);
    }
}

static void listen_on(unsigned index)
{
    uint16_t port = service_ports[index];
    ip_addr_t ip;
    struct tcp_pcb *l = tcp_new_ip_type(IPADDR_TYPE_V4);
    ipaddr_aton(service_ips[index], &ip);
    err_t e = l ? tcp_bind(l, &ip, port) : ERR_MEM;           /* solo en la dirección de su slot */
    if (e == ERR_OK) {
        l = tcp_listen_with_backlog_and_err(l, L_SLOT_CONNS, &e);
    }
    if (e != ERR_OK || !l) {
        sddf_dprintf("net_stack: no se pudo escuchar en %s:%d (err %d)\n", service_ips[index], port, e);
        return;
    }
    tcp_accept(l, on_accept);
    const persona_t *who = persona_by_id(service_personas[index]);
    if (who) {
        tcp_ext_arg_set_callbacks(l, persona_slot, &decoy_callbacks);
        tcp_ext_arg_set(l, persona_slot, (void *)((uintptr_t)service_personas[index] << TAG_PERSONA_SHIFT));
        sddf_dprintf("net_stack: escuchando en %s:%d (senuelo: huella %s, TTL %u, ventana %u, demora %u a %u ms)\n", service_ips[index], port,
                     who->name, who->ttl, who->syn_window, who->delay_min_ms, who->delay_min_ms + who->delay_span_ms);
    } else {
        sddf_dprintf("net_stack: escuchando en %s:%d\n", service_ips[index], port);
    }
}

void init(void)
{
    sot_duplex_open(&gate, (void *)L_NETSTACK_GATE_VADDR, L_STREAM_RING, 0);
    net_queue_init(&rx_h, net_config.rx.free_queue.vaddr, net_config.rx.active_queue.vaddr, net_config.rx.num_buffers);
    net_queue_init(&tx_h, net_config.tx.free_queue.vaddr, net_config.tx.active_queue.vaddr, net_config.tx.num_buffers);
    net_buffers_init(&tx_h, 0);
    sddf_lwip_init(&lib_sddf_lwip_config, &net_config, &timer_config, rx_h, tx_h, L_NET_IP, NULL, netif_up, NULL, NULL, NULL);
    sddf_timer_set_timeout(timer_config.driver_id, LWIP_TICK_MS * NS_IN_MS);
    persona_slot = tcp_ext_arg_alloc_id();
    hosts_up();

    for (unsigned i = 0; i < L_SLOT_COUNT; i++) {
        listen_on(i);
    }
    web_lane_init();
    sddf_lwip_maybe_notify();
}

void notified(microkit_channel ch)
{
    if (ch == net_config.rx.id) {
        sddf_lwip_process_rx();
    } else if (ch == timer_config.driver_id) {
        on_timer();
    } else if (ch == L_NETSTACK_CH_GATE) {
        from_gate();
    } else if (ch == L_NETSTACK_CH_WEB) {
        web_lane_from_peer();
    }
    if (rearm_from_ns) {
        rearm(rearm_from_ns);
        rearm_from_ns = 0;
    }
    if (gate_dirty) { gate_dirty = false; microkit_notify(L_NETSTACK_CH_GATE); }
    web_lane_flush();
    sddf_lwip_maybe_notify();
}
