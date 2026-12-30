/* SPDX-License-Identifier: MIT
 * mercury_gate · la frontera formal de sotOs.
 *
 * Todo byte que entra a un sotBox desde la red, y todo byte que sale, pasa por
 * este PD. No es una convención: el SDF no le da al slot ningún otro canal ni
 * memoria compartida hacia la red.
 *
 * Qué hace con cada conexión:
 *   entrada  flujo de bytes de net_stack (no confiable)
 *            -> delimitación en mensajes (MBAP)
 *            -> contrato comic `modbus.tcp.request v1` (reconocedor C generado)
 *            -> atenuación semántica vigente
 *            -> cápsula MCP1 hacia el slot
 *   salida   bytes del slot
 *            -> delimitación
 *            -> contrato comic `modbus.tcp.response v1`
 *            -> correlación con el pedido pendiente (tid, unidad, función)
 *            -> net_stack
 * Cada mensaje delimitado, aceptado o no, se copia al tap de Shadow Twin.
 *
 * Slots. El gate gobierna SLOT_MAX slots, descriptos en una tabla estática
 * (`slots[]`). Cada uno tiene, por separado y sin nada en común con los demás:
 *   - su par de anillos de un solo escritor y su canal;
 *   - su enlace de cápsulas: una semilla Ed25519 propia, la identidad del
 *     receptor y un contador de secuencia propio;
 *   - su máscara de atenuación, que el operador cambia por slot;
 *   - el puerto TCP de net_stack que se le enruta (system/include/layout.h).
 * A qué slot va una conexión se decide UNA vez, al abrirla, por el puerto
 * local que informa net_stack, y no cambia. Lo que un slot manda por su anillo
 * solo puede referirse a conexiones suyas: un registro que nombra la conexión
 * de otro slot se descarta y se cuenta. Un slot cuyos anillos el SDF no mapea
 * figura como ausente y sus conexiones se rechazan al abrir.
 *
 * Qué NO hay acá, a propósito (docs/ROADMAP.md, principio 2): estado de sesión
 * por protocolo más allá de la correlación pedido/respuesta que ya existía.
 * El contrato es el mismo para todos los slots; contratos por slot y sesiones
 * son insumo de OPEN_PROBLEMS P-13.
 * TODO(clementina): una tabla de conexiones por slot. Hoy las
 * SOT_STREAM_MAX_CONNS conexiones se reparten entre todos los puertos: quien
 * llena uno desde la red deja sin lugar a los demás.
 *
 * Shadow Twin audita solo los slots marcados `audited` (hoy, el 0: su gemelo
 * es un servidor LucAs con el mismo ELF). De los demás no se copia nada al
 * tap: no hay gemelo que pueda consumirlo.
 *
 * Diferencia con MercuriOS v0.5: allá el reconocedor era comic-vm dentro del
 * kernel, con contratos cargados como contenedores .cvm1. Acá el gate usa el
 * backend C de comic con los contratos fijados en el build (coherente con la
 * topología estática de Microkit) y comic-vm corre en mercury_shadow como
 * segunda implementación independiente.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include <sot/stream.h>
#include <sot/mercury_status.h>
#include <sot/mercury_events.h>
#include <sot/shadow_tap.h>
#include "layout.h"
#include "capsule.h"
/* Semillas de los enlaces gate -> slot: solo este PD las tiene. Cada cabecera
 * define sus arreglos con el nombre del enlace (tools/mkkeys.c). */
#define MC_LINK_NAMED_ONLY
#include "gate_slot0_sk.h"
#include "gate_slot1_sk.h"
#include "modbus_tcp_request.h"
#include "modbus_tcp_response.h"

#define CH_NET 1
#define CH_SHADOW 2
#define CH_SLOT0 3
#define CH_SHELL 4
#define CH_COMPOSITOR 5
#define CH_UI 6
#define CH_SLOT1 7

/* setvar_vaddr en el SDF. Los de un slot quedan en 0 si el SDF no lo tiene. */
uintptr_t net_vaddr, slot0_vaddr, slot1_vaddr, tap_vaddr, ctl_vaddr, status_vaddr, events_vaddr, shadow_events_vaddr;

#define SLOT_MAX L_SLOT_COUNT
#define SLOT_NONE 0xffu
#define ADU_MAX 260u
#define PEND_MAX 8u

/* Un pedido aceptado que todavía espera su respuesta. */
typedef struct pend {
    uint16_t tid;
    uint8_t unit, fc;
} pend_t;

typedef struct gconn {
    bool open;
    uint8_t slot;               /* a qué slot se enrutó al abrirse; no cambia */
    uint8_t rx[ADU_MAX];        /* reensamblado de entrada (red -> slot) */
    uint32_t rxn;
    uint8_t tx[ADU_MAX];        /* reensamblado de salida (slot -> red) */
    uint32_t txn;
    pend_t pend[PEND_MAX];      /* cola de pedidos pendientes */
    uint32_t ph, pn;
} gconn_t;

/* Un slot gobernado. Lo de arriba sale de esta tabla y del build; lo de abajo
 * es su estado, que ningún otro slot comparte. */
typedef struct slot {
    const char *label;          /* como lo nombra el operador */
    const char *kind;
    const char *node_name;      /* identidad del receptor de sus cápsulas */
    microkit_channel ch;
    uint16_t port;              /* puerto TCP de net_stack que se le enruta */
    uintptr_t *ring_vaddr;
    const uint8_t *seed;        /* semilla Ed25519 de SU enlace */
    const uint8_t *public_key;
    bool key_ephemeral;
    bool audited;               /* Shadow Twin tiene un gemelo de este slot */

    bool present;               /* el SDF mapea sus anillos */
    sot_duplex_t io;
    mc_capsule_ctx_t cap_tx;    /* incluye su contador de secuencia */
    uint32_t att;               /* máscara de atenuación vigente */
    bool dirty;
    uint64_t n_conns, n_accept, n_att, n_egress_ok, n_egress_rej;
    uint64_t n_foreign;         /* registros suyos que nombraban una conexión ajena: descartados */
} slot_t;

static slot_t slots[SLOT_MAX] = {
    { .label = "slot0", .kind = "LucAs", .node_name = "sotos/slot/0", .ch = CH_SLOT0, .port = L_SLOT0_PORT,
      .ring_vaddr = &slot0_vaddr, .seed = mc_gate_slot0_seed, .public_key = mc_gate_slot0_public,
      .key_ephemeral = MC_GATE_SLOT0_KEY_IS_EPHEMERAL, .audited = true },
    { .label = "slot1", .kind = "sotHyper", .node_name = "sotos/slot/1", .ch = CH_SLOT1, .port = L_SLOT1_PORT,
      .ring_vaddr = &slot1_vaddr, .seed = mc_gate_slot1_seed, .public_key = mc_gate_slot1_public,
      .key_ephemeral = MC_GATE_SLOT1_KEY_IS_EPHEMERAL, .audited = false },
};

static gconn_t conns[SOT_STREAM_MAX_CONNS];
static sot_duplex_t net, ctl;
static sot_ring_t tap;
static sot_merc_status_t *status;
static sot_mev_log_t *events;
static const sot_mev_log_t *shadow_events;
static bool has_observers;      /* el SDF tiene Shadow Twin y escritorio a quienes avisar */
static uint64_t tap_seq, tap_lost;
static uint32_t profile = SOT_PROFILE_HARDENING;
static uint64_t n_accept, n_reject, n_att, n_decoy, n_conns, n_egress_ok, n_egress_rej;
static uint64_t n_unrouted;     /* conexiones a un puerto sin slot, o a un slot ausente */
static bool dirty_net, dirty_tap, dirty_status;

/* ------------------------------------------------------------------ */
/* Lo que el resto del sistema ve de Mercury: estado, eventos, tap     */
/* ------------------------------------------------------------------ */

/* Publica los contadores en la página de estado (seqlock de un escritor:
 * `seq` impar mientras se escribe). */
static void publish(void)
{
    sot_merc_status_t *s = status;
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELEASE);
    s->magic = SOT_MERC_STATUS_MAGIC;
    s->profile = profile;
    s->attenuation = slots[0].att;
    s->accepted = n_accept;
    s->rejected = n_reject;
    s->attenuated = n_att;
    s->decoyed = n_decoy;
    s->conns = n_conns;
    s->shadow_alerts = shadow_events ? shadow_events->alerts : 0;
    s->nslots = SLOT_MAX;
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        s->slot_attenuation[i] = slots[i].present ? slots[i].att : SOT_MERC_SLOT_ABSENT;
    }
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELEASE);
    dirty_status = true;
}

static void event(uint8_t kind, uint16_t conn, uint16_t st, uint32_t err_at, const uint8_t *msg, uint32_t len)
{
    sot_mev_t e;
    memset(&e, 0, sizeof e);
    e.kind = kind;
    e.slot = conns[conn].slot;
    e.conn = conn;
    e.status = st;
    e.err_at = err_at;
    e.len = len;
    e.field = 0xffff;
    if (msg) {
        memcpy(e.head, msg, len < sizeof e.head ? len : sizeof e.head);
        if (len > 7) {
            e.fc = msg[7];
        }
    }
    sot_mev_put(events, &e);
    publish();
}

/* Copia un mensaje al tap de Shadow Twin, solo si el slot de la conexión
 * tiene gemelo. De un slot sin gemelo no se muestrea nada. */
static void tap_put(uint8_t dir, uint16_t conn, int st, uint32_t err_at, bool fwd, const uint8_t *msg, uint32_t len)
{
    static uint8_t rec[sizeof(sot_tap_hdr_t) + ADU_MAX];
    uint8_t slot = conns[conn].slot;
    if (!slots[slot].audited) return;
    sot_tap_hdr_t h = { .seq = tap_seq++, .dir = dir, .slot = slot, .conn = conn, .status = (uint16_t)st,
                        .forwarded = fwd, .err_at = err_at, .len = len };
    memcpy(rec, &h, sizeof h);
    memcpy(rec + sizeof h, msg, len);
    if (sot_ring_put_rec(&tap, rec, (uint32_t)sizeof h + len)) {
        dirty_tap = true;
    } else {
        tap_lost++;         /* el tap nunca frena el camino de datos */
    }
}

/* ------------------------------------------------------------------ */
/* Conexiones                                                          */
/* ------------------------------------------------------------------ */

static bool stream_put(sot_duplex_t *d, bool *dirty, uint8_t type, uint16_t conn, const void *data, uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = conn, .len = len };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&d->tx, rec, (uint32_t)sizeof h + len)) return false;
    *dirty = true;
    return true;
}

static bool net_put(uint8_t type, uint16_t conn, const void *data, uint32_t len)
{
    return stream_put(&net, &dirty_net, type, conn, data, len);
}

/* Hacia el slot de la conexión `conn`, y hacia ningún otro. */
static bool slot_put(uint8_t type, uint16_t conn, const void *data, uint32_t len)
{
    slot_t *s = &slots[conns[conn].slot];
    return stream_put(&s->io, &s->dirty, type, conn, data, len);
}

static void conn_drop(uint16_t id, bool tell_net, bool tell_slot)
{
    gconn_t *c = &conns[id];
    if (!c->open) return;
    c->open = false;
    if (tell_net) net_put(SOT_STREAM_CLOSE, id, 0, 0);
    if (tell_slot) slot_put(SOT_STREAM_CLOSE, id, 0, 0);
    event(SOT_MEV_CONN_CLOSE, id, 0, 0, 0, 0);
}

/* Respuesta de excepción Modbus armada por el gate (atenuación y señuelo). */
static void reply_exception(uint16_t id, const uint8_t *req, uint8_t code)
{
    uint8_t r[9] = { req[0], req[1], 0, 0, 0, 3, req[6], (uint8_t)(req[7] | 0x80), code };
    net_put(SOT_STREAM_DATA, id, r, sizeof r);
}

/* El slot al que se enruta un puerto local, o SLOT_NONE. La correspondencia es
 * la tabla: no depende de nada que haya pasado antes. */
static uint8_t slot_for_port(uint16_t port)
{
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        if (slots[i].port == port) return (uint8_t)i;
    }
    return SLOT_NONE;
}

/* net_stack abrió la conexión `id`. El puerto viene de net_stack, que no es
 * confiable: lo peor que puede hacer con él es elegir el otro slot, que es lo
 * que cualquiera hace desde la red conectándose al otro puerto. */
static void conn_open(uint16_t id, const uint8_t *payload, uint32_t len)
{
    gconn_t *c = &conns[id];
    sot_stream_open_t o;
    uint8_t slot = SLOT_NONE;
    if (len >= sizeof o) {
        memcpy(&o, payload, sizeof o);
        slot = slot_for_port(o.local_port);
    }
    if (c->open) {
        conn_drop(id, false, true);             /* net_stack reusó el índice: la anterior ya no existe */
    }
    if (slot == SLOT_NONE || !slots[slot].present) {
        n_unrouted++;
        net_put(SOT_STREAM_CLOSE, id, 0, 0);
        return;
    }
    memset(c, 0, sizeof *c);
    c->open = true;
    c->slot = slot;
    n_conns++;
    slots[slot].n_conns++;
    slot_put(SOT_STREAM_OPEN, id, 0, 0);
    event(SOT_MEV_CONN_OPEN, id, 0, 0, 0, 0);
}

/* ------------------------------------------------------------------ */
/* Camino de un mensaje: delimitar, validar, atenuar, sellar           */
/* ------------------------------------------------------------------ */

/* Delimitación MBAP. Devuelve la longitud del mensaje completo al frente del
 * buffer, 0 si falta, o -1 si el flujo no se puede delimitar. La longitud sale
 * de un campo todavía no validado, así que solo se usa para cortar; decidir si
 * el mensaje es válido es trabajo del contrato. */
static int frame(const uint8_t *b, uint32_t n)
{
    if (n < 6) return 0;
    uint32_t total = 6u + (((uint32_t)b[4] << 8) | b[5]);
    if (total < 8 || total > ADU_MAX) return -1;
    return n >= total ? (int)total : 0;
}

/* El contrato rechazó el pedido: señuelo o corte, según el perfil. */
static void on_rejected(uint16_t id, int st, uint32_t err_at, const uint8_t *adu, uint32_t len)
{
    n_reject++;
    tap_put(SOT_TAP_REQUEST, id, st, err_at, false, adu, len);
    if (profile == SOT_PROFILE_DECEPTION) {
        /* No se revela el rechazo: el gate contesta algo creíble y sigue escuchando. */
        n_decoy++;
        reply_exception(id, adu, 4);
        event(SOT_MEV_DECOY, id, (uint16_t)st, err_at, adu, len);
    } else {
        event(SOT_MEV_REJECT, id, (uint16_t)st, err_at, adu, len);
        conn_drop(id, true, true);
    }
}

/* Sella el pedido aceptado con el enlace del slot de la conexión y lo entrega. */
static bool seal_and_forward(uint16_t id, const uint8_t *adu, uint32_t len)
{
    static uint8_t capbuf[MC_CAPSULE_MAX];
    gconn_t *c = &conns[id];
    slot_t *s = &slots[c->slot];
    size_t cl = c->pn < PEND_MAX ? mc_capsule_seal(&s->cap_tx, events->widx, adu, len, capbuf, sizeof capbuf) : 0;
    if (cl && slot_put(SOT_STREAM_DATA, id, capbuf, (uint32_t)cl)) return true;
    if (cl) {
        s->cap_tx.seq--;        /* la cápsula no salió: su número de secuencia tampoco */
    }
    return false;
}

static void on_request(uint16_t id, const uint8_t *adu, uint32_t len)
{
    gconn_t *c = &conns[id];
    slot_t *s = &slots[c->slot];
    comic_ev ev[MODBUS_TCP_REQUEST_V1_EV_MAX];
    size_t nev = 0, err_at = 0;
    int st = modbus_tcp_request_v1_parse(adu, len, ev, MODBUS_TCP_REQUEST_V1_EV_MAX, &nev, &err_at);
    if (st != COMIC_OK) {
        on_rejected(id, st, (uint32_t)err_at, adu, len);
        return;
    }
    /* Los campos salen de la cinta del reconocedor, nunca de offsets a mano. */
    uint8_t fc = 0, unit = 0;
    uint16_t tid = 0;
    for (size_t i = 0; i < nev; i++) {
        if (ev[i].id == MODBUS_TCP_REQUEST_V1_F_fc) {
            fc = (uint8_t)ev[i].val;
        } else if (ev[i].id == MODBUS_TCP_REQUEST_V1_F_unit) {
            unit = (uint8_t)ev[i].val;
        } else if (ev[i].id == MODBUS_TCP_REQUEST_V1_F_tid) {
            tid = (uint16_t)ev[i].val;
        }
    }
    uint32_t cls = fc <= 4 ? SOT_ATT_READ : SOT_ATT_WRITE;
    if (!(s->att & cls)) {                                  /* la atenuación de ESTE slot */
        n_att++;
        s->n_att++;
        tap_put(SOT_TAP_REQUEST, id, st, 0, false, adu, len);
        reply_exception(id, adu, 1);                       /* ILLEGAL FUNCTION */
        event(SOT_MEV_ATTENUATED, id, 0, 0, adu, len);
        return;
    }
    if (!seal_and_forward(id, adu, len)) {
        /* Sin lugar (pendientes o anillo): se corta antes que entregar a medias. */
        tap_put(SOT_TAP_REQUEST, id, st, 0, false, adu, len);
        conn_drop(id, true, true);
        return;
    }
    c->pend[(c->ph + c->pn++) % PEND_MAX] = (pend_t){ tid, unit, fc };
    n_accept++;
    s->n_accept++;
    tap_put(SOT_TAP_REQUEST, id, st, 0, true, adu, len);
    event(SOT_MEV_ACCEPT, id, 0, 0, adu, len);
}

static void on_response(uint16_t id, const uint8_t *adu, uint32_t len)
{
    gconn_t *c = &conns[id];
    slot_t *s = &slots[c->slot];
    comic_ev ev[MODBUS_TCP_RESPONSE_V1_EV_MAX];
    size_t nev = 0, err_at = 0;
    int st = modbus_tcp_response_v1_parse(adu, len, ev, MODBUS_TCP_RESPONSE_V1_EV_MAX, &nev, &err_at);
    bool ok = st == COMIC_OK && c->pn > 0;
    if (ok) {
        uint8_t fc = 0, unit = 0;
        uint16_t tid = 0;
        for (size_t i = 0; i < nev; i++) {
            if (ev[i].id == MODBUS_TCP_RESPONSE_V1_F_fc) {
                fc = (uint8_t)ev[i].val;
            } else if (ev[i].id == MODBUS_TCP_RESPONSE_V1_F_unit) {
                unit = (uint8_t)ev[i].val;
            } else if (ev[i].id == MODBUS_TCP_RESPONSE_V1_F_tid) {
                tid = (uint16_t)ev[i].val;
            }
        }
        /* La respuesta tiene que ser la del pedido más viejo sin contestar. */
        pend_t p = c->pend[c->ph];
        ok = tid == p.tid && unit == p.unit && (fc == p.fc || fc == (p.fc | 0x80));
    }
    tap_put(SOT_TAP_RESPONSE, id, st, (uint32_t)err_at, ok, adu, len);
    if (!ok) {
        n_egress_rej++;
        s->n_egress_rej++;
        event(SOT_MEV_EGRESS_REJECT, id, (uint16_t)st, (uint32_t)err_at, adu, len);
        conn_drop(id, true, true);
        return;
    }
    c->ph = (c->ph + 1) % PEND_MAX;
    c->pn--;
    net_put(SOT_STREAM_DATA, id, adu, len);
    n_egress_ok++;
    s->n_egress_ok++;
    event(SOT_MEV_EGRESS_OK, id, 0, 0, adu, len);
}

/* Acumula bytes en un buffer de reensamblado y entrega mensajes completos. */
static void feed(uint16_t id, bool inbound, const uint8_t *d, uint32_t len)
{
    gconn_t *c = &conns[id];
    uint8_t *buf = inbound ? c->rx : c->tx;
    uint32_t *n = inbound ? &c->rxn : &c->txn;
    while (len && c->open) {
        uint32_t take = ADU_MAX - *n;
        if (take > len) {
            take = len;
        }
        memcpy(buf + *n, d, take);
        *n += take;
        d += take;
        len -= take;
        for (;;) {
            int f = frame(buf, *n);
            if (f == 0) break;
            if (f < 0) {
                if (inbound) {
                    n_reject++;
                }
                event(inbound ? SOT_MEV_FRAMING : SOT_MEV_EGRESS_REJECT, id, COMIC_E_TOOLONG, 4, buf, *n);
                conn_drop(id, true, true);
                return;
            }
            uint8_t adu[ADU_MAX];
            memcpy(adu, buf, (uint32_t)f);                  /* copia privada: es la que se valida y se muestrea */
            memmove(buf, buf + f, *n - (uint32_t)f);
            *n -= (uint32_t)f;
            if (inbound) {
                on_request(id, adu, (uint32_t)f);
            } else {
                on_response(id, adu, (uint32_t)f);
            }
            if (!c->open) return;
        }
    }
}

/* Lee un registro de flujo y valida su encabezado. 0 = no hay más; -1 = hay
 * uno, mal formado, que se descarta; 1 = *h y *payload valen. */
static int stream_get(sot_duplex_t *d, uint8_t *rec, uint32_t cap, sot_stream_hdr_t *h, const uint8_t **payload)
{
    int n = sot_ring_get_rec(&d->rx, rec, cap);
    if (n == 0) return 0;
    if (n < (int)sizeof *h) return -1;
    memcpy(h, rec, sizeof *h);
    if (h->conn >= SOT_STREAM_MAX_CONNS || h->len > (uint32_t)n - sizeof *h) return -1;
    *payload = rec + sizeof *h;
    return 1;
}

/* Lo que llega de net_stack: aperturas, bytes crudos y cierres. */
static void pump_net(void)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h;
    const uint8_t *payload;
    int got;
    while ((got = stream_get(&net, rec, sizeof rec, &h, &payload)) != 0) {
        if (got < 0) continue;
        gconn_t *c = &conns[h.conn];
        if (h.type == SOT_STREAM_OPEN) {
            conn_open(h.conn, payload, h.len);
        } else if (h.type == SOT_STREAM_DATA && c->open) {
            feed(h.conn, true, payload, h.len);
        } else if (h.type == SOT_STREAM_CLOSE && c->open) {
            conn_drop(h.conn, false, true);
        }
    }
}

/* Lo que llega del slot `index`. Solo vale para conexiones que se le
 * enrutaron a él: lo demás se descarta y se cuenta, sin tocar la conexión
 * nombrada (que es de otro slot, o no existe). */
static void pump_slot(uint8_t index)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    slot_t *s = &slots[index];
    sot_stream_hdr_t h;
    const uint8_t *payload;
    int got;
    if (!s->present) return;
    while ((got = stream_get(&s->io, rec, sizeof rec, &h, &payload)) != 0) {
        if (got < 0) continue;
        gconn_t *c = &conns[h.conn];
        if (!c->open) continue;                 /* ya cerrada: llegó tarde */
        if (c->slot != index) {
            s->n_foreign++;
            continue;
        }
        if (h.type == SOT_STREAM_DATA) {
            feed(h.conn, false, payload, h.len);
        } else if (h.type == SOT_STREAM_CLOSE) {
            conn_drop(h.conn, true, false);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Plano de control (sotsh_orch)                                       */
/* ------------------------------------------------------------------ */

static sot_ctl_resp_t resp;

static void say(const char *s)
{
    while (*s && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = *s++;
    }
}

static void say_u(uint64_t v)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n && resp.len < SOT_CTL_TEXT_MAX) {
        resp.text[resp.len++] = digits[--n];
    }
}

static void say_field(const char *label, uint64_t v)
{
    say(label);
    say_u(v);
}

static const char *attenuation_name(uint32_t att, bool brief)
{
    switch (att) {
    case SOT_ATT_READ | SOT_ATT_WRITE: return brief ? "rw" : "lectura+escritura";
    case SOT_ATT_READ:                 return brief ? "ro" : "solo lectura";
    case SOT_ATT_WRITE:                return brief ? "wo" : "solo escritura";
    default:                           return brief ? "none" : "nada pasa";
    }
}

static void ctl_set_profile(uint32_t wanted)
{
    if (wanted > SOT_PROFILE_DECEPTION) {
        resp.status = SOT_CTL_EINVAL;
        say("perfil desconocido");
        return;
    }
    profile = wanted;
    sot_mev_t e;
    memset(&e, 0, sizeof e);
    e.kind = SOT_MEV_PROFILE;
    e.status = (uint16_t)profile;
    sot_mev_put(events, &e);
    publish();
    say("perfil activo: ");
    say(profile ? "deception" : "hardening");
}

/* Cambia la atenuación de UN slot; las de los demás no se tocan. */
static void ctl_attenuate(uint32_t slot, uint32_t mask)
{
    if (slot >= SLOT_MAX || !slots[slot].present || (mask & ~(SOT_ATT_READ | SOT_ATT_WRITE))) {
        resp.status = SOT_CTL_EINVAL;
        say("slot o mascara invalidos");
        return;
    }
    slots[slot].att = mask;
    publish();
    say("atenuacion ");
    say(slots[slot].label);
    say(": ");
    say(attenuation_name(mask, false));
}

static void say_slot(const slot_t *s)
{
    say("\n");
    say(s->label);
    say(" [");
    say(s->kind);
    say_field("] puerto ", s->port);
    if (!s->present) {
        say(" | ausente en este sistema");
        return;
    }
    say(" | atenuacion ");
    say(attenuation_name(s->att, true));
    say_field(" | conexiones ", s->n_conns);
    say_field(" | aceptados ", s->n_accept);
    say_field(" | atenuados ", s->n_att);
    say_field("\n  capsulas ", s->cap_tx.seq);
    say_field(" | salida ok ", s->n_egress_ok);
    say_field(" bloqueadas ", s->n_egress_rej);
    say_field(" | ajenos ", s->n_foreign);
    say(" | clave ");
    say(s->key_ephemeral ? "EFIMERA PUBLICA" : "local");
    say(s->audited ? " | con gemelo" : " | sin gemelo");
}

static void ctl_status(void)
{
    say("perfil ");
    say(profile ? "deception" : "hardening");
    say(" | atenuacion slot0 ");
    say(attenuation_name(slots[0].att, true));
    say("\ncontratos: modbus.tcp.request v1, modbus.tcp.response v1 (comic, backend C)");
    say_field("\nconexiones ", n_conns);
    say_field(" | aceptados ", n_accept);
    say_field(" | rechazados ", n_reject);
    say_field(" | atenuados ", n_att);
    say_field(" | senuelos ", n_decoy);
    say_field("\nsalida: ok ", n_egress_ok);
    say_field(" | bloqueadas ", n_egress_rej);
    say_field(" | sin slot ", n_unrouted);
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        say_slot(&slots[i]);
    }
    say("\nfirma de capsulas: Ed25519, una clave y una secuencia por slot");
    say_field("\nmuestras al shadow ", tap_seq);
    say_field(" (perdidas ", tap_lost);
    say(")");
    say_field("\nalertas de Shadow Twin ", shadow_events ? shadow_events->alerts : 0);
}

static void ctl_log(void)
{
    uint64_t end = events->widx;
    uint64_t from = end > 12 ? end - 12 : 0;
    if (end == 0) {
        say("(sin eventos)");
    }
    for (uint64_t i = from; i < end; i++) {
        char line[120];
        sot_mev_fmt(&events->ev[i % events->cap], line, sizeof line);
        say(line);
        if (i + 1 < end) {
            say("\n");
        }
    }
}

static void on_ctl(void)
{
    sot_ctl_req_t q;
    int n;
    while ((n = sot_ring_get_rec(&ctl.rx, &q, sizeof q)) != 0) {
        if (n != (int)sizeof q) continue;
        resp.op = q.op;
        resp.seq = q.seq;
        resp.status = SOT_CTL_OK;
        resp.len = 0;
        switch (q.op) {
        case SOT_CTL_PING:
            say("mercury_gate vivo");
            break;
        case SOT_CTL_SET_PROFILE:
            ctl_set_profile(q.arg[0]);
            break;
        case SOT_CTL_ATTENUATE:
            ctl_attenuate(q.arg[0], q.arg[1]);
            break;
        case SOT_CTL_STATUS:
            ctl_status();
            break;
        case SOT_CTL_LOG:
            ctl_log();
            break;
        default:
            resp.status = SOT_CTL_ENOSYS;
            say("operacion no soportada por mercury_gate");
        }
        sot_ring_put_rec(&ctl.tx, &resp, SOT_CTL_RESP_HDR + resp.len);
        microkit_notify(CH_SHELL);
    }
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

/* Una notificación por destino y por evento, no una por registro escrito. */
static void flush_notifications(void)
{
    if (dirty_net) {
        dirty_net = false;
        microkit_notify(CH_NET);
    }
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        if (slots[i].dirty) {
            slots[i].dirty = false;
            microkit_notify(slots[i].ch);
        }
    }
    if (!has_observers) {
        /* Sistema sin Shadow Twin ni escritorio: esos canales no existen en el SDF. */
        dirty_tap = false;
        dirty_status = false;
    }
    if (dirty_tap) {
        dirty_tap = false;
        microkit_notify(CH_SHADOW);
    }
    if (dirty_status) {
        dirty_status = false;
        microkit_notify(CH_COMPOSITOR);
        microkit_notify(CH_UI);
    }
}

/* Deja un slot listo para recibir, o lo marca ausente si el SDF no lo tiene. */
static void slot_init(slot_t *s)
{
    s->present = *s->ring_vaddr != 0;
    s->att = SOT_ATT_READ | SOT_ATT_WRITE;
    if (!s->present) {
        sddf_dprintf("mercury_gate: %s ausente en este sistema\n", s->label);
        return;
    }
    sot_duplex_open(&s->io, (void *)*s->ring_vaddr, L_STREAM_RING, 0);
    mc_node_id("sotos/pd/mercury_gate", s->cap_tx.self_id);
    mc_node_id(s->node_name, s->cap_tx.peer_id);
    memcpy(s->cap_tx.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32);
    s->cap_tx.sign_seed = s->seed;
    s->cap_tx.link_public = s->public_key;
    sddf_dprintf("mercury_gate: %s [%s] puerto %u\n", s->label, s->kind, s->port);
    if (s->key_ephemeral) {
        sddf_dprintf("mercury_gate: AVISO: las capsulas de %s se firman con una clave efimera publica (build de desarrollo)\n",
                     s->label);
    }
}

void init(void)
{
    sot_duplex_open(&net, (void *)net_vaddr, L_STREAM_RING, 1);
    sot_duplex_open(&ctl, (void *)ctl_vaddr, L_CTL_RING, 1);
    sot_ring_init(&tap, (void *)tap_vaddr, L_TAP_RING);
    status = (sot_merc_status_t *)status_vaddr;
    events = (sot_mev_log_t *)events_vaddr;
    sot_mev_init(events, L_EVENTS_SIZE);
    shadow_events = (const sot_mev_log_t *)shadow_events_vaddr;
    /* La bitácora de Shadow Twin solo está mapeada en un sistema que tiene
     * Shadow Twin y escritorio (tests/check_sdf.py comprueba que van juntos). */
    has_observers = shadow_events_vaddr != 0;
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        slot_init(&slots[i]);
    }
    publish();
    sddf_dprintf("mercury_gate: listo, perfil hardening\n");
}

void notified(microkit_channel ch)
{
    if (ch == CH_NET) {
        pump_net();
    } else if (ch == CH_SHELL) {
        on_ctl();
    } else if (ch == CH_SHADOW) {
        publish();          /* shadow avisó: hay alertas nuevas */
    } else {
        for (unsigned i = 0; i < SLOT_MAX; i++) {
            if (slots[i].present && ch == slots[i].ch) {
                pump_slot((uint8_t)i);
            }
        }
    }
    flush_notifications();
}
