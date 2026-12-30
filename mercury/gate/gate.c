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
/* El gate se compila una vez por perfil de sistema. Lo único que cambia es a
 * quién le sella las cápsulas: en el escritorio, al slot LucAs; en
 * system/clementina_nanovm.system, al VMM de sotHyper, con otro enlace y otra
 * clave. El contrato de flujo y de control es el mismo en los dos. */
#ifndef GATE_LINK_SK_HEADER
#define GATE_LINK_SK_HEADER "gate_slot0_sk.h"
#define GATE_SLOT_NODE_NAME "sotos/slot/0"
#endif
#include GATE_LINK_SK_HEADER     /* semilla del enlace gate -> slot: solo este PD la tiene */
#include "modbus_tcp_request.h"
#include "modbus_tcp_response.h"

#define CH_NET 1
#define CH_SHADOW 2
#define CH_SLOT0 3
#define CH_SHELL 4
#define CH_COMPOSITOR 5
#define CH_UI 6

/* setvar_vaddr en el SDF */
uintptr_t net_vaddr, slot0_vaddr, tap_vaddr, ctl_vaddr, status_vaddr, events_vaddr, shadow_events_vaddr;

#define ADU_MAX 260u
#define PEND_MAX 8u

/* Un pedido aceptado que todavía espera su respuesta. */
typedef struct pend {
    uint16_t tid;
    uint8_t unit, fc;
} pend_t;

typedef struct gconn {
    bool open;
    uint8_t rx[ADU_MAX];        /* reensamblado de entrada (red -> slot) */
    uint32_t rxn;
    uint8_t tx[ADU_MAX];        /* reensamblado de salida (slot -> red) */
    uint32_t txn;
    pend_t pend[PEND_MAX];      /* cola de pedidos pendientes */
    uint32_t ph, pn;
} gconn_t;

static gconn_t conns[SOT_STREAM_MAX_CONNS];
static sot_duplex_t net, slot0, ctl;
static sot_ring_t tap;
static sot_merc_status_t *status;
static sot_mev_log_t *events;
static const sot_mev_log_t *shadow_events;
static mc_capsule_ctx_t cap_tx;
static uint64_t tap_seq, tap_lost;
static uint32_t profile = SOT_PROFILE_HARDENING, att = SOT_ATT_READ | SOT_ATT_WRITE;
static uint64_t n_accept, n_reject, n_att, n_decoy, n_conns, n_egress_ok, n_egress_rej;
static bool dirty_net, dirty_slot, dirty_tap, dirty_status;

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
    s->attenuation = att;
    s->accepted = n_accept;
    s->rejected = n_reject;
    s->attenuated = n_att;
    s->decoyed = n_decoy;
    s->conns = n_conns;
    s->shadow_alerts = shadow_events ? shadow_events->alerts : 0;
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELEASE);
    dirty_status = true;
}

static void event(uint8_t kind, uint16_t conn, uint16_t st, uint32_t err_at, const uint8_t *msg, uint32_t len)
{
    sot_mev_t e;
    memset(&e, 0, sizeof e);
    e.kind = kind;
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

static void tap_put(uint8_t dir, uint16_t conn, int st, uint32_t err_at, bool fwd, const uint8_t *msg, uint32_t len)
{
    static uint8_t rec[sizeof(sot_tap_hdr_t) + ADU_MAX];
    sot_tap_hdr_t h = { .seq = tap_seq++, .dir = dir, .slot = 0, .conn = conn, .status = (uint16_t)st,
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

static void conn_drop(uint16_t id, bool tell_net, bool tell_slot)
{
    gconn_t *c = &conns[id];
    if (!c->open) return;
    c->open = false;
    if (tell_net) stream_put(&net, &dirty_net, SOT_STREAM_CLOSE, id, 0, 0);
    if (tell_slot) stream_put(&slot0, &dirty_slot, SOT_STREAM_CLOSE, id, 0, 0);
    event(SOT_MEV_CONN_CLOSE, id, 0, 0, 0, 0);
}

/* Respuesta de excepción Modbus armada por el gate (atenuación y señuelo). */
static void reply_exception(uint16_t id, const uint8_t *req, uint8_t code)
{
    uint8_t r[9] = { req[0], req[1], 0, 0, 0, 3, req[6], (uint8_t)(req[7] | 0x80), code };
    stream_put(&net, &dirty_net, SOT_STREAM_DATA, id, r, sizeof r);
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

static void on_request(uint16_t id, const uint8_t *adu, uint32_t len)
{
    gconn_t *c = &conns[id];
    comic_ev ev[MODBUS_TCP_REQUEST_V1_EV_MAX];
    size_t nev = 0, err_at = 0;
    int st = modbus_tcp_request_v1_parse(adu, len, ev, MODBUS_TCP_REQUEST_V1_EV_MAX, &nev, &err_at);
    if (st != COMIC_OK) {
        n_reject++;
        tap_put(SOT_TAP_REQUEST, id, st, (uint32_t)err_at, false, adu, len);
        if (profile == SOT_PROFILE_DECEPTION) {
            /* No se revela el rechazo: el gate contesta algo creíble y sigue escuchando. */
            n_decoy++;
            reply_exception(id, adu, 4);
            event(SOT_MEV_DECOY, id, (uint16_t)st, (uint32_t)err_at, adu, len);
        } else {
            event(SOT_MEV_REJECT, id, (uint16_t)st, (uint32_t)err_at, adu, len);
            conn_drop(id, true, true);
        }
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
    if (!(att & cls)) {
        n_att++;
        tap_put(SOT_TAP_REQUEST, id, st, 0, false, adu, len);
        reply_exception(id, adu, 1);                       /* ILLEGAL FUNCTION */
        event(SOT_MEV_ATTENUATED, id, 0, 0, adu, len);
        return;
    }
    static uint8_t capbuf[MC_CAPSULE_MAX];
    size_t cl = c->pn < PEND_MAX ? mc_capsule_seal(&cap_tx, events->widx, adu, len, capbuf, sizeof capbuf) : 0;
    if (!cl || !stream_put(&slot0, &dirty_slot, SOT_STREAM_DATA, id, capbuf, (uint32_t)cl)) {
        /* Sin lugar (pendientes o anillo): se corta antes que entregar a medias. */
        if (cl) {
            cap_tx.seq--;       /* la cápsula no salió: su número de secuencia tampoco */
        }
        tap_put(SOT_TAP_REQUEST, id, st, 0, false, adu, len);
        conn_drop(id, true, true);
        return;
    }
    c->pend[(c->ph + c->pn++) % PEND_MAX] = (pend_t){ tid, unit, fc };
    n_accept++;
    tap_put(SOT_TAP_REQUEST, id, st, 0, true, adu, len);
    event(SOT_MEV_ACCEPT, id, 0, 0, adu, len);
}

static void on_response(uint16_t id, const uint8_t *adu, uint32_t len)
{
    gconn_t *c = &conns[id];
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
        event(SOT_MEV_EGRESS_REJECT, id, (uint16_t)st, (uint32_t)err_at, adu, len);
        conn_drop(id, true, true);
        return;
    }
    c->ph = (c->ph + 1) % PEND_MAX;
    c->pn--;
    stream_put(&net, &dirty_net, SOT_STREAM_DATA, id, adu, len);
    n_egress_ok++;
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

static void pump(sot_duplex_t *d, bool from_net)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    int n;
    while ((n = sot_ring_get_rec(&d->rx, rec, sizeof rec)) != 0) {
        if (n < (int)sizeof(sot_stream_hdr_t)) continue;
        sot_stream_hdr_t h;
        memcpy(&h, rec, sizeof h);
        if (h.conn >= SOT_STREAM_MAX_CONNS || h.len > (uint32_t)n - sizeof h) continue;
        gconn_t *c = &conns[h.conn];
        if (h.type == SOT_STREAM_OPEN && from_net) {
            memset(c, 0, sizeof *c);
            c->open = true;
            n_conns++;
            stream_put(&slot0, &dirty_slot, SOT_STREAM_OPEN, h.conn, 0, 0);
            event(SOT_MEV_CONN_OPEN, h.conn, 0, 0, 0, 0);
        } else if (h.type == SOT_STREAM_DATA && c->open) {
            feed(h.conn, from_net, rec + sizeof h, h.len);
        } else if (h.type == SOT_STREAM_CLOSE && c->open) {
            conn_drop(h.conn, !from_net, from_net);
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

static const char *attenuation_name(bool brief)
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

static void ctl_attenuate(uint32_t slot, uint32_t mask)
{
    if (slot != 0 || (mask & ~(SOT_ATT_READ | SOT_ATT_WRITE))) {
        resp.status = SOT_CTL_EINVAL;
        say("slot o mascara invalidos");
        return;
    }
    att = mask;
    publish();
    say("atenuacion slot0: ");
    say(attenuation_name(false));
}

static void ctl_status(void)
{
    say("perfil "); say(profile ? "deception" : "hardening");
    say(" | atenuacion slot0 "); say(attenuation_name(true));
    say("\ncontratos: modbus.tcp.request v1, modbus.tcp.response v1 (comic, backend C)");
    say("\nconexiones "); say_u(n_conns);
    say(" | aceptados "); say_u(n_accept);
    say(" | rechazados "); say_u(n_reject);
    say(" | atenuados "); say_u(n_att);
    say(" | senuelos "); say_u(n_decoy);
    say("\nsalida: ok "); say_u(n_egress_ok);
    say(" | bloqueadas "); say_u(n_egress_rej);
    say("\ncapsulas emitidas "); say_u(cap_tx.seq);
    say(" | muestras al shadow "); say_u(tap_seq);
    say(" (perdidas "); say_u(tap_lost); say(")");
    say("\nfirma de capsulas: Ed25519, clave ");
    say(MC_LINK_KEY_IS_EPHEMERAL ? "EFIMERA PUBLICA (desarrollo)" : "local");
    say("\nalertas de Shadow Twin "); say_u(shadow_events ? shadow_events->alerts : 0);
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
    if (dirty_slot) {
        dirty_slot = false;
        microkit_notify(CH_SLOT0);
    }
#ifdef GATE_WITHOUT_OBSERVERS
    /* Perfil sin Shadow Twin ni escritorio: esos canales no existen en el SDF. */
    dirty_tap = false;
    dirty_status = false;
#endif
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

void init(void)
{
    sot_duplex_open(&net, (void *)net_vaddr, L_STREAM_RING, 1);
    sot_duplex_open(&slot0, (void *)slot0_vaddr, L_STREAM_RING, 0);
    sot_duplex_open(&ctl, (void *)ctl_vaddr, L_CTL_RING, 1);
    sot_ring_init(&tap, (void *)tap_vaddr, L_TAP_RING);
    status = (sot_merc_status_t *)status_vaddr;
    events = (sot_mev_log_t *)events_vaddr;
    sot_mev_init(events, L_EVENTS_SIZE);
    shadow_events = (const sot_mev_log_t *)shadow_events_vaddr;
    mc_node_id("sotos/pd/mercury_gate", cap_tx.self_id);
    mc_node_id(GATE_SLOT_NODE_NAME, cap_tx.peer_id);
    memcpy(cap_tx.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32);
    cap_tx.sign_seed = MC_LINK_SEED;
    cap_tx.link_public = MC_LINK_PUBLIC;
    publish();
    sddf_dprintf("mercury_gate: listo, perfil hardening\n");
    if (MC_LINK_KEY_IS_EPHEMERAL) {
        sddf_dprintf("mercury_gate: AVISO: las capsulas se firman con una clave efimera publica (build de desarrollo)\n");
    }
}

void notified(microkit_channel ch)
{
    if (ch == CH_NET) {
        pump(&net, true);
    } else if (ch == CH_SLOT0) {
        pump(&slot0, false);
    } else if (ch == CH_SHELL) {
        on_ctl();
    } else if (ch == CH_SHADOW) {
        publish();          /* shadow avisó: hay alertas nuevas */
    }
    flush_notifications();
}
