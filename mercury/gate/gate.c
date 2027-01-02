/* SPDX-License-Identifier: MIT
 * mercury_gate · la frontera formal de sotOs.
 *
 * Todo byte que entra a un sotBox desde la red, y todo byte que sale, pasa por
 * este PD. No es una convención: el SDF no le da al slot ningún otro canal ni
 * memoria compartida hacia la red.
 *
 * Qué hace con cada conexión:
 *   entrada  flujo de bytes de net_stack (no confiable)
 *            -> delimitación en mensajes
 *            -> contrato comic de pedidos (reconocedor C generado)
 *            -> atenuación semántica vigente
 *            -> cápsula MCP1 hacia el slot
 *   salida   bytes del slot
 *            -> delimitación
 *            -> contrato comic de respuestas
 *            -> correlación con un pedido pendiente
 *            -> net_stack
 * Cómo se delimita, qué contrato decide, qué clase de operación es cada pedido
 * y con qué se correlaciona una respuesta lo dice el PROTOCOLO del slot de la
 * conexión, a través de un descriptor (proto.h). Este archivo no nombra ningún
 * protocolo salvo en la tabla de slots.
 * Cada mensaje delimitado, aceptado o no, se copia al tap de Shadow Twin.
 * Cada evento de la bitácora se copia además al anillo de sotfs, que lo
 * persiste (sot/evidence.h). Las dos copias son de "mejor esfuerzo": si el
 * anillo está lleno se pierden y se cuentan, y el camino de datos no espera.
 *
 * Slots. El gate gobierna SLOT_MAX slots, descriptos en una tabla estática
 * (`slots[]`). Cada uno tiene, por separado y sin nada en común con los demás:
 *   - su par de anillos de un solo escritor y su canal;
 *   - su enlace de cápsulas: una semilla Ed25519 propia, la identidad del
 *     receptor y un contador de secuencia propio;
 *   - su máscara de atenuación, que el operador cambia por slot;
 *   - el puerto TCP de net_stack que se le enruta (system/include/layout.h);
 *   - su protocolo (proto.h) y, con él, su par de contratos;
 *   - su cupo de L_SLOT_CONNS conexiones (system/include/layout.h): llenar el
 *     de un slot no ocupa ningún lugar de otro.
 * A qué slot va una conexión se decide UNA vez, al abrirla, por el puerto
 * local que informa net_stack, y no cambia. Las conexiones se nombran de dos
 * maneras: ante net_stack, con un id global (slot * L_SLOT_CONNS + lugar), que
 * tiene que coincidir con el puerto informado; ante el slot, con el lugar
 * dentro de SU cupo. Un slot no tiene cómo nombrar una conexión ajena: lo que
 * manda por su anillo se traduce siempre a su propio cupo. Un slot cuyos
 * anillos el SDF no mapea figura como ausente y sus conexiones se rechazan al
 * abrir.
 *
 * Deception. En ese perfil el gate contesta él los pedidos fuera de política,
 * sin que nada llegue al slot, con un señuelo que arma el protocolo del slot
 * a partir de la tabla del slot: una negativa elegida según por qué rechazó el
 * contrato, o, si el pedido estaba bien formado pero la atenuación no lo deja
 * pasar, lo que contestaría un dispositivo que lo hizo. Todo señuelo de la
 * segunda clase pasa por el contrato de salida antes de mandarse. No hay
 * estado entre pedidos: es una tabla, no una sesión.
 *
 * Sesión (v0.8). Cada conexión guarda un estado acotado (session.h) que avanza
 * con cada mensaje que el contrato aceptó y la atenuación dejó pasar. Las reglas
 * son una tabla del protocolo; este archivo no sabe qué significan. Un mensaje
 * que no le tocaba se trata como uno fuera de contrato. Lo que NO hay acá, a
 * propósito (docs/ROADMAP.md, principio 2), son máquinas escritas a mano.
 *
 * Shadow Twin audita solo los slots marcados `audited` (hoy, el 0, el 2 y el 3: el
 * gemelo de cada uno es un servidor LucAs con el mismo ELF). De los demás no
 * se copia nada al tap: no hay gemelo que pueda consumirlo. La muestra lleva
 * su slot, y con él mercury_shadow elige el gemelo y el contrato.
 *
 * `.mrepro`. Cuando Shadow Twin encuentra un diferencial manda un veredicto
 * (sot/verdict.h). El gate lo une con la muestra que él mismo había mandado al
 * tap (mrepro.c las recuerda) y persiste el artefacto por el mismo anillo que
 * los eventos. La entrada y el veredicto del contrato salen de acá; de Shadow
 * Twin, solo lo que hizo el gemelo.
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
#include <sot/evidence.h>
#include <sot/verdict.h>
#include "layout.h"
#include "capsule.h"
#include "mrepro.h"
#include "proto.h"
#include "decoy.h"
/* Semillas de los enlaces gate -> slot: solo este PD las tiene. Cada cabecera
 * define sus arreglos con el nombre del enlace (tools/mkkeys.c). */
#define MC_LINK_NAMED_ONLY
#include "gate_slot0_sk.h"
#include "gate_slot1_sk.h"
#include "gate_slot2_sk.h"
#include "gate_slot3_sk.h"
#include "gate_slot4_sk.h"
#include "gate_slot5_sk.h"
#include "gate_slot6_sk.h"
#include "dnp3_decoy.h"
#include "resp_decoy.h"
#include "http_decoy.h"

#define CH_NET 1
#define CH_SHADOW 2
#define CH_SLOT0 3
#define CH_SHELL 4
#define CH_COMPOSITOR 5
#define CH_UI 6
#define CH_SLOT1 7
#define CH_FS 8
#define CH_SLOT2 9
#define CH_SLOT3 10
#define CH_SLOT4 11
#define CH_SLOT5 12
#define CH_SLOT6 13

/* setvar_vaddr en el SDF. Los de un slot quedan en 0 si el SDF no lo tiene. */
uintptr_t net_vaddr, slot0_vaddr, slot1_vaddr, slot2_vaddr, slot3_vaddr, slot4_vaddr, slot5_vaddr, slot6_vaddr, tap_vaddr, ctl_vaddr, status_vaddr, events_vaddr, shadow_events_vaddr;
uintptr_t fs_log_vaddr;         /* anillo de evidencia hacia sotfs; 0 si el SDF no tiene sotfs */
uintptr_t shadow_verdict_vaddr; /* veredictos de Shadow Twin; 0 si el SDF no lo tiene */

#define SLOT_MAX L_SLOT_COUNT
_Static_assert(SLOT_MAX <= SOT_MERC_STATUS_SLOTS_MAX, "la pagina de estado tiene lugar para todos los slots");
#define SLOT_NONE 0xffu
#define MSG_MAX PROTO_MSG_MAX
_Static_assert(MSG_MAX <= MC_CAPSULE_MAX_PAYLOAD, "un mensaje aceptado entra en una capsula");
#define PEND_MAX 8u
/* Rechazo del propio gate: el flujo no se puede delimitar. Es el mismo número que
 * COMIC_E_TOOLONG de los reconocedores generados, que es como se informaba hasta v0.3. */
#define STATUS_UNFRAMEABLE 11
_Static_assert(PROTO_E_STAGE == SOT_MEV_STATUS_STAGE && PROTO_E_SESSION == SOT_MEV_STATUS_SESSION,
               "los estados que no son de comic se nombran igual en la bitacora");

typedef struct gconn {
    bool open;
    uint8_t slot;               /* a qué slot se enrutó al abrirse; no cambia */
    uint32_t net_epoch;         /* la época que le puso net_stack: solo se le repite */
    uint32_t slot_epoch;        /* la que le puso el gate ante el slot; sigue contando de una conexión a otra */
    uint8_t rx[MSG_MAX];        /* reensamblado de entrada (red -> slot) */
    uint32_t rxn;
    uint8_t tx[MSG_MAX];        /* reensamblado de salida (slot -> red) */
    uint32_t txn;
    uint64_t pend[PEND_MAX];    /* pedidos aceptados que esperan respuesta: lo que ella tiene que repetir */
    uint32_t ph, pn;
    session_t session;          /* lo que recuerda la máquina de su protocolo, si tiene una (session.h) */
} gconn_t;

/* Un slot gobernado. Lo de arriba sale de esta tabla y del build; lo de abajo
 * es su estado, que ningún otro slot comparte. */
typedef struct slot {
    const char *label;          /* como lo nombra el operador */
    const char *kind;
    const char *node_name;      /* identidad del receptor de sus cápsulas */
    microkit_channel ch;
    uint16_t port;              /* puerto TCP de net_stack que se le enruta */
    const gate_proto_t *proto;  /* su protocolo: delimitación, contratos, clases, señuelos */
    uintptr_t *ring_vaddr;
    const uint8_t *seed;        /* semilla Ed25519 de SU enlace */
    const uint8_t *public_key;
    bool key_ephemeral;
    bool audited;               /* Shadow Twin tiene un gemelo de este slot */
    const void *decoys;         /* qué aparenta este slot en deception: la tabla que entiende su protocolo */

    bool present;               /* el SDF mapea sus anillos */
    sot_duplex_t io;
    mc_capsule_ctx_t cap_tx;    /* incluye su contador de secuencia */
    uint32_t att;               /* máscara de atenuación vigente */
    bool dirty;
    uint64_t n_conns, n_accept, n_att, n_egress_ok, n_egress_rej;
    uint64_t n_decoy;           /* señuelos de cualquier clase contestados en nombre de este slot */
    uint64_t n_session;         /* pedidos del contrato rechazados porque no les tocaba */
} slot_t;

static slot_t slots[SLOT_MAX] = {
    { .label = "slot0", .kind = "LucAs", .node_name = "sotos/slot/0", .ch = CH_SLOT0, .port = L_SLOT0_PORT,
      .proto = &proto_modbus_tcp, .ring_vaddr = &slot0_vaddr, .seed = mc_gate_slot0_seed, .public_key = mc_gate_slot0_public,
      .key_ephemeral = MC_GATE_SLOT0_KEY_IS_EPHEMERAL, .audited = true, .decoys = &decoy_table_slot0 },
    { .label = "slot1", .kind = "sotHyper", .node_name = "sotos/slot/1", .ch = CH_SLOT1, .port = L_SLOT1_PORT,
      .proto = &proto_modbus_tcp, .ring_vaddr = &slot1_vaddr, .seed = mc_gate_slot1_seed, .public_key = mc_gate_slot1_public,
      .key_ephemeral = MC_GATE_SLOT1_KEY_IS_EPHEMERAL, .audited = false, .decoys = &decoy_table_slot1 },
    /* El slot 2 habla otro protocolo. Es todo lo que cambia: su fila apunta a otro descriptor
     * y a una tabla de señuelos que ese descriptor entiende. */
    { .label = "slot2", .kind = "LucAs", .node_name = "sotos/slot/2", .ch = CH_SLOT2, .port = L_SLOT2_PORT,
      .proto = &proto_dnp3, .ring_vaddr = &slot2_vaddr, .seed = mc_gate_slot2_seed, .public_key = mc_gate_slot2_public,
      .key_ephemeral = MC_GATE_SLOT2_KEY_IS_EPHEMERAL, .audited = true, .decoys = &dnp3_decoy_table_slot2 },
    /* Y el slot 3, un tercero, que no es industrial. */
    { .label = "slot3", .kind = "LucAs", .node_name = "sotos/slot/3", .ch = CH_SLOT3, .port = L_SLOT3_PORT,
      .proto = &proto_resp, .ring_vaddr = &slot3_vaddr, .seed = mc_gate_slot3_seed, .public_key = mc_gate_slot3_public,
      .key_ephemeral = MC_GATE_SLOT3_KEY_IS_EPHEMERAL, .audited = true, .decoys = &resp_decoy_table_slot3 },
    /* El slot 4 no estrena protocolo sino lo que hay adentro: un programa de Windows. No tiene
     * gemelo. Donde la placa no tiene dAVE queda ausente. */
    { .label = "slot4", .kind = "dAVE", .node_name = "sotos/slot/4", .ch = CH_SLOT4, .port = L_SLOT4_PORT,
      .proto = &proto_modbus_tcp, .ring_vaddr = &slot4_vaddr, .seed = mc_gate_slot4_seed, .public_key = mc_gate_slot4_public,
      .key_ephemeral = MC_GATE_SLOT4_KEY_IS_EPHEMERAL, .audited = false, .decoys = &decoy_table_slot4 },
    { .label = "slot5", .kind = "LucAs", .node_name = "sotos/slot/5", .ch = CH_SLOT5, .port = L_SLOT5_PORT,
      .proto = &proto_http, .ring_vaddr = &slot5_vaddr, .seed = mc_gate_slot5_seed, .public_key = mc_gate_slot5_public,
      .key_ephemeral = MC_GATE_SLOT5_KEY_IS_EPHEMERAL, .audited = false, .decoys = &http_decoy_table_slot5 },
    { .label = "slot6", .kind = "dAVE", .node_name = "sotos/slot/6", .ch = CH_SLOT6, .port = L_SLOT6_PORT,
      .proto = &proto_http, .ring_vaddr = &slot6_vaddr, .seed = mc_gate_slot6_seed, .public_key = mc_gate_slot6_public,
      .key_ephemeral = MC_GATE_SLOT6_KEY_IS_EPHEMERAL, .audited = true, .decoys = &http_decoy_table_slot5 },
};

/* Conexiones, por id global: el cupo del slot s es [s * L_SLOT_CONNS, (s + 1) * L_SLOT_CONNS). */
_Static_assert(L_SLOT_CONNS <= SOT_STREAM_MAX_CONNS, "el lugar dentro de un cupo es el id que ve el slot");
static gconn_t conns[L_NET_CONNS];
static sot_duplex_t net, ctl;
static sot_ring_t tap;
static sot_merc_status_t *status;
static sot_mev_log_t *events;
static const sot_mev_log_t *shadow_events;
static bool has_observers;      /* el SDF tiene Shadow Twin y escritorio a quienes avisar */
static sot_ring_t fs_log;
static bool has_fs;             /* el SDF tiene sotfs */
static uint64_t n_evidence, n_evidence_lost;
static sot_ring_t verdicts;     /* lo escribe mercury_shadow */
static bool has_verdicts;       /* el SDF mapea ese anillo */
static mrepro_cache_t tapped;   /* las últimas muestras mandadas al tap */
static uint64_t n_mrepro, n_verdict_bad, n_verdict_unknown;
static uint64_t tap_seq, tap_lost;
static uint32_t profile = SOT_PROFILE_HARDENING;
static uint64_t n_accept, n_reject, n_att, n_conns, n_egress_ok, n_egress_rej;
/* Señuelos por clase: negativa a un pedido fuera de contrato; valores de tabla a una
 * lectura atenuada; lo que contestaría quien la hizo a una escritura atenuada. Y los que
 * no pasaron el contrato de salida (no se mandaron: se contestó la negativa de siempre). */
static uint64_t n_decoy_exception, n_decoy_read, n_decoy_write, n_decoy_unsendable;
static uint64_t n_unrouted;     /* conexiones a un puerto sin slot, o a un slot ausente */
static uint64_t n_stale;        /* registros de una conexión anterior en el mismo lugar: se descartan */
static bool dirty_net, dirty_tap, dirty_status, dirty_fs;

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
    s->decoyed = n_decoy_exception + n_decoy_read + n_decoy_write;
    s->decoy_exceptions = n_decoy_exception;
    s->decoy_reads = n_decoy_read;
    s->decoy_writes = n_decoy_write;
    s->conns = n_conns;
    s->shadow_alerts = shadow_events ? shadow_events->alerts : 0;
    s->nslots = SLOT_MAX;
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        sot_merc_slot_set(s, i, slots[i].present ? slots[i].att : SOT_MERC_SLOT_ABSENT, slots[i].n_decoy);
    }
    __atomic_store_n(&s->seq, s->seq + 1, __ATOMIC_RELEASE);
    dirty_status = true;
}

/* Manda un registro de evidencia a sotfs. Sin sotfs en el sistema no hace
 * nada; con el anillo lleno (disco lento, lleno o ausente) el registro se
 * pierde y se cuenta. Nunca espera. */
static void evidence_put(uint16_t kind, const void *payload, uint32_t len)
{
    static uint8_t rec[sizeof(sot_evid_hdr_t) + SOT_MREPRO_MAX];
    sot_evid_hdr_t h = { .kind = kind, .len = len };
    if (!has_fs || len > SOT_MREPRO_MAX) return;
    memcpy(rec, &h, sizeof h);
    memcpy(rec + sizeof h, payload, len);
    if (sot_ring_put_rec(&fs_log, rec, (uint32_t)sizeof h + len)) {
        n_evidence++;
        dirty_fs = true;
    } else {
        n_evidence_lost++;
    }
}

/* Lo que mandó quien recibió un señuelo, entero, para guardar (sot/evidence.h). El evento que lo
 * acompaña en la bitácora lleva solo los primeros bytes; esto es el mensaje completo. Como toda la
 * evidencia: si no hay lugar se pierde y se cuenta, nunca espera. */
static void payload_put(uint8_t kind, uint16_t conn, uint16_t st, uint64_t event_seq, const uint8_t *msg, uint32_t len)
{
    static uint8_t rec[sizeof(sot_payload_t) + SOT_PAYLOAD_MAX];
    sot_payload_t h = { .magic = SOT_PAYLOAD_MAGIC, .slot = conns[conn].slot, .kind = kind, .conn = conn, .status = st,
                        .event_seq = event_seq, .len = len > SOT_PAYLOAD_MAX ? SOT_PAYLOAD_MAX : len };
    memcpy(rec, &h, sizeof h);
    memcpy(rec + sizeof h, msg, h.len);
    evidence_put(SOT_EVID_PAYLOAD, rec, (uint32_t)sizeof h + h.len);
}

/* Un evento a la bitácora en memoria (la que mira mercury-ui) y a la persistente. */
static void log_event(sot_mev_t *e)
{
    e->seq = events->widx;
    sot_mev_put(events, e);
    evidence_put(SOT_EVID_EVENT, e, sizeof *e);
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
        e.fc = slots[e.slot].proto->peek_function(msg, len);
    }
    log_event(&e);
    publish();
}

/* Un señuelo contestado: el evento, y lo que mandó quien lo recibió. */
static void decoyed(uint8_t kind, uint16_t id, uint16_t st, uint32_t err_at, const uint8_t *msg, uint32_t len)
{
    uint64_t seq = events->widx;        /* el número que va a tener el evento que sigue */
    event(kind, id, st, err_at, msg, len);
    payload_put(kind, id, st, seq, msg, len);
}

/* Copia un mensaje al tap de Shadow Twin, solo si el slot de la conexión
 * tiene gemelo. De un slot sin gemelo no se muestrea nada. */
static void tap_put(uint8_t dir, uint16_t conn, int st, uint32_t err_at, bool fwd, const uint8_t *msg, uint32_t len)
{
    static uint8_t rec[sizeof(sot_tap_hdr_t) + MSG_MAX];
    uint8_t slot = conns[conn].slot;
    if (!slots[slot].audited) return;
    sot_tap_hdr_t h = { .seq = tap_seq++, .dir = dir, .slot = slot, .conn = conn, .status = (uint16_t)st,
                        .forwarded = fwd, .err_at = err_at, .len = len };
    memcpy(rec, &h, sizeof h);
    memcpy(rec + sizeof h, msg, len);
    if (sot_ring_put_rec(&tap, rec, (uint32_t)sizeof h + len)) {
        dirty_tap = true;
        if (dir == SOT_TAP_REQUEST) {
            mrepro_remember(&tapped, h.seq, slot, conn, (uint16_t)st, err_at, msg, len);
        }
    } else {
        tap_lost++;         /* el tap nunca frena el camino de datos */
    }
}

/* Veredictos de Shadow Twin. Vienen de un PD que procesa respuestas de código
 * legado: se copian, se validan contra el registro y solo aportan la clase de
 * hallazgo, el veredicto del gemelo y su respuesta. Lo demás del `.mrepro` sale
 * de la muestra que este PD recuerda. */
static void pump_verdicts(void)
{
    static uint8_t rec[sizeof(sot_verdict_t) + SOT_VERDICT_REPLY_MAX];
    static uint8_t artefact[SOT_MREPRO_MAX];
    int n;
    if (!has_verdicts) return;
    while ((n = sot_ring_get_rec(&verdicts, rec, sizeof rec)) != 0) {
        sot_verdict_t v;
        if (n < (int)sizeof v) {
            n_verdict_bad++;
            continue;
        }
        memcpy(&v, rec, sizeof v);
        bool known_kind = v.differential >= SOT_MEV_SHADOW_I && v.differential <= SOT_MEV_SHADOW_TIMEOUT
                          && v.differential != SOT_MEV_SHADOW_ORACLE;
        if (!known_kind || v.reply_len > SOT_VERDICT_REPLY_MAX || v.reply_len != (uint32_t)n - sizeof v) {
            n_verdict_bad++;
            continue;
        }
        /* El contrato que dio el veredicto es el del slot de la muestra. */
        int slot = mrepro_slot_of(&tapped, v.tap_seq);
        size_t len = slot >= 0 && slot < (int)SLOT_MAX
                         ? mrepro_build(&tapped, &v, rec + sizeof v, slots[slot].proto->request_hash, artefact, sizeof artefact)
                         : 0;
        if (len == 0) {
            n_verdict_unknown++;        /* la muestra ya no se recuerda (o nunca fue de este gate) */
            continue;
        }
        n_mrepro++;
        evidence_put(SOT_EVID_MREPRO, artefact, (uint32_t)len);
    }
}

/* ------------------------------------------------------------------ */
/* Conexiones                                                          */
/* ------------------------------------------------------------------ */

static bool stream_put(sot_duplex_t *d, bool *dirty, uint8_t type, uint16_t conn, uint32_t epoch, const void *data,
                       uint32_t len)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t h = { .type = type, .conn = conn, .len = len, .epoch = epoch };
    memcpy(rec, &h, sizeof h);
    if (len) memcpy(rec + sizeof h, data, len);
    if (!sot_ring_put_rec(&d->tx, rec, (uint32_t)sizeof h + len)) return false;
    *dirty = true;
    return true;
}

static bool net_put(uint8_t type, uint16_t conn, const void *data, uint32_t len)
{
    return stream_put(&net, &dirty_net, type, conn, conns[conn].net_epoch, data, len);
}

/* Hacia el slot de la conexión `conn`, y hacia ningún otro. El slot la ve con
 * el número de su lugar dentro del cupo, no con el id global. */
static bool slot_put(uint8_t type, uint16_t conn, const void *data, uint32_t len)
{
    slot_t *s = &slots[conns[conn].slot];
    return stream_put(&s->io, &s->dirty, type, (uint16_t)(conn % L_SLOT_CONNS), conns[conn].slot_epoch, data, len);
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

/* El slot al que se enruta un puerto local, o SLOT_NONE. La correspondencia es
 * la tabla: no depende de nada que haya pasado antes. */
static uint8_t slot_for_port(uint16_t port)
{
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        if (slots[i].port == port) return (uint8_t)i;
    }
    return SLOT_NONE;
}

/* net_stack abrió la conexión `id`. El puerto y el id vienen de net_stack, que
 * no es confiable: lo peor que puede hacer con ellos es elegir el otro slot,
 * que es lo que cualquiera hace desde la red conectándose al otro puerto. Si no
 * coinciden entre sí (el id no es del cupo del slot de ese puerto) la conexión
 * se rechaza: así un id nunca ocupa un lugar del cupo de otro slot. */
static void conn_open(uint16_t id, uint32_t net_epoch, const uint8_t *payload, uint32_t len)
{
    if (id >= L_NET_CONNS) return;              /* ya lo acotó stream_get; acá queda a la vista */
    gconn_t *c = &conns[id];
    sot_stream_open_t o;
    uint8_t slot = SLOT_NONE;
    if (len >= sizeof o) {
        memcpy(&o, payload, sizeof o);
        slot = slot_for_port(o.local_port);
    }
    if (slot != id / L_SLOT_CONNS) {
        slot = SLOT_NONE;
    }
    if (c->open) {
        conn_drop(id, false, true);             /* net_stack reusó el índice: la anterior ya no existe */
    }
    if (slot == SLOT_NONE || !slots[slot].present) {
        n_unrouted++;
        stream_put(&net, &dirty_net, SOT_STREAM_CLOSE, id, net_epoch, 0, 0);
        return;
    }
    uint32_t slot_epoch = c->slot_epoch + 1;
    memset(c, 0, sizeof *c);
    c->open = true;
    c->slot = slot;
    c->net_epoch = net_epoch;
    c->slot_epoch = slot_epoch;
    n_conns++;
    slots[slot].n_conns++;
    slot_put(SOT_STREAM_OPEN, id, 0, 0);
    event(SOT_MEV_CONN_OPEN, id, 0, 0, 0, 0);
}

/* ------------------------------------------------------------------ */
/* Camino de un mensaje: delimitar, validar, atenuar, sellar           */
/* ------------------------------------------------------------------ */

/* ¿El mensaje `answer`, armado por el gate, pertenece al contrato de salida del slot? */
static bool answer_in_contract(const slot_t *s, const uint8_t *answer, size_t len)
{
    proto_response_t fields;
    uint32_t err_at;
    return s->proto->response(answer, (uint32_t)len, &fields, &err_at) == 0;
}

/* Deception: lo que no se pudo delimitar se corta igual, pero un protocolo puede contestar algo antes
 * (lo que contestaría ese servidor a un pedido que no entra). */
static void answer_unframed(uint16_t id, const uint8_t *bytes, uint32_t n)
{
    slot_t *s = &slots[conns[id].slot];
    uint8_t answer[MSG_MAX];
    size_t len = 0;
    if (profile != SOT_PROFILE_DECEPTION || !s->proto->decoy_unframed) return;
    proto_answer_t kind = s->proto->decoy_unframed(s->decoys, answer, sizeof answer, &len);
    if ((kind != PROTO_ANSWER_MESSAGE && kind != PROTO_ANSWER_LAST) || !answer_in_contract(s, answer, len)) return;
    net_put(SOT_STREAM_DATA, id, answer, (uint32_t)len);
    n_decoy_exception++;
    s->n_decoy++;
    decoyed(SOT_MEV_DECOY, id, STATUS_UNFRAMEABLE, 0, bytes, n);
}

/* El contrato rechazó el pedido: señuelo o corte, según el perfil. */
static void on_rejected(uint16_t id, int st, uint32_t err_at, const uint8_t *msg, uint32_t len)
{
    n_reject++;
    tap_put(SOT_TAP_REQUEST, id, st, err_at, false, msg, len);
    if (profile != SOT_PROFILE_DECEPTION) {
        event(SOT_MEV_REJECT, id, (uint16_t)st, err_at, msg, len);
        conn_drop(id, true, true);
        return;
    }
    /* No se revela el rechazo: el gate hace lo que la tabla del slot asigna a ese motivo
     * (una negativa, o callar como un dispositivo que descartó la trama) y sigue escuchando. */
    slot_t *s = &slots[conns[id].slot];
    uint8_t answer[MSG_MAX];
    size_t n = 0;
    proto_answer_t kind = s->proto->decoy_rejected(s->decoys, msg, len, st, err_at, answer, sizeof answer, &n);
    bool sends = kind == PROTO_ANSWER_MESSAGE || kind == PROTO_ANSWER_LAST;
    if (sends && !s->proto->reject_answers_unchecked && !answer_in_contract(s, answer, n)) {
        n_decoy_unsendable++;
        kind = PROTO_ANSWER_SILENCE;
        sends = false;
    }
    if (sends) {
        net_put(SOT_STREAM_DATA, id, answer, (uint32_t)n);
    }
    n_decoy_exception++;
    s->n_decoy++;
    decoyed(SOT_MEV_DECOY, id, (uint16_t)st, err_at, msg, len);
    if (kind == PROTO_ANSWER_LAST) {
        conn_drop(id, true, true);      /* lo que haría ese servidor: contestar y cerrar */
    }
}

/* Sella el pedido aceptado con el enlace del slot de la conexión y lo entrega.
 * Si espera respuesta tiene que haber lugar para recordarlo. */
static bool seal_and_forward(uint16_t id, const proto_request_t *q, const uint8_t *msg, uint32_t len)
{
    static uint8_t capbuf[MC_CAPSULE_MAX];
    gconn_t *c = &conns[id];
    slot_t *s = &slots[c->slot];
    bool room = !q->expects_response || c->pn < PEND_MAX;
    size_t cl = room ? mc_capsule_seal(&s->cap_tx, events->widx, msg, len, capbuf, sizeof capbuf) : 0;
    if (cl && slot_put(SOT_STREAM_DATA, id, capbuf, (uint32_t)cl)) return true;
    if (cl) {
        s->cap_tx.seq--;        /* la cápsula no salió: su número de secuencia tampoco */
    }
    return false;
}

/* Deception: contesta un pedido bien formado, que la atenuación no deja pasar,
 * con el señuelo de la tabla del slot. El señuelo tiene que pasar el mismo
 * contrato de salida que una respuesta del slot; si no pasa no se manda (y se
 * cuenta), y quien llama contesta la negativa de siempre. Si lo que haría el
 * dispositivo es no contestar, el señuelo es callar. */
static bool reply_decoy(uint16_t id, slot_t *s, const proto_request_t *q, const uint8_t *msg, uint32_t len)
{
    uint8_t answer[MSG_MAX];
    size_t n = 0;
    proto_answer_t kind = s->proto->decoy_attenuated(s->decoys, msg, len, answer, sizeof answer, &n);
    if (kind == PROTO_ANSWER_NONE || (kind == PROTO_ANSWER_MESSAGE && !answer_in_contract(s, answer, n))) {
        n_decoy_unsendable++;
        return false;
    }
    if (kind == PROTO_ANSWER_MESSAGE) {
        net_put(SOT_STREAM_DATA, id, answer, (uint32_t)n);
    }
    s->n_decoy++;
    if (q->att_class == SOT_ATT_READ) {
        n_decoy_read++;
    } else {
        n_decoy_write++;
    }
    return true;
}

/* Hardening: la negativa del protocolo a un pedido que la atenuación no deja pasar. */
static void reply_refusal(uint16_t id, const slot_t *s, const uint8_t *msg, uint32_t len)
{
    uint8_t answer[MSG_MAX];
    size_t n = 0;
    if (s->proto->refuse(msg, len, answer, sizeof answer, &n) == PROTO_ANSWER_MESSAGE) {
        net_put(SOT_STREAM_DATA, id, answer, (uint32_t)n);
    }
}

static void on_request(uint16_t id, const uint8_t *msg, uint32_t len)
{
    gconn_t *c = &conns[id];
    slot_t *s = &slots[c->slot];
    proto_request_t q;
    uint32_t err_at = 0;
    if (s->proto->answers_in_order && c->pn != 0) {
        /* El slot todavía debe la respuesta de un pedido anterior, y en este protocolo el cliente
         * asigna las respuestas por orden. Lo que el gate contestara ahora (una negativa, un
         * señuelo) llegaría antes y pasaría por la respuesta de aquel pedido. No se contesta nada y
         * no se entrega nada: se corta, en los dos perfiles. */
        n_reject++;
        s->n_session++;
        tap_put(SOT_TAP_REQUEST, id, PROTO_E_SESSION, 0, false, msg, len);
        event(SOT_MEV_REJECT, id, PROTO_E_SESSION, 0, msg, len);
        conn_drop(id, true, true);
        return;
    }
    int st = s->proto->request(msg, len, &q, &err_at);
    if (st != 0) {
        on_rejected(id, st, err_at, msg, len);
        return;
    }
    if (!(s->att & q.att_class)) {                          /* la atenuación de ESTE slot */
        n_att++;
        s->n_att++;
        tap_put(SOT_TAP_REQUEST, id, st, 0, false, msg, len);
        if (profile == SOT_PROFILE_DECEPTION && reply_decoy(id, s, &q, msg, len)) {
            decoyed(q.att_class == SOT_ATT_READ ? SOT_MEV_DECOY_READ : SOT_MEV_DECOY_WRITE, id, 0, 0, msg, len);
        } else {
            reply_refusal(id, s, msg, len);
            event(SOT_MEV_ATTENUATED, id, 0, 0, msg, len);
        }
        return;
    }
    const session_machine_t *machine = s->proto->machine;
    if (machine && !session_step(machine, &c->session, &q.step)) {
        s->n_session++;
        on_rejected(id, PROTO_E_SESSION, machine->err_at, msg, len);
        return;
    }
    if (!seal_and_forward(id, &q, msg, len)) {
        /* Sin lugar (pendientes o anillo): se corta antes que entregar a medias. */
        tap_put(SOT_TAP_REQUEST, id, st, 0, false, msg, len);
        conn_drop(id, true, true);
        return;
    }
    if (q.expects_response) {
        c->pend[(c->ph + c->pn++) % PEND_MAX] = q.correlation;
    }
    n_accept++;
    s->n_accept++;
    tap_put(SOT_TAP_REQUEST, id, st, 0, true, msg, len);
    event(SOT_MEV_ACCEPT, id, 0, 0, msg, len);
}

/* Saca de la cola el pedido que `correlation` contesta. Tiene que ser el más
 * viejo; si el protocolo admite pedidos que el legado nunca contesta, puede
 * ser uno posterior, y los anteriores se dan por no contestados. */
static bool pending_take(gconn_t *c, const gate_proto_t *proto, uint64_t correlation)
{
    uint32_t reach = proto->skips_unanswered ? c->pn : (c->pn ? 1 : 0);
    for (uint32_t i = 0; i < reach; i++) {
        if (c->pend[(c->ph + i) % PEND_MAX] == correlation) {
            c->ph = (c->ph + i + 1) % PEND_MAX;
            c->pn -= i + 1;
            return true;
        }
    }
    return false;
}

static void on_response(uint16_t id, const uint8_t *msg, uint32_t len)
{
    gconn_t *c = &conns[id];
    slot_t *s = &slots[c->slot];
    proto_response_t r;
    uint32_t err_at = 0;
    int st = s->proto->response(msg, len, &r, &err_at);
    /* La respuesta tiene que ser la de un pedido pendiente de ESTA conexión. */
    bool ok = st == 0 && pending_take(c, s->proto, r.correlation)
              && (!s->proto->machine || session_step(s->proto->machine, &c->session, &r.step));
    tap_put(SOT_TAP_RESPONSE, id, st, err_at, ok, msg, len);
    if (!ok) {
        n_egress_rej++;
        s->n_egress_rej++;
        event(SOT_MEV_EGRESS_REJECT, id, (uint16_t)st, err_at, msg, len);
        conn_drop(id, true, true);
        return;
    }
    net_put(SOT_STREAM_DATA, id, msg, len);
    n_egress_ok++;
    s->n_egress_ok++;
    event(SOT_MEV_EGRESS_OK, id, 0, 0, msg, len);
}

/* Acumula bytes en un buffer de reensamblado y entrega mensajes completos. */
static void feed(uint16_t id, bool inbound, const uint8_t *d, uint32_t len)
{
    gconn_t *c = &conns[id];
    const gate_proto_t *proto = slots[c->slot].proto;
    uint8_t *buf = inbound ? c->rx : c->tx;
    uint32_t *n = inbound ? &c->rxn : &c->txn;
    while (len && c->open) {
        uint32_t take = MSG_MAX - *n;
        if (take > len) {
            take = len;
        }
        memcpy(buf + *n, d, take);
        *n += take;
        d += take;
        len -= take;
        for (;;) {
            /* La longitud sale de un campo todavía no validado: solo se usa para cortar;
             * decidir si el mensaje es válido es trabajo del contrato. */
            int f = proto->frame(buf, *n);
            if (f == 0 && *n < MSG_MAX) break;
            if (f <= 0) {                                   /* no delimita, o no entra en un mensaje */
                if (inbound) {
                    n_reject++;
                } else {
                    n_egress_rej++;                         /* lo que el slot emite y no se deja salir se cuenta */
                    slots[c->slot].n_egress_rej++;
                }
                event(inbound ? SOT_MEV_FRAMING : SOT_MEV_EGRESS_REJECT, id, STATUS_UNFRAMEABLE, proto->length_offset, buf, *n);
                if (inbound) {
                    answer_unframed(id, buf, *n);
                }
                conn_drop(id, true, true);
                return;
            }
            uint8_t msg[MSG_MAX];
            memcpy(msg, buf, (uint32_t)f);                  /* copia privada: es la que se valida y se muestrea */
            memmove(buf, buf + f, *n - (uint32_t)f);
            *n -= (uint32_t)f;
            if (inbound) {
                on_request(id, msg, (uint32_t)f);
            } else {
                on_response(id, msg, (uint32_t)f);
            }
            if (!c->open) return;
        }
    }
}

/* Lee un registro de flujo y valida su encabezado. 0 = no hay más; -1 = hay
 * uno, mal formado, que se descarta; 1 = *h y *payload valen. */
static int stream_get(sot_duplex_t *d, uint8_t *rec, uint32_t cap, uint32_t max_conns, sot_stream_hdr_t *h,
                      const uint8_t **payload)
{
    int n = sot_ring_get_rec(&d->rx, rec, cap);
    if (n == 0) return 0;
    if (n < (int)sizeof *h) return -1;
    memcpy(h, rec, sizeof *h);
    if (h->conn >= max_conns || h->len > (uint32_t)n - sizeof *h) return -1;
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
    while ((got = stream_get(&net, rec, sizeof rec, L_NET_CONNS, &h, &payload)) != 0) {
        if (got < 0) continue;
        gconn_t *c = &conns[h.conn];
        if (h.type == SOT_STREAM_OPEN) {
            conn_open(h.conn, h.epoch, payload, h.len);
        } else if (!c->open) {
            continue;                           /* ya cerrada: llegó tarde */
        } else if (h.epoch != c->net_epoch) {
            n_stale++;
        } else if (h.type == SOT_STREAM_DATA) {
            feed(h.conn, true, payload, h.len);
        } else if (h.type == SOT_STREAM_CLOSE) {
            conn_drop(h.conn, false, true);
        }
    }
}

/* Lo que llega del slot `index`. El número de conexión que trae es un lugar de
 * SU cupo: se traduce al id global de ese cupo y de ningún otro, así que no
 * hay registro de un slot que alcance una conexión ajena. Y si trae la época de
 * una conexión que ya terminó, tampoco alcanza a la que ocupa hoy ese lugar. */
static void pump_slot(uint8_t index)
{
    static uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    slot_t *s = &slots[index];
    sot_stream_hdr_t h;
    const uint8_t *payload;
    int got;
    if (!s->present) return;
    while ((got = stream_get(&s->io, rec, sizeof rec, L_SLOT_CONNS, &h, &payload)) != 0) {
        if (got < 0) continue;
        uint16_t id = (uint16_t)(index * L_SLOT_CONNS + h.conn);
        if (!conns[id].open) continue;          /* ya cerrada: llegó tarde */
        if (h.epoch != conns[id].slot_epoch) {
            n_stale++;
        } else if (h.type == SOT_STREAM_DATA) {
            feed(id, false, payload, h.len);
        } else if (h.type == SOT_STREAM_CLOSE) {
            conn_drop(id, true, false);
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
    log_event(&e);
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

/* Cuántos lugares de su cupo tiene ocupados un slot en este momento. */
static unsigned slot_open_conns(const slot_t *s)
{
    unsigned base = (unsigned)(s - slots) * L_SLOT_CONNS;
    unsigned open = 0;
    for (unsigned i = 0; i < L_SLOT_CONNS; i++) {
        open += conns[base + i].open ? 1u : 0u;
    }
    return open;
}

/* El renglón de un slot en el estado general. */
static void say_slot_row(const slot_t *s)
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
    say(" | contrato ");
    say(s->proto->name);
    say_field(" | aceptados ", s->n_accept);
    say_field(" | cupo ", slot_open_conns(s));
    say_field("/", L_SLOT_CONNS);
}

/* Todo lo de un slot (`mercury status slot<n>`). */
static void ctl_slot_status(const slot_t *s)
{
    say_slot_row(s);
    if (!s->present) return;
    say_field("\nconexiones ", s->n_conns);
    say_field(" | atenuados ", s->n_att);
    say_field(" | capsulas ", s->cap_tx.seq);
    say_field("\nsalida: ok ", s->n_egress_ok);
    say_field(" | bloqueadas ", s->n_egress_rej);
    say("\nclave ");
    say(s->key_ephemeral ? "EFIMERA PUBLICA" : "local");
    say(s->audited ? " | con gemelo" : " | sin gemelo");
    say("\nsesion: ");
    if (s->proto->machine) {
        say(s->proto->machine->name);
        say_field(" | fuera de secuencia ", s->n_session);
    } else {
        say("cada mensaje se juzga solo");
    }
    say_field("\nsenuelos ", s->n_decoy);
    say(" | tabla de senuelos: ");
    say(s->proto->decoys_name(s->decoys));
}

/* Los contratos en uso: una vez cada protocolo, aunque lo declare más de un slot. */
static void say_contracts(void)
{
    say("\ncontratos (comic, backend C): ");
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        bool repeated = false;
        for (unsigned j = 0; j < i; j++) {
            repeated = repeated || slots[j].proto == slots[i].proto;
        }
        if (repeated) continue;
        say(i ? "; " : "");
        say(slots[i].proto->contracts);
    }
}

/* `which`: 0, el estado general; n, el detalle del slot n - 1. */
static void ctl_status(uint32_t which)
{
    if (which > SLOT_MAX) {
        resp.status = SOT_CTL_EINVAL;
        say("no hay tal slot");
        return;
    }
    if (which > 0) {
        ctl_slot_status(&slots[which - 1]);
        return;
    }
    say("perfil ");
    say(profile ? "deception" : "hardening");
    say(" | atenuacion slot0 ");
    say(attenuation_name(slots[0].att, true));
    say_contracts();
    say_field("\nconexiones ", n_conns);
    say_field(" | aceptados ", n_accept);
    say_field(" | rechazados ", n_reject);
    say_field(" | atenuados ", n_att);
    say_field(" | senuelos ", n_decoy_exception + n_decoy_read + n_decoy_write);
    say_field("\nsenuelos (deception): excepciones ", n_decoy_exception);
    say_field(" | lecturas de tabla ", n_decoy_read);
    say_field(" | escrituras con eco ", n_decoy_write);
    say_field(" | no enviables ", n_decoy_unsendable);
    say_field("\nsalida: ok ", n_egress_ok);
    say_field(" | bloqueadas ", n_egress_rej);
    say_field(" | sin slot ", n_unrouted);
    say_field(" | de conexiones anteriores ", n_stale);
    for (unsigned i = 0; i < SLOT_MAX; i++) {
        say_slot_row(&slots[i]);
    }
    say("\nfirma de capsulas: Ed25519, una clave y una secuencia por slot");
    say_field("\nmuestras al shadow ", tap_seq);
    say_field(" (perdidas ", tap_lost);
    say(")");
    if (has_fs) {
        say_field("\nevidencia a sotfs ", n_evidence);
        say_field(" (perdidas ", n_evidence_lost);
        say(")");
    } else {
        say("\nsin sotfs en este sistema: nada se persiste");
    }
    say_field("\n.mrepro armados ", n_mrepro);
    say_field(" | veredictos mal formados ", n_verdict_bad);
    say_field(" | sin su muestra ", n_verdict_unknown);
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
            ctl_status(q.arg[0]);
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
    if (dirty_fs) {
        dirty_fs = false;
        microkit_notify(CH_FS);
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
    memcpy(s->cap_tx.grammar_hash, s->proto->request_hash, 32);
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
    has_verdicts = shadow_verdict_vaddr != 0;
    if (has_verdicts) {
        sot_ring_attach(&verdicts, (void *)shadow_verdict_vaddr, L_VERDICT_RING);
    }
    /* sotfs, lo mismo: si el SDF no lo tiene, su anillo no está mapeado y no se le avisa. */
    has_fs = fs_log_vaddr != 0;
    if (has_fs) {
        sot_ring_init(&fs_log, (void *)fs_log_vaddr, L_FS_LOG_RING);
    }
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
        pump_verdicts();    /* shadow avisó: hay alertas nuevas y, quizá, veredictos */
        publish();
    } else {
        for (unsigned i = 0; i < SLOT_MAX; i++) {
            if (slots[i].present && ch == slots[i].ch) {
                pump_slot((uint8_t)i);
            }
        }
    }
    flush_notifications();
}
