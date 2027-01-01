/* SPDX-License-Identifier: MIT
 * Prueba de host de mercury/gate/gate.c: la separación entre slots y el
 * despacho por protocolo.
 *
 * Compila el gate real (el mismo gate.c del sistema, con los reconocedores y
 * las claves que genera el build) contra un doble mínimo de Microkit
 * (tests/host/stubs/) y hace de todos sus vecinos por los mismos anillos:
 * net_stack, los tres slots, sotsh_orch y el lector del tap.
 *
 * Qué comprueba, y por qué acá: en QEMU los slots se portan bien. Que un slot
 * comprometido no pueda tocar las conexiones de otro, que cada enlace firme
 * con su clave y lleve su secuencia, que la atenuación de uno no alcance al
 * otro, y que llenar el cupo de conexiones de uno no le quite lugar al otro,
 * solo se puede mirar haciendo de slot hostil y de net_stack.
 *
 * Desde v0.4 el slot 2 habla DNP3 y los otros dos Modbus/TCP. Lo que se
 * comprueba de eso: que los mismos bytes reciben el veredicto del contrato del
 * slot al que llegan, la atenuación propia de DNP3 (función por función), la
 * correlación de sus respuestas, y que cada negativa y cada señuelo que arma el
 * gate es, byte a byte, la trama que arma una implementación independiente
 * (tests/dnp3_test_frames.py), con sus CRC.
 *
 * uso: gate_test            los tres slots presentes, con sotfs
 *      gate_test sin-slot1  solo el slot 0: el 1, el 2 y sotfs ausentes (como en un SDF que no los mapea)
 *
 * Límite: es el código del gate, no su PD. Lo que depende del SDF (quién mapea
 * qué, por qué canal llega cada notificación) lo comprueba tests/check_sdf.py.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <microkit.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include <sot/stream.h>
#include <sot/mercury_status.h>
#include <sot/shadow_tap.h>
#include <sot/mercury_events.h>
#include <sot/evidence.h>
#include <sot/verdict.h>
#include "layout.h"
#include "capsule.h"
#define MC_LINK_NAMED_ONLY
#include "gate_slot0_pk.h"
#include "gate_slot1_pk.h"
#include "gate_slot2_pk.h"
#include "gate_slot3_pk.h"
#include "gate_slot4_pk.h"
#include "gate_slot5_pk.h"
#include "gate_slot6_pk.h"
#include "modbus_tcp_request.h"
#include "modbus_tcp_response.h"
#include "dnp3_request.h"
#include "dnp3_test_frames.h"
#include "proto.h"
#include "resp_request.h"
#include "resp_wire.h"
#include "http_request.h"
#include "http_wire.h"

/* Lo que el gate exporta como PD. */
extern uintptr_t net_vaddr, slot0_vaddr, slot1_vaddr, slot2_vaddr, slot3_vaddr, slot4_vaddr, slot5_vaddr, slot6_vaddr, tap_vaddr, ctl_vaddr, status_vaddr, events_vaddr,
    shadow_events_vaddr, fs_log_vaddr, shadow_verdict_vaddr;
void init(void);
void notified(microkit_channel ch);

/* Canales del gate en el SDF (mercury/gate/gate.c). */
enum { CH_NET = 1, CH_SHADOW = 2, CH_SLOT0 = 3, CH_SHELL = 4, CH_COMPOSITOR = 5, CH_UI = 6, CH_SLOT1 = 7, CH_FS = 8,
       CH_SLOT2 = 9, CH_SLOT3 = 10, CH_SLOT4 = 11, CH_SLOT5 = 12, CH_SLOT6 = 13 };

unsigned stub_notified[STUB_MAX_CHANNELS];

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

static const uint8_t READ_0_2[] = { 0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2 };
static const uint8_t READ_RESPONSE[] = { 0, 1, 0, 0, 0, 7, 1, 3, 4, 0, 0, 0, 1 };
static const uint8_t WRITE_100[] = { 0, 2, 0, 0, 0, 6, 1, 6, 0, 0x64, 0x0a, 0xbc };
static const uint8_t ILLEGAL_FUNCTION[] = { 0, 2, 0, 0, 0, 3, 1, 0x86, 1 };

/* ------------------------------------------------------------------ */
/* Los vecinos del gate                                                */
/* ------------------------------------------------------------------ */

#define NSLOTS 7
static sot_duplex_t net_end, slot_end[NSLOTS], shell_end;
static sot_ring_t tap_end;
static sot_ring_t fs_end;           /* la prueba hace de sotfs: consume la evidencia */
static sot_ring_t verdict_end;      /* y de mercury_shadow: produce veredictos */
static mc_capsule_ctx_t slot_rx[NSLOTS];
/* Las épocas (sot/stream.h), como las lleva cada vecino: net_stack le pone una a cada conexión
 * que abre; un slot repite la que le llegó en el OPEN. */
static uint32_t net_epoch[L_NET_CONNS + 1], slot_epoch[NSLOTS][SOT_STREAM_MAX_CONNS];

typedef struct record {
    int got;                    /* 0 = no había nada */
    sot_stream_hdr_t header;
    uint8_t payload[SOT_STREAM_CHUNK];
} record_t;

/* La época vigente de la conexión `conn` para quien está en el extremo `end`. */
static uint32_t *epoch_of(const sot_duplex_t *end, uint16_t conn)
{
    static uint32_t none;
    if (end == &net_end) return conn <= L_NET_CONNS ? &net_epoch[conn] : &none;
    return conn < SOT_STREAM_MAX_CONNS ? &slot_epoch[end - slot_end][conn] : &none;
}

static void send_record_of(sot_duplex_t *end, microkit_channel gate_channel, uint8_t type, uint16_t conn, uint32_t epoch,
                           const void *data, uint32_t len)
{
    uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t header = { .type = type, .conn = conn, .len = len, .epoch = epoch };
    memcpy(rec, &header, sizeof header);
    if (len) {
        memcpy(rec + sizeof header, data, len);
    }
    sot_ring_put_rec(&end->tx, rec, (uint32_t)sizeof header + len);
    notified(gate_channel);
}

static void send_record(sot_duplex_t *end, microkit_channel gate_channel, uint8_t type, uint16_t conn,
                        const void *data, uint32_t len)
{
    send_record_of(end, gate_channel, type, conn, *epoch_of(end, conn), data, len);
}

static record_t take_record(sot_duplex_t *end)
{
    uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    record_t r;
    memset(&r, 0, sizeof r);
    int n = sot_ring_get_rec(&end->rx, rec, sizeof rec);
    if (n < (int)sizeof r.header) return r;
    r.got = 1;
    memcpy(&r.header, rec, sizeof r.header);
    memcpy(r.payload, rec + sizeof r.header, r.header.len);
    if (r.header.type == SOT_STREAM_OPEN) {
        *epoch_of(end, r.header.conn) = r.header.epoch;
    }
    return r;
}

static void net_open(uint16_t conn, uint16_t port)
{
    sot_stream_open_t o = { .peer_ip = 0x0100007f, .peer_port = 40000, .local_port = port };
    ++*epoch_of(&net_end, conn);
    send_record(&net_end, CH_NET, SOT_STREAM_OPEN, conn, &o, sizeof o);
}

static void net_data(uint16_t conn, const uint8_t *msg, uint32_t len)
{
    send_record(&net_end, CH_NET, SOT_STREAM_DATA, conn, msg, len);
}

static const microkit_channel slot_channel[NSLOTS] = { CH_SLOT0, CH_SLOT1, CH_SLOT2, CH_SLOT3, CH_SLOT4, CH_SLOT5, CH_SLOT6 };

/* El id global (el que usan net_stack y el gate) del lugar `place` del cupo de `slot`. */
static uint16_t net_id(int slot, unsigned place)
{
    return (uint16_t)(slot * L_SLOT_CONNS + place);
}

#define S0 net_id(0, 0)     /* la primera conexión del slot 0 */
#define S1 net_id(1, 0)     /* la primera conexión del slot 1 */
#define S2 net_id(2, 0)     /* la primera conexión del slot 2 (DNP3) */
#define S3 net_id(3, 0)     /* la primera conexión del slot 3 (RESP) */
#define S5 net_id(5, 0)     /* la primera conexión del slot 5 (HTTP) */

static void slot_send(int slot, uint8_t type, uint16_t conn, const uint8_t *msg, uint32_t len)
{
    send_record(&slot_end[slot], slot_channel[slot], type, conn, msg, len);
}

/* Abre una cápsula como lo haría el slot `slot`: con SU clave y SU identidad. */
static int open_as(int slot, const record_t *r, const uint8_t **payload, size_t *len)
{
    return mc_capsule_open(&slot_rx[slot], r->payload, r->header.len, payload, len);
}

static const char *ask_gate(uint16_t op, uint32_t a0, uint32_t a1)
{
    static sot_ctl_resp_t resp;
    sot_ctl_req_t q = { .op = op, .seq = 1, .arg = { a0, a1, 0, 0 } };
    sot_ring_put_rec(&shell_end.tx, &q, sizeof q);
    notified(CH_SHELL);
    int n = sot_ring_get_rec(&shell_end.rx, &resp, sizeof resp);
    if (n < (int)SOT_CTL_RESP_HDR) return "";
    resp.text[resp.len < SOT_CTL_TEXT_MAX ? resp.len : SOT_CTL_TEXT_MAX - 1] = 0;
    return resp.text;
}

/* ------------------------------------------------------------------ */
/* Montaje                                                             */
/* ------------------------------------------------------------------ */

static void *region(size_t bytes)
{
    void *p = calloc(1, bytes);
    if (!p) {
        exit(2);
    }
    return p;
}

static void receiver(mc_capsule_ctx_t *rx, const char *node, const uint8_t *public_key, const uint8_t *contract)
{
    memset(rx, 0, sizeof *rx);
    mc_node_id(node, rx->self_id);
    mc_node_id("sotos/pd/mercury_gate", rx->peer_id);
    memcpy(rx->grammar_hash, contract, 32);
    rx->link_public = public_key;
}

static void setup(bool with_others)
{
    void *net = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot0 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot1 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot2 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot3 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot4 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot5 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot6 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *ctl = region(SOT_DUPLEX_SPAN(L_CTL_RING));
    void *tap = region(L_TAP_RING + SOT_RING_ACK_BYTES);
    void *fs_log = region(L_FS_LOG_RING + SOT_RING_ACK_BYTES);
    void *verdict = region(L_VERDICT_RING + SOT_RING_ACK_BYTES);
    net_vaddr = (uintptr_t)net;
    slot0_vaddr = (uintptr_t)slot0;
    slot1_vaddr = with_others ? (uintptr_t)slot1 : 0;
    slot2_vaddr = with_others ? (uintptr_t)slot2 : 0;
    slot3_vaddr = with_others ? (uintptr_t)slot3 : 0;
    slot4_vaddr = with_others ? (uintptr_t)slot4 : 0;
    slot5_vaddr = with_others ? (uintptr_t)slot5 : 0;
    slot6_vaddr = with_others ? (uintptr_t)slot6 : 0;
    fs_log_vaddr = with_others ? (uintptr_t)fs_log : 0;
    shadow_verdict_vaddr = (uintptr_t)verdict;
    sot_ring_init(&verdict_end, verdict, L_VERDICT_RING);
    ctl_vaddr = (uintptr_t)ctl;
    tap_vaddr = (uintptr_t)tap;
    status_vaddr = (uintptr_t)region(0x1000);
    events_vaddr = (uintptr_t)region(L_EVENTS_SIZE);
    shadow_events_vaddr = (uintptr_t)region(L_EVENTS_SIZE);
    init();
    /* Cada vecino es el otro extremo de su par: net_stack y sotsh son A, los slots son B. */
    sot_duplex_open(&net_end, net, L_STREAM_RING, 0);
    sot_duplex_open(&slot_end[0], slot0, L_STREAM_RING, 1);
    sot_duplex_open(&slot_end[1], slot1, L_STREAM_RING, 1);
    sot_duplex_open(&slot_end[2], slot2, L_STREAM_RING, 1);
    sot_duplex_open(&slot_end[3], slot3, L_STREAM_RING, 1);
    sot_duplex_open(&slot_end[4], slot4, L_STREAM_RING, 1);
    sot_duplex_open(&slot_end[5], slot5, L_STREAM_RING, 1);
    sot_duplex_open(&slot_end[6], slot6, L_STREAM_RING, 1);
    sot_duplex_open(&shell_end, ctl, L_CTL_RING, 0);
    sot_ring_attach(&tap_end, tap, L_TAP_RING);
    sot_ring_attach(&fs_end, fs_log, L_FS_LOG_RING);
    receiver(&slot_rx[0], "sotos/slot/0", mc_gate_slot0_public, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH);
    receiver(&slot_rx[1], "sotos/slot/1", mc_gate_slot1_public, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH);
    receiver(&slot_rx[2], "sotos/slot/2", mc_gate_slot2_public, DNP3_REQUEST_V2_GRAMMAR_HASH);
    receiver(&slot_rx[3], "sotos/slot/3", mc_gate_slot3_public, RESP_REQUEST_V1_GRAMMAR_HASH);
    receiver(&slot_rx[4], "sotos/slot/4", mc_gate_slot4_public, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH);
    receiver(&slot_rx[5], "sotos/slot/5", mc_gate_slot5_public, HTTP_REQUEST_V1_GRAMMAR_HASH);
    receiver(&slot_rx[6], "sotos/slot/6", mc_gate_slot6_public, HTTP_REQUEST_V1_GRAMMAR_HASH);
}

/* ------------------------------------------------------------------ */
/* Casos                                                               */
/* ------------------------------------------------------------------ */

static void test_routing_by_port(void)
{
    net_open(S0, L_SLOT0_PORT);
    record_t a = take_record(&slot_end[0]);
    CHECK(a.got && a.header.type == SOT_STREAM_OPEN && a.header.conn == 0, "una conexion a :502 se abre en el slot 0");
    CHECK(!take_record(&slot_end[1]).got, "y el slot 1 no se entera");
    net_open(S1, L_SLOT1_PORT);
    record_t b = take_record(&slot_end[1]);
    CHECK(b.got && b.header.type == SOT_STREAM_OPEN && b.header.conn == 0,
          "una conexion a :5020 se abre en el slot 1, que la ve como la primera de SU cupo");
    CHECK(!take_record(&slot_end[0]).got, "y el slot 0 no se entera");
    net_open(net_id(0, 2), 8081);
    record_t refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE && refused.header.conn == net_id(0, 2),
          "una conexion a un puerto sin slot se cierra hacia la red");
    CHECK(!take_record(&slot_end[0]).got && !take_record(&slot_end[1]).got, "y no llega a ningun slot");
}

static void test_links_are_separate(void)
{
    const uint8_t *payload;
    size_t len;
    net_data(S0, READ_0_2, sizeof READ_0_2);
    record_t to0 = take_record(&slot_end[0]);
    CHECK(to0.got && to0.header.type == SOT_STREAM_DATA && !take_record(&slot_end[1]).got,
          "el pedido de la conexion del slot 0 sale solo por el anillo del slot 0");
    mc_capsule_ctx_t wrong = slot_rx[1];
    CHECK(open_as(1, &to0, &payload, &len) != MC_CAP_OK, "su capsula no abre con la clave ni la identidad del slot 1");
    slot_rx[1] = wrong;
    /* Con la identidad del slot 0 pero la clave del otro enlace tampoco. */
    mc_capsule_ctx_t mixed = slot_rx[0];
    mixed.link_public = mc_gate_slot1_public;
    CHECK(mc_capsule_open(&mixed, to0.payload, to0.header.len, &payload, &len) == MC_CAP_E_AUTH,
          "ni con la clave publica del enlace del slot 1: las firmas son de enlaces distintos");
    CHECK(open_as(0, &to0, &payload, &len) == MC_CAP_OK && len == sizeof READ_0_2
          && !memcmp(payload, READ_0_2, len), "con la del slot 0 abre y trae el pedido intacto");

    /* Secuencias independientes: la primera cápsula de cada enlace lleva el número 0. */
    net_data(S1, READ_0_2, sizeof READ_0_2);
    record_t to1 = take_record(&slot_end[1]);
    CHECK(to1.got && open_as(1, &to1, &payload, &len) == MC_CAP_OK && slot_rx[1].seq == 1,
          "la primera capsula del slot 1 lleva la secuencia 0 aunque el slot 0 ya recibio una");
    CHECK(slot_rx[0].seq == 1, "y la secuencia del slot 0 no se movio por el trafico del slot 1");
}

static void test_attenuation_per_slot(void)
{
    const char *answer = ask_gate(SOT_CTL_ATTENUATE, 1, SOT_ATT_READ);
    CHECK(strstr(answer, "slot1") && strstr(answer, "solo lectura"), "el operador atenua el slot 1 a solo lectura");
    while (take_record(&net_end).got) {
    }
    net_data(S1, WRITE_100, sizeof WRITE_100);
    record_t reply = take_record(&net_end);
    CHECK(reply.got && reply.header.conn == S1 && reply.header.len == sizeof ILLEGAL_FUNCTION
          && !memcmp(reply.payload, ILLEGAL_FUNCTION, sizeof ILLEGAL_FUNCTION),
          "una escritura hacia el slot 1 la contesta el gate con una excepcion");
    CHECK(!take_record(&slot_end[1]).got, "y no llega al slot 1");
    net_data(S0, WRITE_100, sizeof WRITE_100);
    record_t passed = take_record(&slot_end[0]);
    const uint8_t *payload;
    size_t len;
    CHECK(passed.got && open_as(0, &passed, &payload, &len) == MC_CAP_OK && !memcmp(payload, WRITE_100, len),
          "la misma escritura hacia el slot 0 pasa: su atenuacion es otra");
    const sot_merc_status_t *page = (const sot_merc_status_t *)status_vaddr;
    CHECK(page->nslots == L_SLOT_COUNT && page->slot_attenuation[0] == (SOT_ATT_READ | SOT_ATT_WRITE)
          && page->slot_attenuation[1] == SOT_ATT_READ && page->attenuation == (SOT_ATT_READ | SOT_ATT_WRITE),
          "la pagina de estado publica la atenuacion de cada slot");
    CHECK(strstr(ask_gate(SOT_CTL_ATTENUATE, L_SLOT_COUNT, SOT_ATT_READ), "invalidos") != NULL, "atenuar un slot que no existe se rechaza");
    ask_gate(SOT_CTL_ATTENUATE, 1, SOT_ATT_READ | SOT_ATT_WRITE);
}

/* El slot 1 hace de slot comprometido. Los dos slots tienen abierta "la
 * conexión 0" de su cupo y cada uno tiene un pedido pendiente en ella. Lo que
 * el slot 1 mande con ese número es, por construcción, de SU conexión: no hay
 * número que nombre la del slot 0. */
static void test_slot_cannot_touch_foreign_connection(void)
{
    while (take_record(&net_end).got) {
    }
    slot_send(1, SOT_STREAM_DATA, 0, READ_RESPONSE, sizeof READ_RESPONSE);
    record_t own = take_record(&net_end);
    CHECK(own.got && own.header.conn == S1 && !take_record(&net_end).got,
          "una respuesta del slot 1 con el numero 0 sale por SU conexion y por ninguna otra");
    slot_send(1, SOT_STREAM_CLOSE, 0, NULL, 0);
    record_t closed = take_record(&net_end);
    CHECK(closed.got && closed.header.type == SOT_STREAM_CLOSE && closed.header.conn == S1
          && !take_record(&slot_end[0]).got, "y un cierre del slot 1 corta la suya, no la del slot 0");
    for (unsigned place = 0; place < SOT_STREAM_MAX_CONNS; place++) {
        slot_send(1, SOT_STREAM_CLOSE, (uint16_t)place, NULL, 0);
        slot_send(1, SOT_STREAM_DATA, (uint16_t)place, READ_RESPONSE, sizeof READ_RESPONSE);
    }
    CHECK(!take_record(&net_end).got && !take_record(&slot_end[0]).got,
          "ningun numero de conexion que mande el slot 1 alcanza una conexion del slot 0");
    /* La conexión del slot 0 sigue viva y su pedido pendiente es el primero: el slot 0 lo contesta. */
    slot_send(0, SOT_STREAM_DATA, 0, READ_RESPONSE, sizeof READ_RESPONSE);
    record_t out = take_record(&net_end);
    CHECK(out.got && out.header.conn == S0 && out.header.len == sizeof READ_RESPONSE
          && !memcmp(out.payload, READ_RESPONSE, sizeof READ_RESPONSE),
          "la respuesta del slot 0 por su propia conexion si sale");
    net_open(S1, L_SLOT1_PORT);
    take_record(&slot_end[1]);
}

static void test_tap_only_audited_slot(void)
{
    uint8_t rec[sizeof(sot_tap_hdr_t) + 512];
    int samples = 0;
    int from_slot1 = 0;
    int n;
    while ((n = sot_ring_get_rec(&tap_end, rec, sizeof rec)) > 0) {
        sot_tap_hdr_t h;
        memcpy(&h, rec, sizeof h);
        samples++;
        from_slot1 += h.slot != 0;
    }
    CHECK(samples >= 3, "el tap de Shadow Twin recibio las muestras del slot 0");
    CHECK(from_slot1 == 0, "y ninguna del slot 1, que no tiene gemelo");
}

static void test_notifications(void)
{
    memset(stub_notified, 0, sizeof stub_notified);
    net_data(S1, READ_0_2, sizeof READ_0_2);
    CHECK(stub_notified[CH_SLOT1] == 1 && stub_notified[CH_SLOT0] == 0,
          "un pedido para el slot 1 notifica el canal del slot 1 y no el del slot 0");
    take_record(&slot_end[1]);
}

/* La evidencia que el gate manda a sotfs: cada evento de su bitácora, tal cual. */
static void test_evidence_to_sotfs(void)
{
    const sot_mev_log_t *log = (const sot_mev_log_t *)events_vaddr;
    uint8_t rec[sizeof(sot_evid_hdr_t) + SOT_MREPRO_MAX];
    uint64_t received = 0;
    int mismatched = 0;
    int n;
    CHECK(stub_notified[CH_FS] > 0, "el gate avisa a sotfs por su canal");
    while ((n = sot_ring_get_rec(&fs_end, rec, sizeof rec)) > 0) {
        sot_evid_hdr_t h;
        sot_mev_t e;
        memcpy(&h, rec, sizeof h);
        mismatched += h.kind != SOT_EVID_EVENT || h.len != sizeof e || (size_t)n != sizeof h + sizeof e;
        memcpy(&e, rec + sizeof h, sizeof e);
        mismatched += e.seq != received || memcmp(&e, &log->ev[received % log->cap], sizeof e) != 0;
        received++;
    }
    CHECK(received == log->widx && received >= 8, "sotfs recibe un registro por cada evento de la bitacora de la frontera");
    CHECK(mismatched == 0, "y cada uno es el evento tal cual, con su secuencia");

    /* sotfs deja de consumir (disco lento, lleno o caído): el anillo se llena, el gate
     * cuenta lo que pierde y el tráfico sigue pasando. */
    uint64_t before = log->widx;
    for (int i = 0; i < 400; i++) {
        ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);    /* cada cambio de perfil es un evento */
    }
    CHECK(log->widx == before + 400, "con sotfs sin consumir, el gate sigue registrando eventos en memoria");
    const char *evidence = strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "evidencia a sotfs ");
    unsigned long delivered = 0, lost = 0;
    CHECK(evidence && sscanf(evidence, "evidencia a sotfs %lu (perdidas %lu)", &delivered, &lost) == 2
          && lost > 0 && delivered + lost == log->widx, "y cuenta la evidencia que no pudo entregar: entregada + perdida = eventos");
    net_open(S0, L_SLOT0_PORT);
    while (take_record(&slot_end[0]).got) {
    }
    net_data(S0, READ_0_2, sizeof READ_0_2);
    record_t passed = take_record(&slot_end[0]);
    CHECK(passed.got && passed.header.type == SOT_STREAM_DATA, "mientras tanto un pedido valido llega a su slot: persistir no frena la frontera");
    while (sot_ring_get_rec(&fs_end, rec, sizeof rec) > 0) {
    }
}

static const uint8_t BAD_PROTOCOL[] = { 0, 4, 0, 1, 0, 6, 1, 3, 0, 0, 0, 2 };   /* Protocol ID = 1: fuera de contrato */
static const uint8_t TWIN_REPLY[] = { 0, 4, 0, 0, 0, 7, 1, 3, 4, 0, 0, 0, 1 };

/* La secuencia en el tap de la última muestra que mandó el gate. */
static uint64_t last_tap_seq(void)
{
    uint8_t rec[sizeof(sot_tap_hdr_t) + 512];
    sot_tap_hdr_t h = { .seq = ~0ull };
    while (sot_ring_get_rec(&tap_end, rec, sizeof rec) > 0) {
        memcpy(&h, rec, sizeof h);
    }
    return h.seq;
}

/* La prueba hace de mercury_shadow: manda un veredicto y avisa al gate. */
static void shadow_says(uint64_t tap_seq, uint8_t kind, uint16_t twin_status, const uint8_t *reply, uint32_t reply_len,
                        uint32_t declared_len)
{
    uint8_t rec[sizeof(sot_verdict_t) + SOT_VERDICT_REPLY_MAX];
    sot_verdict_t v = { .tap_seq = tap_seq, .differential = kind, .twin_status = twin_status, .reply_len = declared_len };
    memcpy(rec, &v, sizeof v);
    memcpy(rec + sizeof v, reply, reply_len);
    sot_ring_put_rec(&verdict_end, rec, (uint32_t)sizeof v + reply_len);
    notified(CH_SHADOW);
}

/* El `.mrepro`: la entrada y el veredicto del contrato los pone el gate; de
 * Shadow Twin, solo lo que hizo el gemelo. */
static void test_mrepro(void)
{
    uint8_t rec[sizeof(sot_evid_hdr_t) + SOT_MREPRO_MAX];
    sot_evid_hdr_t h;
    sot_mrepro_t m;
    net_open(S0, L_SLOT0_PORT);
    net_data(S0, BAD_PROTOCOL, sizeof BAD_PROTOCOL);        /* el contrato lo rechaza y la muestra va al tap */
    uint64_t seq = last_tap_seq();
    while (sot_ring_get_rec(&fs_end, rec, sizeof rec) > 0) {
    }
    shadow_says(seq, SOT_MEV_SHADOW_I, SOT_TWIN_ACCEPTED, TWIN_REPLY, sizeof TWIN_REPLY, sizeof TWIN_REPLY);
    int n = sot_ring_get_rec(&fs_end, rec, sizeof rec);
    memcpy(&h, rec, sizeof h);
    memcpy(&m, rec + sizeof h, sizeof m);
    const uint8_t *input = rec + sizeof h + sizeof m;
    CHECK(n == (int)(sizeof h + sizeof m + sizeof BAD_PROTOCOL + sizeof TWIN_REPLY) && h.kind == SOT_EVID_MREPRO
          && h.len == (uint32_t)n - sizeof h, "un veredicto Tipo I produce un registro .mrepro hacia sotfs");
    CHECK(m.magic == SOT_MREPRO_MAGIC && m.slot == 0 && m.conn == S0 && m.tap_seq == seq && m.differential == SOT_MEV_SHADOW_I,
          "con el slot, la conexion y la secuencia de la muestra que recordaba el gate");
    CHECK(m.contract_status == COMIC_E_CONST && m.contract_err_at == 2 && m.twin_status == SOT_TWIN_ACCEPTED,
          "el veredicto del contrato (rechazo, y donde) y el del gemelo (acepto)");
    CHECK(m.input_len == sizeof BAD_PROTOCOL && !memcmp(input, BAD_PROTOCOL, sizeof BAD_PROTOCOL),
          "la entrada cruda, byte a byte, de la copia del gate");
    CHECK(m.reply_len == sizeof TWIN_REPLY && !memcmp(input + m.input_len, TWIN_REPLY, sizeof TWIN_REPLY)
          && !memcmp(m.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32), "la respuesta del gemelo y la identidad del contrato");

    /* Shadow Twin no es de confianza para esto: lo que no cierra se descarta y se cuenta. */
    shadow_says(seq + 1000, SOT_MEV_SHADOW_I, SOT_TWIN_ACCEPTED, TWIN_REPLY, sizeof TWIN_REPLY, sizeof TWIN_REPLY);
    shadow_says(seq, SOT_MEV_SHADOW_I, SOT_TWIN_ACCEPTED, TWIN_REPLY, sizeof TWIN_REPLY, sizeof TWIN_REPLY + 40);
    shadow_says(seq, SOT_MEV_ACCEPT, SOT_TWIN_ACCEPTED, TWIN_REPLY, sizeof TWIN_REPLY, sizeof TWIN_REPLY);
    shadow_says(seq, SOT_MEV_SHADOW_ORACLE, SOT_TWIN_ACCEPTED, TWIN_REPLY, 0, 0);
    CHECK(sot_ring_get_rec(&fs_end, rec, sizeof rec) == 0, "un veredicto de una muestra desconocida, con longitud falsa o de otra clase no produce nada");
    const char *status = ask_gate(SOT_CTL_STATUS, 0, 0);
    CHECK(strstr(status, ".mrepro armados 1 | veredictos mal formados 3 | sin su muestra 1") != NULL, "y el gate cuenta cada caso");

    /* La memoria de muestras es acotada: pasadas MREPRO_REMEMBERED, la vieja ya no está. */
    for (int i = 0; i < 20; i++) {
        net_open(S0, L_SLOT0_PORT);
        net_data(S0, BAD_PROTOCOL, sizeof BAD_PROTOCOL);
    }
    uint64_t newest = last_tap_seq();
    while (sot_ring_get_rec(&fs_end, rec, sizeof rec) > 0) {
    }
    shadow_says(seq, SOT_MEV_SHADOW_I, SOT_TWIN_ACCEPTED, TWIN_REPLY, sizeof TWIN_REPLY, sizeof TWIN_REPLY);
    CHECK(sot_ring_get_rec(&fs_end, rec, sizeof rec) == 0, "un veredicto que llega cuando su muestra ya se piso no produce artefacto");
    shadow_says(newest, SOT_MEV_SHADOW_TIMEOUT, SOT_TWIN_TIMEOUT, TWIN_REPLY, 0, 0);
    n = sot_ring_get_rec(&fs_end, rec, sizeof rec);
    memcpy(&m, rec + sizeof h, sizeof m);
    CHECK(n > 0 && m.tap_seq == newest && m.twin_status == SOT_TWIN_TIMEOUT && m.reply_len == 0,
          "y el de una muestra reciente si: un vencimiento del gemelo, sin respuesta");
    while (take_record(&net_end).got || take_record(&slot_end[0]).got) {
    }
}

/* ------------------------------------------------------------------ */
/* Deception: señuelos de la tabla de cada slot                         */
/* ------------------------------------------------------------------ */

static void drain_all(void);        /* definida con los cupos, más abajo */
static void sync_receiver(int slot);

/* Un contador de `slot` en `mercury status`: el número que sigue a `label` en su renglón. */
static unsigned long slot_counter(int slot, const char *label)
{
    char row[] = "slot0 [";
    unsigned long value = 0;
    row[4] = (char)('0' + slot);
    const char *at = strstr(ask_gate(SOT_CTL_STATUS, (uint32_t)slot + 1, 0), row);
    at = at ? strstr(at, label) : NULL;
    if (at) {
        value = strtoul(at + strlen(label), NULL, 10);
    }
    return value;
}

static unsigned long slot_blocked(int slot)
{
    return slot_counter(slot, "bloqueadas ");
}

/* Arma un pedido Modbus/TCP de 12 bytes: tid, unidad, función, dirección y cantidad o valor. */
static void request12(uint8_t *out, uint16_t tid, uint8_t unit, uint8_t fc, uint16_t addr, uint16_t n)
{
    const uint8_t r[12] = { (uint8_t)(tid >> 8), (uint8_t)tid, 0, 0, 0, 6, unit, fc, (uint8_t)(addr >> 8), (uint8_t)addr,
                            (uint8_t)(n >> 8), (uint8_t)n };
    memcpy(out, r, sizeof r);
}

/* Manda un pedido por la conexión `conn` y devuelve lo que el gate le contestó a la red. */
static record_t answer_to(uint16_t conn, const uint8_t *req, uint32_t len)
{
    while (take_record(&net_end).got) {
    }
    net_data(conn, req, len);
    return take_record(&net_end);
}

/* ¿La respuesta es un mensaje que el contrato de salida acepta, y repite tid, unidad y función? */
static bool coherent(const record_t *r, const uint8_t *req)
{
    comic_ev ev[MODBUS_TCP_RESPONSE_V1_EV_MAX];
    size_t nev = 0, err_at = 0;
    if (!r->got || r->header.type != SOT_STREAM_DATA || r->header.len < 9) return false;
    if (modbus_tcp_response_v1_parse(r->payload, r->header.len, ev, MODBUS_TCP_RESPONSE_V1_EV_MAX, &nev, &err_at) != COMIC_OK) return false;
    return !memcmp(r->payload, req, 2) && r->payload[6] == req[6] && r->payload[7] == req[7];
}

static void test_decoy_tables(void)
{
    uint8_t req[32];
    const sot_merc_status_t *page = (const sot_merc_status_t *)status_vaddr;
    drain_all();
    net_open(S0, L_SLOT0_PORT);
    net_open(S1, L_SLOT1_PORT);
    drain_all();
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_DECEPTION, 0);
    ask_gate(SOT_CTL_ATTENUATE, 0, 0);          /* slot 0: nada pasa. Todo pedido bien formado es "fuera de politica" */
    ask_gate(SOT_CTL_ATTENUATE, 1, 0);
    uint64_t reads = page->decoy_reads, writes = page->decoy_writes, exceptions = page->decoy_exceptions;
    uint64_t slot0 = page->slot_decoyed[0], slot1 = page->slot_decoyed[1];

    /* Lectura de registros: valores de la tabla del slot 0 (1500, 1525, 1550: una rampa de 25). */
    request12(req, 0x1234, 9, 3, 0, 3);
    record_t a = answer_to(S0, req, 12);
    static const uint8_t ramp[] = { 0x12, 0x34, 0, 0, 0, 9, 9, 3, 6, 0x05, 0xDC, 0x05, 0xF5, 0x06, 0x0E };
    CHECK(coherent(&a, req) && a.header.len == sizeof ramp && !memcmp(a.payload, ramp, sizeof ramp),
          "deception: una lectura no permitida recibe los valores de la tabla del slot, con su tid y su unidad");
    CHECK(!take_record(&slot_end[0]).got, "y no llega al slot");
    record_t again = answer_to(S0, req, 12);
    CHECK(again.header.len == a.header.len && !memcmp(again.payload, a.payload, a.header.len),
          "repetir la lectura da exactamente lo mismo");
    request12(req, 0x1235, 9, 3, 1, 2);
    record_t shifted = answer_to(S0, req, 12);
    CHECK(coherent(&shifted, req) && !memcmp(shifted.payload + 9, ramp + 11, 4),
          "y leer desde la direccion siguiente da los mismos valores corridos: es un mapa, no una respuesta fija");
    request12(req, 0x1234, 9, 3, 0, 3);
    record_t other = answer_to(S1, req, 12);
    CHECK(coherent(&other, req) && memcmp(other.payload + 9, ramp + 9, 6) != 0, "el slot 1 tiene otra tabla: contesta otros valores");

    /* Todas las funciones, en sus cantidades extremas: siempre un mensaje que el contrato de salida acepta. */
    static const struct { uint8_t fc; uint16_t addr, n; uint32_t answer_len; } reads_ok[] = {
        { 1, 0, 1, 10 }, { 1, 3, 2000, 259 }, { 2, 0, 9, 11 }, { 2, 65535, 1, 10 },
        { 3, 0, 125, 259 }, { 3, 65411, 125, 259 }, { 4, 10, 1, 11 }, { 4, 0, 125, 259 },
    };
    int bad = 0;
    for (unsigned i = 0; i < sizeof reads_ok / sizeof reads_ok[0]; i++) {
        request12(req, (uint16_t)(0x2000 + i), 1, reads_ok[i].fc, reads_ok[i].addr, reads_ok[i].n);
        record_t r = answer_to(S0, req, 12);
        bad += !coherent(&r, req) || r.header.len != reads_ok[i].answer_len;
    }
    CHECK(bad == 0, "lecturas de bits y de registros, de 1 al maximo: longitudes exactas y validas para el contrato de salida");

    /* Escrituras: el eco que daria un dispositivo que la hizo. */
    request12(req, 0x3000, 1, 6, 100, 0x0abc);
    record_t w = answer_to(S0, req, 12);
    CHECK(coherent(&w, req) && w.header.len == 12 && !memcmp(w.payload, req, 12), "una escritura simple no permitida recibe su eco");
    request12(req, 0x3001, 1, 5, 7, 0xFF00);
    w = answer_to(S0, req, 12);
    CHECK(coherent(&w, req) && !memcmp(w.payload, req, 12), "lo mismo una bobina");
    static const uint8_t write_many[] = { 0x30, 0x02, 0, 0, 0, 11, 1, 16, 0, 20, 0, 2, 4, 0, 1, 0, 2 };
    static const uint8_t write_many_echo[] = { 0x30, 0x02, 0, 0, 0, 6, 1, 16, 0, 20, 0, 2 };
    w = answer_to(S0, write_many, sizeof write_many);
    CHECK(coherent(&w, write_many) && w.header.len == sizeof write_many_echo && !memcmp(w.payload, write_many_echo, sizeof write_many_echo),
          "y una escritura multiple, con direccion y cantidad");
    static const uint8_t coils_many[] = { 0x30, 0x03, 0, 0, 0, 8, 1, 15, 0, 0, 0, 8, 1, 0x55 };
    w = answer_to(S0, coils_many, sizeof coils_many);
    CHECK(coherent(&w, coils_many) && w.header.len == 12 && !memcmp(w.payload + 8, coils_many + 8, 4), "y bobinas multiples");
    CHECK(!take_record(&slot_end[0]).got && !take_record(&slot_end[1]).got, "ninguno de estos pedidos llego a un slot");

    /* Fuera de contrato: la excepcion depende de por que rechazo el contrato. */
    static const uint8_t unknown_fc[] = { 0x40, 0, 0, 0, 0, 6, 1, 0x2B, 0, 0, 0, 1 };
    static const uint8_t zero_qty[] = { 0x40, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 0 };
    record_t e1 = answer_to(S0, unknown_fc, sizeof unknown_fc);
    record_t e3 = answer_to(S0, zero_qty, sizeof zero_qty);
    record_t e4 = answer_to(S0, BAD_PROTOCOL, sizeof BAD_PROTOCOL);
    CHECK(e1.got && e1.header.len == 9 && e1.payload[7] == 0xAB && e1.payload[8] == 1, "funcion desconocida: excepcion 01");
    CHECK(e3.got && e3.header.len == 9 && e3.payload[7] == 0x83 && e3.payload[8] == 3, "cantidad fuera de rango: excepcion 03");
    CHECK(e4.got && e4.header.len == 9 && e4.payload[7] == 0x83 && e4.payload[8] == 4, "lo demas: la excepcion por defecto de la tabla");

    /* Metricas diferenciadas, en la pagina de estado y por slot. */
    CHECK(page->decoy_reads == reads + 12 && page->decoy_writes == writes + 4 && page->decoy_exceptions == exceptions + 3,
          "la pagina de estado cuenta por separado lecturas, escrituras y excepciones señuelo");
    CHECK(page->decoyed == page->decoy_reads + page->decoy_writes + page->decoy_exceptions,
          "y el total de antes sigue siendo la suma");
    CHECK(page->slot_decoyed[0] == slot0 + 18 && page->slot_decoyed[1] == slot1 + 1, "y por slot");
    CHECK(offsetof(sot_merc_status_t, decoyed) == 40 && offsetof(sot_merc_status_t, nslots) == 64
          && offsetof(sot_merc_status_t, slot_attenuation) == 68 && offsetof(sot_merc_status_t, decoy_exceptions) == 88,
          "los campos de v0.2 de la pagina siguen en su lugar; los nuevos van detras");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 1, 0), "tabla de senuelos: bombeo")
          && strstr(ask_gate(SOT_CTL_STATUS, 2, 0), "tabla de senuelos: medidor"), "`mercury status slot<n>` nombra la tabla de cada slot");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "lecturas de tabla 12 | escrituras con eco 4") != NULL,
          "y el estado general cuenta los señuelos de todos");

    /* En hardening no hay señuelos: la atenuacion contesta la excepcion de siempre. */
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);
    request12(req, 0x5000, 1, 3, 0, 3);
    record_t h = answer_to(S0, req, 12);
    CHECK(h.got && h.header.len == 9 && h.payload[7] == 0x83 && h.payload[8] == 1 && page->decoy_reads == reads + 12,
          "en hardening la misma lectura recibe ILLEGAL FUNCTION y no cuenta como señuelo");
    ask_gate(SOT_CTL_ATTENUATE, 0, SOT_ATT_READ | SOT_ATT_WRITE);
    ask_gate(SOT_CTL_ATTENUATE, 1, SOT_ATT_READ | SOT_ATT_WRITE);
    drain_all();
}

/* Abre todos los lugares del cupo de `slot` y cuenta cuántas aperturas le llegaron. */
static unsigned fill_quota(int slot, uint16_t port)
{
    unsigned opened = 0;
    for (unsigned place = 0; place < L_SLOT_CONNS; place++) {
        net_open(net_id(slot, place), port);
        record_t r = take_record(&slot_end[slot]);
        while (r.got && r.header.type != SOT_STREAM_OPEN) {     /* cierres de lo que hubiera antes */
            r = take_record(&slot_end[slot]);
        }
        opened += r.got && r.header.conn == place;
    }
    return opened;
}

static void drain_all(void)
{
    bool any = true;
    while (any) {
        any = take_record(&net_end).got;
        for (int i = 0; i < NSLOTS; i++) {
            any = take_record(&slot_end[i]).got || any;
        }
    }
}

/* Saturar un puerto no le quita lugar al otro, en los dos sentidos. La prueba
 * hace de net_stack: primero uno honesto (cada id sale del cupo de su puerto)
 * y después uno que miente (un id del cupo ajeno con el puerto saturado). */
static void test_quota_isolation(void)
{
    static const uint16_t port[NSLOTS] = L_SLOT_PORTS;
    for (int full = 0; full < NSLOTS; full++) {
        int other = (full + 1) % NSLOTS;
        drain_all();
        CHECK(fill_quota(full, port[full]) == L_SLOT_CONNS, "un slot recibe todas las conexiones de su cupo");
        const char *status = ask_gate(SOT_CTL_STATUS, 0, 0);
        CHECK(strstr(status, "cupo 4/4") != NULL, "y el gate informa su cupo lleno");
        /* Con ese cupo lleno, el otro slot recibe todas las suyas. */
        CHECK(fill_quota(other, port[other]) == L_SLOT_CONNS,
              "con el cupo de un slot lleno, el otro slot abre todas las conexiones del suyo");
        /* Y cada una funciona: un pedido por la última conexión del otro slot llega a ese slot. */
        if (other == 2) {
            net_data(net_id(other, L_SLOT_CONNS - 1), DNP3_READ_CLASS0, sizeof DNP3_READ_CLASS0);
        } else if (other == 3) {
            net_data(net_id(other, L_SLOT_CONNS - 1), (const uint8_t *)"*1\r\n$4\r\nPING\r\n", 14);
        } else if (other == 5 || other == 6) {
            net_data(net_id(other, L_SLOT_CONNS - 1), (const uint8_t *)"GET / HTTP/1.1\r\nHost: a\r\n\r\n", 27);
        } else {
            net_data(net_id(other, L_SLOT_CONNS - 1), READ_0_2, sizeof READ_0_2);
        }
        record_t r = take_record(&slot_end[other]);
        CHECK(r.got && r.header.type == SOT_STREAM_DATA && r.header.conn == L_SLOT_CONNS - 1,
              "y sus pedidos pasan mientras el primero sigue saturado");
        /* net_stack miente: una conexion mas al puerto saturado, con un id del cupo ajeno.
         * El gate la rechaza; la conexion que ocupaba ese lugar se da por perdida (la tiro
         * net_stack, que es quien la transporta) y el slot saturado no gana un lugar. */
        drain_all();
        net_open(net_id(other, 0), port[full]);
        record_t refused = take_record(&net_end);
        CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE && refused.header.conn == net_id(other, 0),
              "una conexion al puerto saturado con un id del otro cupo se rechaza");
        record_t leaked = take_record(&slot_end[full]);
        CHECK(!leaked.got, "y no llega al slot saturado: su cupo no crece a costa del otro");
        for (unsigned place = 0; place < L_SLOT_CONNS; place++) {
            send_record(&net_end, CH_NET, SOT_STREAM_CLOSE, net_id(full, place), NULL, 0);
            send_record(&net_end, CH_NET, SOT_STREAM_CLOSE, net_id(other, place), NULL, 0);
        }
    }
    drain_all();
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "cupo 4/4") == NULL
          && strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "cupo 0/4") != NULL, "al cerrarlas, los cupos vuelven a cero");
    /* Un id fuera de todos los cupos no existe para el gate. */
    net_open((uint16_t)L_NET_CONNS, L_SLOT0_PORT);
    CHECK(!take_record(&net_end).got && !take_record(&slot_end[0]).got, "un id fuera de la tabla se descarta entero");
}


/* Un lugar que se reusa. Hasta v0.6 un registro que llegaba tarde, de la conexión anterior,
 * se aplicaba a la que ocupaba el lugar en ese momento: el cierre tardío de un slot le cortaba
 * la conexión a otro cliente. Ahora lleva la época de la suya y se descarta. */
static void test_epochs(void)
{
    const uint8_t *payload;
    size_t len;
    drain_all();
    sync_receiver(0);
    net_open(S0, L_SLOT0_PORT);
    record_t first = take_record(&slot_end[0]);
    send_record(&net_end, CH_NET, SOT_STREAM_CLOSE, S0, NULL, 0);       /* la red cierra... */
    net_open(S0, L_SLOT0_PORT);                                         /* ...y reabre el mismo lugar */
    take_record(&slot_end[0]);                                          /* el aviso de cierre de la primera */
    record_t second = take_record(&slot_end[0]);
    CHECK(second.got && second.header.type == SOT_STREAM_OPEN && second.header.conn == first.header.conn
          && second.header.epoch != first.header.epoch, "dos conexiones seguidas en un lugar tienen epocas distintas");

    /* El slot todavía no sabía: manda una respuesta y un cierre de la primera. */
    unsigned long blocked = slot_blocked(0);
    send_record_of(&slot_end[0], CH_SLOT0, SOT_STREAM_DATA, 0, first.header.epoch, READ_RESPONSE, sizeof READ_RESPONSE);
    send_record_of(&slot_end[0], CH_SLOT0, SOT_STREAM_CLOSE, 0, first.header.epoch, NULL, 0);
    CHECK(!take_record(&net_end).got, "lo que el slot manda de la conexion anterior no corta la nueva");
    CHECK(slot_blocked(0) == blocked, "ni cuenta como una salida bloqueada: no es una falta del slot");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "de conexiones anteriores 2") != NULL, "el gate lo descarta y lo cuenta");
    net_data(S0, READ_0_2, sizeof READ_0_2);
    record_t request = take_record(&slot_end[0]);
    CHECK(request.got && request.header.epoch == second.header.epoch && open_as(0, &request, &payload, &len) == MC_CAP_OK,
          "la conexion nueva sigue: su pedido llega, con su epoca");
    slot_send(0, SOT_STREAM_DATA, 0, READ_RESPONSE, sizeof READ_RESPONSE);
    record_t answer = take_record(&net_end);
    CHECK(answer.got && answer.header.type == SOT_STREAM_DATA && answer.header.epoch == net_epoch[S0],
          "y su respuesta sale, con la epoca que le puso net_stack");

    /* El otro sentido: net_stack manda tarde datos y un cierre de la anterior. */
    send_record_of(&net_end, CH_NET, SOT_STREAM_DATA, S0, net_epoch[S0] - 1, WRITE_100, sizeof WRITE_100);
    send_record_of(&net_end, CH_NET, SOT_STREAM_CLOSE, S0, net_epoch[S0] - 1, NULL, 0);
    CHECK(!take_record(&slot_end[0]).got && !take_record(&net_end).got, "lo tardio de net_stack tampoco llega al slot ni corta nada");

    /* El gate le contesta a net_stack con la época que recibió, también cuando rechaza. */
    net_open(net_id(0, 1), 8081);
    record_t refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE && refused.header.epoch == net_epoch[net_id(0, 1)],
          "el rechazo de una conexion sin slot lleva la epoca de esa conexion");

    /* Control: con la época vigente, el mismo cierre si corta. */
    slot_send(0, SOT_STREAM_CLOSE, 0, NULL, 0);
    record_t closed = take_record(&net_end);
    CHECK(closed.got && closed.header.type == SOT_STREAM_CLOSE && closed.header.conn == S0
          && closed.header.epoch == net_epoch[S0], "control: un cierre de la conexion vigente si la cierra");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "alertas de Shadow Twin") != NULL, "el texto de `mercury status` entra entero");
    drain_all();
}

/* ------------------------------------------------------------------ */
/* DNP3 en el slot 2: despacho por protocolo                           */
/* ------------------------------------------------------------------ */

#define DNP3(name) DNP3_##name, sizeof DNP3_##name

static bool same_bytes(const record_t *r, const uint8_t *expected, size_t len)
{
    return r->got && r->header.type == SOT_STREAM_DATA && r->header.len == len && !memcmp(r->payload, expected, len);
}

/* ¿Le llegó al slot algún registro de datos (una cápsula)? Vacía su anillo: los avisos de
 * apertura y de cierre de una conexión no cuentan. */
static bool got_data(int slot)
{
    bool data = false;
    record_t r;
    while ((r = take_record(&slot_end[slot])).got) {
        data = data || r.header.type == SOT_STREAM_DATA;
    }
    return data;
}

/* Las pruebas anteriores dejaron pasar cápsulas sin abrirlas. Pone al receptor de `slot` en
 * la secuencia que el gate va a usar en la próxima: la que informa `mercury status`. */
static void sync_receiver(int slot)
{
    slot_rx[slot].seq = slot_counter(slot, "capsulas ");
}

/* El último evento de la bitácora de la frontera. */
static sot_mev_t last_event(void)
{
    const sot_mev_log_t *log = (const sot_mev_log_t *)events_vaddr;
    return log->ev[(log->widx - 1) % log->cap];
}

/* Deja abierta, y sin nada pendiente, la primera conexión del slot 2. */
static void reopen_slot2(void)
{
    net_open(S2, L_SLOT2_PORT);
    drain_all();
    sync_receiver(2);
}

/* Manda `frame` por la conexión del slot 2 con el perfil hardening: ¿con qué estado y en
 * qué offset lo rechazó la frontera? Devuelve false si no lo rechazó. */
static bool rejected_with(const uint8_t *frame, uint32_t len, uint16_t status, uint32_t err_at)
{
    reopen_slot2();
    net_data(S2, frame, len);
    sot_mev_t closed = last_event();
    const sot_mev_log_t *log = (const sot_mev_log_t *)events_vaddr;
    sot_mev_t rejected = log->ev[(log->widx - 2) % log->cap];
    record_t to_net = take_record(&net_end);
    return closed.kind == SOT_MEV_CONN_CLOSE && rejected.kind == SOT_MEV_REJECT && rejected.slot == 2
           && rejected.status == status && rejected.err_at == err_at && !got_data(2)
           && to_net.got && to_net.header.type == SOT_STREAM_CLOSE;
}

static void test_dnp3_dispatch(void)
{
    const uint8_t *payload;
    size_t len;
    drain_all();
    sync_receiver(2);
    net_open(S2, L_SLOT2_PORT);
    record_t opened = take_record(&slot_end[2]);
    CHECK(opened.got && opened.header.type == SOT_STREAM_OPEN && opened.header.conn == 0
          && !take_record(&slot_end[0]).got && !take_record(&slot_end[1]).got,
          "una conexion a :20000 se abre en el slot 2 y en ningun otro");

    /* Un pedido DNP3 por el puerto DNP3: pasa, sellado con el enlace y el contrato de ESE slot. */
    net_data(S2, DNP3(READ_CLASS0));
    record_t capsule = take_record(&slot_end[2]);
    CHECK(capsule.got && open_as(2, &capsule, &payload, &len) == MC_CAP_OK && len == sizeof DNP3_READ_CLASS0
          && !memcmp(payload, DNP3_READ_CLASS0, len),
          "una lectura DNP3 llega al slot 2 en una capsula, con la trama del cable intacta (CRC incluidos)");
    mc_capsule_ctx_t as_modbus = slot_rx[2];
    as_modbus.seq = 0;
    memcpy(as_modbus.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32);
    CHECK(mc_capsule_open(&as_modbus, capsule.payload, capsule.header.len, &payload, &len) != MC_CAP_OK,
          "esa capsula atestigua el contrato DNP3: quien espera el de Modbus no la abre");
    CHECK(last_event().kind == SOT_MEV_ACCEPT && last_event().slot == 2 && last_event().fc == 1,
          "y la bitacora la registra con su codigo de funcion (READ)");

    /* Los mismos bytes, por el puerto de un slot Modbus: el veredicto es el del contrato de ese slot. */
    net_open(S0, L_SLOT0_PORT);
    drain_all();
    net_data(S0, DNP3(READ_CLASS0));
    CHECK(!got_data(0) && last_event().kind == SOT_MEV_CONN_CLOSE,
          "la misma trama DNP3 por :502 no pertenece a Modbus/TCP: se corta y no llega al slot 0");
    reopen_slot2();
    net_data(S2, READ_0_2, sizeof READ_0_2);
    CHECK(!got_data(2) && last_event().kind == SOT_MEV_CONN_CLOSE,
          "y un pedido Modbus por :20000 no pertenece a DNP3: se corta y no llega al slot 2");

    /* Qué etapa rechaza, con qué estado y dónde. La etapa de enlace (a mano) da PROTO_E_STAGE + código
     * y el offset de la trama; el contrato generado, su estado de comic y el offset del registro. */
    CHECK(rejected_with(DNP3(BAD_HEADER_CRC), PROTO_E_STAGE + 2, 8), "CRC de cabecera malo: lo rechaza la etapa de enlace");
    CHECK(rejected_with(DNP3(BAD_BLOCK_CRC), PROTO_E_STAGE + 3, sizeof DNP3_BAD_BLOCK_CRC - 2),
          "CRC de un bloque malo: lo rechaza la etapa de enlace, en ese CRC");
    CHECK(rejected_with(DNP3(FCB_SET), COMIC_E_WHERE, 4), "control de enlace con FCB: lo rechaza el contrato, en el control");
    CHECK(rejected_with(DNP3(TWO_FRAGMENTS), COMIC_E_WHERE, 9), "un segmento que no es el unico: el contrato, en el transporte");
    CHECK(rejected_with(DNP3(FUNCTION_15), COMIC_E_ENUM, 11), "funcion fuera de la enumeracion: el contrato, en la funcion");
    CHECK(rejected_with(DNP3(READ_NO_OBJECTS), COMIC_E_WHERE, 11), "READ sin objetos: el contrato, en la funcion");

    /* Delimitación: dos tramas en un mismo registro del flujo, y una trama partida en dos. */
    uint8_t two[sizeof DNP3_READ_CLASS0 + sizeof DNP3_READ_ANALOGS];
    memcpy(two, DNP3_READ_CLASS0, sizeof DNP3_READ_CLASS0);
    memcpy(two + sizeof DNP3_READ_CLASS0, DNP3_READ_ANALOGS, sizeof DNP3_READ_ANALOGS);
    reopen_slot2();
    net_data(S2, two, sizeof two);
    record_t first = take_record(&slot_end[2]), second = take_record(&slot_end[2]);
    CHECK(first.got && second.got && open_as(2, &first, &payload, &len) == MC_CAP_OK && len == sizeof DNP3_READ_CLASS0
          && open_as(2, &second, &payload, &len) == MC_CAP_OK && len == sizeof DNP3_READ_ANALOGS,
          "dos tramas pegadas en el flujo se cortan por su LEN y llegan como dos capsulas");
    reopen_slot2();
    net_data(S2, DNP3_READ_CLASS0, 11);
    CHECK(!take_record(&slot_end[2]).got, "media trama no produce nada");
    net_data(S2, DNP3_READ_CLASS0 + 11, sizeof DNP3_READ_CLASS0 - 11);
    record_t whole = take_record(&slot_end[2]);
    CHECK(whole.got && open_as(2, &whole, &payload, &len) == MC_CAP_OK && len == sizeof DNP3_READ_CLASS0,
          "y al llegar el resto, la trama entera pasa");
    static const uint8_t short_len[] = { 0x05, 0x64, 0x04, 0xC4 };
    reopen_slot2();
    net_data(S2, short_len, sizeof short_len);
    CHECK(last_event().kind == SOT_MEV_CONN_CLOSE && !got_data(2),
          "un LEN menor que 5 no delimita ninguna trama: la conexion se corta");
    const char *status = ask_gate(SOT_CTL_STATUS, 0, 0);
    CHECK(strstr(status, "contrato dnp3") && strstr(status, "contrato modbus-tcp")
          && strstr(status, "modbus.tcp.request v1") && strstr(status, "dnp3.request v2"),
          "`mercury status` dice el contrato de cada slot");
    drain_all();
}

/* Salida: una respuesta sale si pertenece al contrato de salida y contesta a un pedido pendiente. */
static void test_dnp3_correlation(void)
{
    unsigned long blocked_before = slot_blocked(2);

    reopen_slot2();
    net_data(S2, DNP3(READ_CLASS0));
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(RESPONSE_1));
    record_t out = take_record(&net_end);
    CHECK(same_bytes(&out, DNP3(RESPONSE_1)) && out.header.conn == S2,
          "la respuesta con la secuencia del pedido y sus direcciones invertidas sale, intacta");
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(RESPONSE_1));
    out = take_record(&net_end);
    CHECK(out.got && out.header.type == SOT_STREAM_CLOSE, "la misma respuesta otra vez ya no tiene pedido: no sale y se corta");

    static const struct { const uint8_t *frame; uint32_t len; const char *what; } bad[] = {
        { DNP3(RESPONSE_WRONG_SEQ), "una respuesta con otra secuencia no sale" },
        { DNP3(RESPONSE_WRONG_ADDRESS), "ni una que viene de otra direccion" },
        { DNP3(UNSOLICITED), "ni una respuesta no solicitada: no pertenece al contrato de salida" },
        { DNP3(RESPONSE_BAD_CRC), "ni una con un CRC malo" },
        { READ_RESPONSE, sizeof READ_RESPONSE, "ni una respuesta Modbus" },
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        reopen_slot2();
        net_data(S2, DNP3(READ_CLASS0));
        drain_all();
        slot_send(2, SOT_STREAM_DATA, 0, bad[i].frame, bad[i].len);
        out = take_record(&net_end);
        CHECK(out.got && out.header.type == SOT_STREAM_CLOSE && last_event().kind == SOT_MEV_CONN_CLOSE, bad[i].what);
    }
    CHECK(slot_blocked(2) == blocked_before + 6,
          "y cada una queda contada como salida bloqueada del slot 2");

    /* Una estación calla ante lo que no es para ella. Ese pedido sin contestar no puede dejar
     * la conexión inservible: la respuesta al siguiente sale, y el anterior se da por perdido. */
    reopen_slot2();
    net_data(S2, DNP3(READ_OTHER_STATION));
    net_data(S2, DNP3(READ_CLASS0));
    drain_all();
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(RESPONSE_1));
    out = take_record(&net_end);
    CHECK(same_bytes(&out, DNP3(RESPONSE_1)), "con un pedido anterior sin contestar, la respuesta al siguiente sale igual");
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(RESPONSE_10));
    out = take_record(&net_end);
    CHECK(out.got && out.header.type == SOT_STREAM_CLOSE, "y la del anterior, si llega despues, ya no tiene a que corresponder");

    /* CONFIRM y las variantes "sin respuesta" pasan y no dejan nada pendiente. */
    reopen_slot2();
    net_data(S2, DNP3(CONFIRM));
    net_data(S2, DNP3(DIRECT_OPERATE_NR));
    record_t c1 = take_record(&slot_end[2]), c2 = take_record(&slot_end[2]);
    CHECK(c1.got && c2.got && c1.header.type == SOT_STREAM_DATA && c2.header.type == SOT_STREAM_DATA,
          "CONFIRM y DIRECT_OPERATE_NR llegan al slot");
    for (int i = 0; i < 20; i++) {
        net_data(S2, DNP3(DIRECT_OPERATE_NR));
    }
    CHECK(last_event().kind == SOT_MEV_ACCEPT, "veinte pedidos sin respuesta seguidos no agotan la cola de pendientes");
    drain_all();
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(RESPONSE_1));
    out = take_record(&net_end);
    CHECK(out.got && out.header.type == SOT_STREAM_CLOSE, "y no dejan nada pendiente: una respuesta despues de ellos no sale");
    drain_all();
}

/* ------------------------------------------------------------------ */
/* DNP3: atenuación por función                                        */
/* ------------------------------------------------------------------ */

static bool reaches_slot2(const uint8_t *frame, uint32_t len)
{
    drain_all();
    net_data(S2, frame, len);
    record_t r = take_record(&slot_end[2]);
    return r.got && r.header.type == SOT_STREAM_DATA && !take_record(&net_end).got;
}

static void test_dnp3_attenuation(void)
{
    const char *answer = ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ);
    CHECK(strstr(answer, "slot2") && strstr(answer, "solo lectura"), "el operador atenua el slot 2 a solo lectura");
    reopen_slot2();
    CHECK(reaches_slot2(DNP3(READ_CLASS0)) && reaches_slot2(DNP3(READ_ANALOGS)), "solo lectura: READ pasa");
    CHECK(reaches_slot2(DNP3(CONFIRM)), "y CONFIRM pasa");

    /* Todo lo demás se corta en la frontera, función por función, cada una juzgada por su cuenta. */
    record_t r = answer_to(S2, DNP3(DIRECT_OPERATE));
    CHECK(same_bytes(&r, DNP3(REFUSED_DIRECT_OPERATE)) && !take_record(&slot_end[2]).got,
          "DIRECT_OPERATE no llega al slot: el gate contesta una respuesta vacia con IIN2.0, con sus CRC");
    r = answer_to(S2, DNP3(WRITE));
    CHECK(same_bytes(&r, DNP3(REFUSED_WRITE)) && !take_record(&slot_end[2]).got, "WRITE tampoco");
    static const struct { const uint8_t *frame; uint32_t len; uint8_t seq; const char *what; } cut[] = {
        { DNP3(SELECT), 3, "SELECT se corta" },
        { DNP3(OPERATE), 4, "OPERATE se corta: la atenuacion se mira antes que la secuencia" },
        { DNP3(COLD_RESTART), 6, "COLD_RESTART se corta" },
    };
    for (unsigned i = 0; i < sizeof cut / sizeof cut[0]; i++) {
        r = answer_to(S2, cut[i].frame, cut[i].len);
        /* En la trama: 12 es la función (129) y 13, 14 los dos bytes de IIN; 11 lleva la secuencia. */
        CHECK(r.got && r.header.len == sizeof DNP3_REFUSED_WRITE && r.payload[12] == 129 && r.payload[14] == 0x01
              && (r.payload[11] & 0x0f) == cut[i].seq && !take_record(&slot_end[2]).got, cut[i].what);
    }
    drain_all();
    net_data(S2, DNP3(DIRECT_OPERATE_NR));
    CHECK(!take_record(&slot_end[2]).got && !take_record(&net_end).got && last_event().kind == SOT_MEV_ATTENUATED,
          "DIRECT_OPERATE_NR se corta sin contestar nada: es un pedido sin respuesta");

    /* Es la atenuación de ESTE slot: una escritura Modbus al slot 0 sigue pasando. */
    net_open(S0, L_SLOT0_PORT);
    drain_all();
    net_data(S0, WRITE_100, sizeof WRITE_100);
    CHECK(take_record(&slot_end[0]).got, "la atenuacion del slot 2 no toca al slot 0");
    const sot_merc_status_t *page = (const sot_merc_status_t *)status_vaddr;
    CHECK(page->slot_attenuation[2] == SOT_ATT_READ && page->slot_attenuation[0] == (SOT_ATT_READ | SOT_ATT_WRITE),
          "y la pagina de estado lo publica asi");

    /* Con rw todo lo que el contrato admite pasa. */
    ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ | SOT_ATT_WRITE);
    reopen_slot2();
    CHECK(reaches_slot2(DNP3(DIRECT_OPERATE)) && reaches_slot2(DNP3(WRITE)) && reaches_slot2(DNP3(COLD_RESTART))
          && reaches_slot2(DNP3(SELECT)), "control: con rw los mismos pedidos llegan al slot");
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(RESPONSE_SELECT));
    CHECK(reaches_slot2(DNP3(OPERATE)), "y OPERATE tambien, despues de su SELECT");
    drain_all();
}

/* ------------------------------------------------------------------ */
/* DNP3: la máquina de sesión                                          */
/* ------------------------------------------------------------------ */

typedef struct step {
    char from;                  /* 'm' manda el maestro, 'e' contesta la estación */
    const uint8_t *frame;
    uint32_t len;
} step_t;
#define M(name) { 'm', DNP3(name) }
#define E(name) { 'e', DNP3(name) }

/* Hace los pasos por una conexión nueva del slot 2 y dice qué pasó con el último: ¿llegó al slot? */
static bool last_step_passes(const step_t *steps)
{
    bool reached = false;
    reopen_slot2();
    for (; steps->frame; steps++) {
        drain_all();
        if (steps->from == 'e') {
            slot_send(2, SOT_STREAM_DATA, 0, steps->frame, steps->len);
        } else {
            net_data(S2, steps->frame, steps->len);
            reached = got_data(2);
        }
    }
    return reached;
}

static void test_dnp3_session(void)
{
    static const struct { bool passes; const char *what; step_t steps[8]; } cases[] = {
        { true, "SELECT, su eco, OPERATE: pasa", { M(SELECT), E(RESPONSE_SELECT), M(OPERATE) } },
        { true, "con un sondeo del enlace y un CONFIRM en el medio tambien",
          { M(SELECT), E(RESPONSE_SELECT), M(LINK_STATUS_REQUEST), E(LINK_STATUS_REPLY), M(CONFIRM), M(OPERATE) } },
        { true, "y si el sondeo cae antes del eco",
          { M(SELECT), M(LINK_STATUS_REQUEST), E(RESPONSE_SELECT), E(LINK_STATUS_REPLY), M(OPERATE) } },
        { true, "la respuesta a una lectura anterior no confunde al SELECT",
          { M(READ_CLASS0), M(SELECT), E(RESPONSE_1), E(RESPONSE_SELECT), M(OPERATE) } },
        { true, "un SELECT nuevo despues de uno usado",
          { M(SELECT), E(RESPONSE_SELECT), M(OPERATE), E(RESPONSE_OPERATE), M(SELECT), E(RESPONSE_SELECT), M(OPERATE) } },
        { false, "un OPERATE sin SELECT se corta", { M(OPERATE) } },
        { false, "un OPERATE que no espero la confirmacion", { M(SELECT), M(OPERATE) } },
        { false, "la respuesta a otro pedido no es la confirmacion", { M(READ_CLASS0), M(SELECT), E(RESPONSE_1), M(OPERATE) } },
        { false, "si la estacion dice que no lo selecciono (estado en el eco)", { M(SELECT), E(RESPONSE_SELECT_FAILED), M(OPERATE) } },
        { false, "o lo dice en IIN2", { M(SELECT), E(RESPONSE_SELECT_REFUSED), M(OPERATE) } },
        { false, "un OPERATE sobre otro punto", { M(SELECT), E(RESPONSE_SELECT), M(OPERATE_OTHER_OBJECT) } },
        { false, "sobre el mismo punto con otro tiempo", { M(SELECT), E(RESPONSE_SELECT), M(OPERATE_OTHER_TIME) } },
        { false, "con la misma secuencia que el SELECT", { M(SELECT), E(RESPONSE_SELECT), M(OPERATE_SAME_SEQ) } },
        { false, "o salteando una", { M(SELECT), E(RESPONSE_SELECT), M(OPERATE_LATER) } },
        { false, "hacia otra estacion", { M(SELECT), E(RESPONSE_SELECT), M(OPERATE_OTHER_STATION) } },
        { false, "otro pedido en el medio anula la seleccion", { M(SELECT), E(RESPONSE_SELECT), M(READ_CLASS0), M(OPERATE) } },
        { false, "una seleccion sirve una vez",
          { M(SELECT), E(RESPONSE_SELECT), M(OPERATE), E(RESPONSE_OPERATE), M(OPERATE) } },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        CHECK(last_step_passes(cases[i].steps) == cases[i].passes, cases[i].what);
        if (!cases[i].passes) {
            const sot_mev_log_t *log = (const sot_mev_log_t *)events_vaddr;
            sot_mev_t rejected = log->ev[(log->widx - 2) % log->cap];
            CHECK(rejected.kind == SOT_MEV_REJECT && rejected.status == PROTO_E_SESSION && rejected.err_at == 11
                  && last_event().kind == SOT_MEV_CONN_CLOSE, "y la bitacora dice que fue por la sesion, no por el contrato");
        }
    }
    CHECK(slot_counter(2, "fuera de secuencia ") == 12, "`mercury status` los cuenta en su slot");

    /* La sesión es de la conexión: lo seleccionado por una no sirve en otra, ni sobrevive al cierre. */
    const uint16_t other = net_id(2, 1);
    reopen_slot2();
    net_open(other, L_SLOT2_PORT);
    net_data(S2, DNP3(SELECT));
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(RESPONSE_SELECT));
    drain_all();
    net_data(other, DNP3(OPERATE));
    CHECK(!got_data(2), "un SELECT por una conexion no habilita el OPERATE de otra");
    net_data(S2, DNP3(OPERATE));
    CHECK(got_data(2), "y el de la suya sigue valiendo");
    static const step_t select[] = { M(SELECT), E(RESPONSE_SELECT), { 0, NULL, 0 } };
    static const step_t operate[] = { M(OPERATE), { 0, NULL, 0 } };
    last_step_passes(select);
    CHECK(!last_step_passes(operate), "ni el de la conexion anterior en el mismo lugar");

    /* Una selección atenuada nunca existió. */
    ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ);
    reopen_slot2();
    net_data(S2, DNP3(SELECT));
    ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ | SOT_ATT_WRITE);
    drain_all();
    net_data(S2, DNP3(OPERATE));
    CHECK(!got_data(2), "un SELECT que la atenuacion corto no habilita nada, aunque despues se la saque");

    /* El sondeo del enlace: pasa en hardening, también en solo lectura, y su contestación sale. */
    ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ);
    reopen_slot2();
    CHECK(reaches_slot2(DNP3(LINK_STATUS_REQUEST)), "REQUEST_LINK_STATUS llega al slot en hardening, con solo lectura");
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(LINK_STATUS_REPLY));
    record_t r = take_record(&net_end);
    CHECK(same_bytes(&r, DNP3(LINK_STATUS_REPLY)), "y su LINK_STATUS sale");
    slot_send(2, SOT_STREAM_DATA, 0, DNP3(LINK_STATUS_REPLY));
    r = take_record(&net_end);
    CHECK(r.got && r.header.type == SOT_STREAM_CLOSE, "uno que nadie pidio, no");
    ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ | SOT_ATT_WRITE);
    CHECK(rejected_with(DNP3(RESET_LINK), COMIC_E_WHERE, 4), "el modo confirmado del enlace sigue afuera del contrato");
    CHECK(rejected_with(DNP3(LINK_STATUS_WITH_DATA), COMIC_E_WHERE, 4), "y un sondeo con datos tambien");

    /* Deception: a un OPERATE sin SELECT, lo que contesta una estación. */
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_DECEPTION, 0);
    reopen_slot2();
    r = answer_to(S2, DNP3(OPERATE));
    CHECK(same_bytes(&r, DNP3(DECOY_OPERATE_NO_SELECT)) && !take_record(&slot_end[2]).got,
          "deception: el eco del control con el estado 'sin seleccion', y no llega al slot");
    r = answer_to(S2, DNP3(OPERATE_ANALOG));
    CHECK(same_bytes(&r, DNP3(DECOY_OPERATE_ANALOG_NO_SELECT)), "y con objetos que el gate no sabe leer, IIN2.2");
    ask_gate(SOT_CTL_ATTENUATE, 2, 0);
    r = answer_to(S2, DNP3(LINK_STATUS_REQUEST));
    CHECK(same_bytes(&r, DNP3(LINK_STATUS_REPLY)), "con la atenuacion en nada, el sondeo lo contesta el gate");
    ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ | SOT_ATT_WRITE);
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);
    drain_all();
}
#undef M
#undef E

/* ------------------------------------------------------------------ */
/* DNP3: señuelos                                                      */
/* ------------------------------------------------------------------ */

static void test_dnp3_decoys(void)
{
    const sot_merc_status_t *page = (const sot_merc_status_t *)status_vaddr;
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_DECEPTION, 0);
    ask_gate(SOT_CTL_ATTENUATE, 2, 0);          /* nada pasa: todo pedido bien formado es "fuera de politica" */
    reopen_slot2();
    uint64_t reads = page->decoy_reads, writes = page->decoy_writes, rejects = page->decoy_exceptions;
    uint64_t slot2 = page->slot_decoyed[2];

    /* Cada señuelo es, byte a byte, la trama que arma tests/dnp3_test_frames.py: CRC incluidos. */
    static const struct { const uint8_t *request; uint32_t request_len; const uint8_t *decoy; uint32_t decoy_len;
                          const char *what; } table[] = {
        { DNP3(READ_CLASS0), DNP3(DECOY_READ_CLASS0), "lectura de clase 0: la telemetria de la tabla del slot" },
        { DNP3(READ_ANALOGS), DNP3(DECOY_READ_ANALOGS), "lectura de analogicas: solo las analogicas" },
        { DNP3(READ_COUNTERS), DNP3(DECOY_READ_COUNTERS), "lectura de un objeto que la tabla no tiene: IIN2.1" },
        { DNP3(DIRECT_OPERATE), DNP3(DECOY_DIRECT_OPERATE), "DIRECT_OPERATE: el eco de un dispositivo que lo hizo" },
        { DNP3(SELECT), DNP3(DECOY_SELECT), "SELECT: su eco" },
        { DNP3(OPERATE), DNP3(DECOY_OPERATE), "OPERATE: su eco" },
        { DNP3(WRITE), DNP3(DECOY_WRITE), "WRITE: una respuesta vacia sin errores" },
        { DNP3(COLD_RESTART), DNP3(DECOY_COLD_RESTART), "COLD_RESTART: el tiempo que tardaria en volver" },
        { DNP3(READ_NO_OBJECTS), DNP3(DECOY_READ_NO_OBJECTS), "fuera de contrato, READ sin objetos: IIN2.2" },
        { DNP3(FUNCTION_15), DNP3(DECOY_FUNCTION_15), "fuera de contrato, funcion desconocida: IIN2.0" },
    };
    for (unsigned i = 0; i < sizeof table / sizeof table[0]; i++) {
        record_t r = answer_to(S2, table[i].request, table[i].request_len);
        CHECK(same_bytes(&r, table[i].decoy, table[i].decoy_len) && !take_record(&slot_end[2]).got, table[i].what);
    }
    record_t again = answer_to(S2, DNP3(READ_CLASS0));
    CHECK(same_bytes(&again, DNP3(DECOY_READ_CLASS0)), "repetir la lectura da exactamente lo mismo: es una tabla, no una sesion");

    /* Donde un dispositivo callaría, el señuelo es callar, y la conexión sigue abierta. */
    static const struct { const uint8_t *frame; uint32_t len; const char *what; } silent[] = {
        { DNP3(DIRECT_OPERATE_NR), "un control sin respuesta: silencio" },
        { DNP3(BAD_BLOCK_CRC), "una trama con un CRC malo: silencio, como quien la descarta" },
        { DNP3(BAD_HEADER_CRC), "lo mismo con el CRC de la cabecera" },
        { DNP3(FCB_SET), "y con un control de enlace fuera de contrato" },
    };
    for (unsigned i = 0; i < sizeof silent / sizeof silent[0]; i++) {
        drain_all();
        net_data(S2, silent[i].frame, silent[i].len);
        CHECK(!take_record(&net_end).got && !take_record(&slot_end[2]).got, silent[i].what);
    }
    again = answer_to(S2, DNP3(READ_ANALOGS));
    CHECK(same_bytes(&again, DNP3(DECOY_READ_ANALOGS)), "despues de todo eso la conexion sigue viva y contestando");

    CHECK(page->decoy_reads == reads + 5 && page->decoy_writes == writes + 6 && page->decoy_exceptions == rejects + 5,
          "la pagina de estado cuenta lecturas, controles y rechazos señuelo, tambien los que fueron callar");
    CHECK(page->slot_decoyed[2] == slot2 + 16 && page->decoyed == page->decoy_reads + page->decoy_writes + page->decoy_exceptions,
          "y por slot");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 3, 0), "tabla de senuelos: subestacion") != NULL
          && strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "no enviables 0") != NULL,
          "`mercury status` nombra la tabla del slot 2, y ningun señuelo quedo fuera del contrato de salida");

    /* En hardening no hay señuelos: un rechazo corta y la atenuación contesta su negativa. */
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);
    record_t h = answer_to(S2, DNP3(DIRECT_OPERATE));
    CHECK(same_bytes(&h, DNP3(REFUSED_DIRECT_OPERATE)) && page->decoy_writes == writes + 6,
          "en hardening el mismo control recibe la negativa y no cuenta como señuelo");
    ask_gate(SOT_CTL_ATTENUATE, 2, SOT_ATT_READ | SOT_ATT_WRITE);
    drain_all();
}

/* El `.mrepro` de un hallazgo en el slot 2 lleva la identidad del contrato de ESE slot. */
static void test_dnp3_mrepro(void)
{
    uint8_t rec[sizeof(sot_evid_hdr_t) + SOT_MREPRO_MAX];
    sot_evid_hdr_t h;
    sot_mrepro_t m;
    while (sot_ring_get_rec(&tap_end, rec, sizeof rec) > 0) {
    }
    reopen_slot2();
    net_data(S2, DNP3(READ_NO_OBJECTS));                    /* el contrato lo rechaza y la muestra va al tap */
    uint8_t sample[sizeof(sot_tap_hdr_t) + 512];
    sot_tap_hdr_t tapped = { .seq = ~0ull };
    int n = sot_ring_get_rec(&tap_end, sample, sizeof sample);
    if (n >= (int)sizeof tapped) {
        memcpy(&tapped, sample, sizeof tapped);
    }
    CHECK(n == (int)(sizeof tapped + sizeof DNP3_READ_NO_OBJECTS) && tapped.slot == 2 && tapped.dir == SOT_TAP_REQUEST
          && tapped.status == COMIC_E_WHERE && tapped.err_at == 11 && !tapped.forwarded
          && !memcmp(sample + sizeof tapped, DNP3_READ_NO_OBJECTS, sizeof DNP3_READ_NO_OBJECTS),
          "un pedido DNP3 rechazado va al tap con su slot, su veredicto y la trama del cable");
    while (sot_ring_get_rec(&fs_end, rec, sizeof rec) > 0) {
    }
    /* La prueba hace de mercury_shadow: el gemelo lo aceptó y contestó una respuesta vacía. */
    shadow_says(tapped.seq, SOT_MEV_SHADOW_I, SOT_TWIN_ACCEPTED, DNP3(DECOY_WRITE), sizeof DNP3_DECOY_WRITE);
    n = sot_ring_get_rec(&fs_end, rec, sizeof rec);
    memcpy(&h, rec, sizeof h);
    memcpy(&m, rec + sizeof h, sizeof m);
    const uint8_t *input = rec + sizeof h + sizeof m;
    CHECK(n == (int)(sizeof h + sizeof m + sizeof DNP3_READ_NO_OBJECTS + sizeof DNP3_DECOY_WRITE) && h.kind == SOT_EVID_MREPRO
          && m.magic == SOT_MREPRO_MAGIC && m.slot == 2 && m.conn == S2 && m.differential == SOT_MEV_SHADOW_I,
          "el veredicto de Shadow Twin sobre esa muestra produce un .mrepro del slot 2");
    CHECK(m.contract_status == COMIC_E_WHERE && m.contract_err_at == 11 && m.twin_status == SOT_TWIN_ACCEPTED
          && m.input_len == sizeof DNP3_READ_NO_OBJECTS && !memcmp(input, DNP3_READ_NO_OBJECTS, m.input_len)
          && m.reply_len == sizeof DNP3_DECOY_WRITE && !memcmp(input + m.input_len, DNP3_DECOY_WRITE, m.reply_len),
          "con el veredicto del contrato, la trama cruda y lo que contesto el gemelo");
    CHECK(!memcmp(m.grammar_hash, DNP3_REQUEST_V2_GRAMMAR_HASH, 32)
          && memcmp(m.grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32) != 0,
          "y con la identidad del contrato DNP3, no la del de Modbus");

    /* El formato de evidencia guarda hasta SOT_MREPRO_INPUT_MAX bytes de entrada. Una trama DNP3
     * más larga se juzga y se audita igual, pero no deja artefacto: queda contado. */
    unsigned long unknown_before = 0, unknown = 0;
    const char *at = strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "sin su muestra ");
    if (at) {
        sscanf(at, "sin su muestra %lu", &unknown_before);
    }
    reopen_slot2();                                         /* el rechazo de recién cortó la conexión */
    net_data(S2, DNP3(WRITE_LONGEST));
    n = sot_ring_get_rec(&tap_end, sample, sizeof sample);
    memcpy(&tapped, sample, sizeof tapped);
    CHECK(sizeof DNP3_WRITE_LONGEST > SOT_MREPRO_INPUT_MAX && n == (int)(sizeof tapped + sizeof DNP3_WRITE_LONGEST)
          && tapped.status == 0 && tapped.forwarded, "una trama de 292 bytes pasa el contrato y va entera al tap");
    while (sot_ring_get_rec(&fs_end, rec, sizeof rec) > 0) {
    }
    shadow_says(tapped.seq, SOT_MEV_SHADOW_II, SOT_TWIN_SILENT, NULL, 0, 0);
    at = strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "sin su muestra ");
    CHECK(sot_ring_get_rec(&fs_end, rec, sizeof rec) == 0 && at && sscanf(at, "sin su muestra %lu", &unknown) == 1
          && unknown == unknown_before + 1,
          "pero un hallazgo sobre ella no produce .mrepro (no entra en el formato), y el gate lo cuenta");
    drain_all();
}

/* ------------------------------------------------------------------ */
/* RESP en el slot 3: el tercer protocolo                              */
/* ------------------------------------------------------------------ */

#define SET_CMD(k, v) "*3\r\n$3\r\nSET\r\n" k v
#define K_COLOR "$5\r\ncolor\r\n"
#define V_AZUL "$4\r\nazul\r\n"

static void resp_net(const char *text)
{
    net_data(S3, (const uint8_t *)text, (uint32_t)strlen(text));
}

static void resp_slot(const char *text)
{
    slot_send(3, SOT_STREAM_DATA, 0, (const uint8_t *)text, (uint32_t)strlen(text));
}

static void reopen_slot3(void)
{
    net_open(S3, L_SLOT3_PORT);
    drain_all();
    sync_receiver(3);
}

/* ¿Salió exactamente `text` hacia la red? NULL: la conexión se cortó sin mandar nada. */
static bool net_sees(const char *text)
{
    record_t r = take_record(&net_end);
    if (!text) return r.got && r.header.type == SOT_STREAM_CLOSE;
    return same_bytes(&r, (const uint8_t *)text, strlen(text));
}

static void test_resp(void)
{
    const uint8_t *payload;
    size_t len;
    static const char get_color[] = "*2\r\n$3\r\nGET\r\n" K_COLOR;
    static const char ping[] = "*1\r\n$4\r\nPING\r\n";

    reopen_slot3();
    resp_net(SET_CMD(K_COLOR, V_AZUL));
    record_t capsule = take_record(&slot_end[3]);
    CHECK(capsule.got && open_as(3, &capsule, &payload, &len) == MC_CAP_OK && len == sizeof SET_CMD(K_COLOR, V_AZUL) - 1
          && !memcmp(payload, SET_CMD(K_COLOR, V_AZUL), len), "un SET llega al slot 3 en una capsula, tal como vino");
    CHECK(last_event().kind == SOT_MEV_ACCEPT && last_event().slot == 3 && last_event().fc == RESP_OP_SET, "y queda en la bitacora");
    resp_slot("+OK\r\n");
    CHECK(net_sees("+OK\r\n"), "su respuesta sale");

    /* La respuesta tiene que ser de la clase que corresponde al comando. */
    static const struct { const char *ask, *reply; bool leaves; const char *what; } replies[] = {
        { get_color, "$4\r\nazul\r\n", true, "GET: un valor sale" },
        { get_color, "$-1\r\n", true, "GET: el nulo sale" },
        { get_color, "-ERR algo\r\n", true, "GET: un error sale" },
        { get_color, ":7\r\n", false, "GET: un entero no es su respuesta y no sale" },
        { get_color, "+OK\r\n", false, "GET: un texto tampoco" },
        { get_color, "*1\r\n$1\r\na\r\n", false, "GET: ni un arreglo, que no pertenece al contrato" },
        { "*2\r\n$4\r\nINCR\r\n$1\r\nn\r\n", ":8\r\n", true, "INCR: un entero sale" },
        { "*2\r\n$4\r\nINCR\r\n$1\r\nn\r\n", "$1\r\n8\r\n", false, "INCR: un valor no" },
        { ping, "+PONG\r\n", true, "PING: un texto sale" },
        { ping, "$-1\r\n", false, "PING: el nulo no" },
    };
    for (unsigned i = 0; i < sizeof replies / sizeof replies[0]; i++) {
        reopen_slot3();
        resp_net(replies[i].ask);
        drain_all();
        resp_slot(replies[i].reply);
        CHECK(net_sees(replies[i].leaves ? replies[i].reply : NULL), replies[i].what);
    }
    reopen_slot3();
    resp_net(ping);
    drain_all();
    resp_slot("+PONG\r\n+PONG\r\n");
    CHECK(net_sees("+PONG\r\n") && net_sees(NULL), "una respuesta de mas no tiene pedido: sale una y se corta");

    /* De a un pedido. */
    reopen_slot3();
    resp_net(ping);
    CHECK(got_data(3), "el primero pasa");
    resp_net(ping);
    CHECK(!got_data(3) && net_sees(NULL), "otro sin esperar la respuesta se corta");
    CHECK(slot_counter(3, "fuera de secuencia ") == 1, "y se cuenta en su slot");

    /* Lo que el contrato rechaza, y por qué etapa. */
    static const struct { const char *ask; uint16_t status; uint32_t err_at; const char *what; } bad[] = {
        { "*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$1\r\n*\r\n", COMIC_E_ENUM, 1, "CONFIG no pertenece" },
        { "*3\r\n$4\r\nEVAL\r\n$8\r\nreturn 1\r\n$1\r\n0\r\n", COMIC_E_ENUM, 1, "ni EVAL" },
        { "*3\r\n$3\r\nGET\r\n$1\r\na\r\n$1\r\nb\r\n", COMIC_E_WHERE, 1, "GET con un argumento de mas" },
        { "*2\r\n$3\r\nGET\r\n$0\r\n\r\n", COMIC_E_WHERE, 2, "una clave vacia" },
        { "*1\r\n+PING\r\n", PROTO_E_STAGE + RESP_WIRE_E_ELEMENT, 4, "un comando sin largo: lo rechaza la etapa a mano" },
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        reopen_slot3();
        resp_net(bad[i].ask);
        const sot_mev_log_t *log = (const sot_mev_log_t *)events_vaddr;
        sot_mev_t rejected = log->ev[(log->widx - 2) % log->cap];
        CHECK(rejected.kind == SOT_MEV_REJECT && rejected.status == bad[i].status && rejected.err_at == bad[i].err_at
              && !got_data(3) && net_sees(NULL), bad[i].what);
    }
    reopen_slot3();
    resp_net("PING\r\n");
    CHECK(!got_data(3) && net_sees(NULL), "un comando en linea no se puede delimitar: se corta");

    /* Solo lectura. */
    ask_gate(SOT_CTL_ATTENUATE, 3, SOT_ATT_READ);
    reopen_slot3();
    resp_net(get_color);
    CHECK(got_data(3), "solo lectura: GET pasa");
    resp_slot("$-1\r\n");
    drain_all();
    resp_net(SET_CMD(K_COLOR, V_AZUL));
    CHECK(!got_data(3) && net_sees("-NOPERM this user has no permissions to run the 'set' command\r\n"),
          "SET lo contesta el gate con el error de un servidor sin ese permiso, y no llega");
    resp_net(get_color);
    CHECK(got_data(3), "y la conexion sigue: el SET atenuado no fue un paso de la sesion");

    /* Deception. */
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_DECEPTION, 0);
    ask_gate(SOT_CTL_ATTENUATE, 3, 0);
    reopen_slot3();
    static const struct { const char *ask, *decoy; } decoys[] = {
        { "*2\r\n$3\r\nGET\r\n$11\r\napp:version\r\n", "$6\r\n4.18.2\r\n" }, { get_color, "$-1\r\n" },
        { SET_CMD(K_COLOR, V_AZUL), "+OK\r\n" }, { ping, "+PONG\r\n" },
        { "*2\r\n$6\r\nEXISTS\r\n$7\r\napp:env\r\n", ":1\r\n" }, { "*2\r\n$6\r\nSTRLEN\r\n$7\r\napp:env\r\n", ":10\r\n" },
        { "*2\r\n$3\r\nDEL\r\n" K_COLOR, ":0\r\n" }, { "*2\r\n$4\r\nINCR\r\n$1\r\nn\r\n", ":1\r\n" },
        { "*1\r\n$8\r\nFLUSHALL\r\n", "-ERR unknown command\r\n" }, { "*1\r\n+PING\r\n", "-ERR Protocol error: expected '$'\r\n" },
    };
    for (unsigned i = 0; i < sizeof decoys / sizeof decoys[0]; i++) {
        drain_all();
        resp_net(decoys[i].ask);
        CHECK(net_sees(decoys[i].decoy) && !got_data(3), decoys[i].ask);
    }
    ask_gate(SOT_CTL_ATTENUATE, 3, SOT_ATT_READ | SOT_ATT_WRITE);
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);
    const char *status = ask_gate(SOT_CTL_STATUS, 0, 0);
    CHECK(strstr(status, "contrato resp") != NULL, "`mercury status` muestra el contrato del slot 3");
    CHECK(strstr(status, "alertas de Shadow Twin") != NULL, "y su texto todavia entra entero");
    ask_gate(SOT_CTL_ATTENUATE, 4, SOT_ATT_READ);
    CHECK(sot_merc_slot_attenuation((const sot_merc_status_t *)status_vaddr, 4) == SOT_ATT_READ
          && sot_merc_slot_attenuation((const sot_merc_status_t *)status_vaddr, 0) == (SOT_ATT_READ | SOT_ATT_WRITE),
          "la pagina de estado publica tambien el slot 4, que no entra en el arreglo de v0.2, sin pisar a los demas");
    ask_gate(SOT_CTL_ATTENUATE, 4, SOT_ATT_READ | SOT_ATT_WRITE);
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 4, 0), "tabla de senuelos: cache-web") != NULL, "y su detalle, la tabla de senuelos");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, L_SLOT_COUNT + 1, 0), "no hay tal slot") != NULL, "el detalle de un slot que no existe se rechaza");
    drain_all();
}

/* ------------------------------------------------------------------ */
/* HTTP en el slot 5: el cuarto protocolo (v1.3)                       */
/* ------------------------------------------------------------------ */

#define GET_ROOT "GET / HTTP/1.1\r\nHost: planta\r\n\r\n"
#define HEAD_ROOT "HEAD / HTTP/1.1\r\nHost: planta\r\n\r\n"
#define POST_NOTE "POST /api/v1/notes HTTP/1.1\r\nHost: planta\r\nContent-Length: 4\r\n\r\nhola"
#define POST_LOGIN "POST /login HTTP/1.1\r\nHost: planta\r\nContent-Length: 29\r\n\r\nuser=admin&pass=tr0ub4dor%263"
#define OK_2 "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

static void http_net(const char *text)
{
    net_data(S5, (const uint8_t *)text, (uint32_t)strlen(text));
}

static void http_slot(const char *text)
{
    slot_send(5, SOT_STREAM_DATA, 0, (const uint8_t *)text, (uint32_t)strlen(text));
}

static void reopen_slot5(void)
{
    net_open(S5, L_SLOT5_PORT);
    drain_all();
    sync_receiver(5);
}

/* El evento anterior al último: cuando el gate corta, el último es el cierre de la conexión y el
 * anterior dice por qué. */
static sot_mev_t event_before_close(void)
{
    const sot_mev_log_t *log = (const sot_mev_log_t *)events_vaddr;
    return log->ev[(log->widx - 2) % log->cap];
}

/* Lo que salió hacia la red empieza con `text`. */
static bool net_starts(const char *text)
{
    record_t r = take_record(&net_end);
    return r.got && r.header.type == SOT_STREAM_DATA && r.header.len >= strlen(text) && !memcmp(r.payload, text, strlen(text));
}

/* Saca de lo que el gate le mandó a sotfs la última carga de un señuelo (sot/evidence.h). */
static bool last_payload(sot_payload_t *head, uint8_t *bytes)
{
    uint8_t rec[sizeof(sot_evid_hdr_t) + SOT_MREPRO_MAX];
    bool found = false;
    int n;
    while ((n = sot_ring_get_rec(&fs_end, rec, sizeof rec)) > 0) {
        sot_evid_hdr_t h;
        memcpy(&h, rec, sizeof h);
        if (h.kind != SOT_EVID_PAYLOAD || h.len < sizeof *head || (size_t)n != sizeof h + h.len) continue;
        memcpy(head, rec + sizeof h, sizeof *head);
        memcpy(bytes, rec + sizeof h + sizeof *head, h.len - sizeof *head);
        found = h.len == sizeof *head + head->len;
    }
    return found;
}

static void test_http(void)
{
    const uint8_t *payload;
    size_t len;
    sot_payload_t lure;
    static uint8_t lure_bytes[SOT_MREPRO_MAX];

    /* Pasa, y vuelve. */
    reopen_slot5();
    http_net(GET_ROOT);
    record_t capsule = take_record(&slot_end[5]);
    CHECK(capsule.got && open_as(5, &capsule, &payload, &len) == MC_CAP_OK && len == sizeof GET_ROOT - 1 && !memcmp(payload, GET_ROOT, len),
          "HTTP: un GET llega al slot 5 en una capsula, tal como vino");
    CHECK(last_event().kind == SOT_MEV_ACCEPT && last_event().slot == 5 && last_event().fc == HTTP_OP_GET, "y queda en la bitacora, con su metodo");
    http_slot(OK_2);
    CHECK(net_sees(OK_2), "su respuesta sale");
    http_net(POST_NOTE);
    CHECK(got_data(5), "un POST con su cuerpo tambien pasa");
    http_slot("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
    CHECK(net_sees("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"), "y su respuesta");
    /* Un pedido puede llegar en pedazos, como lo parte TCP: se entrega cuando está entero. */
    net_data(S5, (const uint8_t *)POST_NOTE, 30);
    CHECK(!got_data(5), "medio pedido no se entrega");
    net_data(S5, (const uint8_t *)POST_NOTE + 30, sizeof POST_NOTE - 1 - 30);
    CHECK(got_data(5), "y el resto lo completa");
    http_slot(OK_2);
    drain_all();

    /* La forma de la respuesta depende del pedido. */
    http_net(HEAD_ROOT);
    CHECK(got_data(5), "un HEAD pasa");
    http_slot("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n");
    CHECK(net_sees("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"), "su respuesta no trae Content-Length ni cuerpo, y sale");
    http_net(HEAD_ROOT);
    drain_all();
    http_slot(OK_2);
    CHECK(net_sees(NULL) && event_before_close().kind == SOT_MEV_EGRESS_REJECT, "una respuesta con cuerpo a un HEAD no sale: se corta");
    reopen_slot5();
    http_net(GET_ROOT);
    drain_all();
    http_slot("HTTP/1.1 200 OK\r\n\r\n");
    CHECK(net_sees(NULL), "y una sin Content-Length a un GET tampoco");
    static const char *const bad_replies[] = {
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
    };
    for (unsigned i = 0; i < sizeof bad_replies / sizeof bad_replies[0]; i++) {
        reopen_slot5();
        http_net(GET_ROOT);
        drain_all();
        http_slot(bad_replies[i]);
        CHECK(net_sees(NULL), bad_replies[i]);
    }
    reopen_slot5();
    http_slot(OK_2);
    CHECK(net_sees(NULL), "una respuesta que nadie pidio no sale");

    /* Lo que la frontera no deja pasar, y por qué. Nada de esto llega al slot. */
    static const struct { const char *ask; uint16_t status; const char *what; } bad[] = {
        { "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_TE_AND_CL,
          "HTTP: Transfer-Encoding con Content-Length, las dos maneras de decir donde termina" },
        { "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_TRANSFER, "HTTP: Transfer-Encoding solo" },
        { "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx", PROTO_E_STAGE + HTTP_WIRE_E_LENGTH, "HTTP: dos Content-Length" },
        { "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 01\r\n\r\nx", PROTO_E_STAGE + HTTP_WIRE_E_LENGTH, "HTTP: un Content-Length con un cero adelante" },
        { "GET / HTTP/1.1\r\nHost: a\r\n X-Plegada: 1\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_FOLD, "HTTP: una cabecera plegada" },
        { "GET / HTTP/1.1\r\nHost : a\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_HEADER, "HTTP: un espacio antes de los dos puntos" },
        { "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_HOST, "HTTP: dos Host" },
        { "GET / HTTP/1.1\r\nX: 1\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_HOST, "HTTP: sin Host" },
        { "GET / HTTP/1.0\r\nHost: a\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_VERSION, "HTTP: otra version" },
        { "GET http://otro/ HTTP/1.1\r\nHost: a\r\n\r\n", PROTO_E_STAGE + HTTP_WIRE_E_TARGET, "HTTP: un destino que no esta en forma de origen" },
        { "OPTIONS / HTTP/1.1\r\nHost: a\r\n\r\n", COMIC_E_ENUM, "HTTP: un metodo que no es de los seis" },
        { "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx", COMIC_E_WHERE, "HTTP: un GET con cuerpo" },
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        reopen_slot5();
        http_net(bad[i].ask);
        const sot_mev_log_t *log = (const sot_mev_log_t *)events_vaddr;
        sot_mev_t rejected = log->ev[(log->widx - 2) % log->cap];
        CHECK(rejected.kind == SOT_MEV_REJECT && rejected.status == bad[i].status && !got_data(5) && net_sees(NULL), bad[i].what);
    }
    /* El contrabando clásico: el segundo pedido escondido en lo que el primero dice que es su cuerpo. */
    reopen_slot5();
    http_net("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 37\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n");
    CHECK(!got_data(5) && net_sees(NULL) && event_before_close().status == PROTO_E_STAGE + HTTP_WIRE_E_TE_AND_CL,
          "HTTP: el pedido escondido en el cuerpo de otro no llega al slot, ni entero ni en partes");
    /* El mismo, con el largo en cero: la frontera corta en el primero y el escondido queda atrás, como
     * otro pedido. No importa: el primero ya cortó la conexión y lo que sigue no se mira. */
    reopen_slot5();
    http_net("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a\r\n\r\n");
    CHECK(!got_data(5) && net_sees(NULL) && !take_record(&net_end).got, "ni cuando el largo dice cero y el escondido viene pegado atras");
    reopen_slot5();
    static char long_request[400];
    memset(long_request, 'a', sizeof long_request - 1);
    memcpy(long_request, "GET /", 5);
    http_net(long_request);
    CHECK(!got_data(5) && net_sees(NULL) && event_before_close().kind == SOT_MEV_FRAMING, "HTTP: un pedido que no entra en el limite se corta");

    /* De a un pedido: con uno sin contestar, otro corta la conexión y no se contesta nada. */
    reopen_slot5();
    http_net(GET_ROOT);
    CHECK(got_data(5), "HTTP: el primero pasa");
    unsigned long out_of_turn = slot_counter(5, "fuera de secuencia ");
    http_net(GET_ROOT);
    CHECK(!got_data(5) && net_sees(NULL), "otro sin esperar la respuesta se corta");
    CHECK(slot_counter(5, "fuera de secuencia ") == out_of_turn + 1, "y se cuenta en su slot");

    /* Solo lectura, en vivo: de los seis métodos pasan dos. */
    ask_gate(SOT_CTL_ATTENUATE, 5, SOT_ATT_READ);
    reopen_slot5();
    http_net(GET_ROOT);
    CHECK(got_data(5), "solo lectura: GET pasa");
    http_slot(OK_2);
    drain_all();
    http_net(HEAD_ROOT);
    CHECK(got_data(5), "y HEAD");
    http_slot("HTTP/1.1 200 OK\r\n\r\n");
    drain_all();
    static const char *const writes[] = { "POST", "PUT", "DELETE", "PATCH" };
    for (unsigned i = 0; i < 4; i++) {
        char ask[96];
        snprintf(ask, sizeof ask, "%s /api/v1/notes HTTP/1.1\r\nHost: planta\r\n\r\n", writes[i]);
        http_net(ask);
        CHECK(!got_data(5) && net_sees("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\n\r\n"), writes[i]);
        CHECK(last_event().kind == SOT_MEV_ATTENUATED && last_event().slot == 5, "queda registrado como atenuado");
    }
    http_net(GET_ROOT);
    CHECK(got_data(5), "y la conexion sigue: lo que el gate contesto no fue un paso de la sesion");
    /* Con ese GET sin contestar, un POST que la atenuación frenaría. La negativa del gate llegaría
     * antes que la respuesta del slot y el cliente se la asignaría al GET: no se contesta, se corta. */
    http_net(POST_NOTE);
    CHECK(!got_data(5) && net_sees(NULL), "con un pedido sin contestar, el gate no contesta una negativa por su cuenta: corta");
    ask_gate(SOT_CTL_ATTENUATE, 5, SOT_ATT_READ | SOT_ATT_WRITE);

    /* Deception. */
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_DECEPTION, 0);
    ask_gate(SOT_CTL_ATTENUATE, 5, 0);
    reopen_slot5();
    while (sot_ring_get_rec(&fs_end, lure_bytes, sizeof lure_bytes) > 0) {
    }
    http_net("GET /login HTTP/1.1\r\nHost: planta\r\n\r\n");
    CHECK(net_starts("HTTP/1.1 200 OK\r\nServer: nginx\r\n") && !got_data(5), "deception: /login muestra su formulario, y el slot no se entera");
    http_net("GET /admin HTTP/1.1\r\nHost: planta\r\n\r\n");
    CHECK(net_starts("HTTP/1.1 401 Unauthorized\r\n"), "/admin pide credenciales");
    http_net("GET /api/v1/status HTTP/1.1\r\nHost: planta\r\n\r\n");
    CHECK(net_starts("HTTP/1.1 200 OK\r\n"), "/api/v1/status contesta su estado");
    http_net("HEAD /login HTTP/1.1\r\nHost: planta\r\n\r\n");
    CHECK(net_sees("HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n"), "el señuelo a un HEAD no lleva cuerpo ni Content-Length");
    http_net(POST_LOGIN);
    sot_mev_t decoy = last_event();
    CHECK(net_starts("HTTP/1.1 200 OK\r\n") && !got_data(5) && decoy.kind == SOT_MEV_DECOY_WRITE && decoy.slot == 5,
          "quien manda credenciales a /login recibe un rechazo creible");
    CHECK(last_payload(&lure, lure_bytes) && lure.magic == SOT_PAYLOAD_MAGIC && lure.slot == 5 && lure.kind == SOT_MEV_DECOY_WRITE
          && lure.event_seq == decoy.seq && lure.len == sizeof POST_LOGIN - 1 && !memcmp(lure_bytes, POST_LOGIN, lure.len) && lure.mount == 0,
          "y lo que mando va entero a sotfs, con el numero de su evento: la clave que probo esta ahi");
    CHECK(decoy.len == sizeof POST_LOGIN - 1 && !memcmp(decoy.head, POST_LOGIN, sizeof decoy.head), "el evento lleva los primeros 32 bytes del mismo mensaje");
    http_net("OPTIONS / HTTP/1.1\r\nHost: planta\r\n\r\n");
    CHECK(net_starts("HTTP/1.1 405 Not Allowed\r\n"), "un metodo que no va recibe 405, y la conexion sigue");
    http_net("GET /login HTTP/1.1\r\nHost: planta\r\n\r\n");
    CHECK(net_starts("HTTP/1.1 200 OK\r\n"), "sigue");
    http_net("GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\nabc");
    CHECK(net_starts("HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nConnection: close\r\n") && net_sees(NULL),
          "a un pedido mal formado: 400, avisa que cierra, y el gate cierra");
    CHECK(last_payload(&lure, lure_bytes) && lure.kind == SOT_MEV_DECOY && lure.status == PROTO_E_STAGE + HTTP_WIRE_E_TE_AND_CL,
          "ese intento tambien queda guardado entero, con el motivo del rechazo");
    reopen_slot5();
    http_net(long_request);
    CHECK(net_starts("HTTP/1.1 431 Request Header Fields Too Large\r\n") && net_sees(NULL) && !got_data(5),
          "a lo que no entra en un mensaje: 431, y se cierra");
    CHECK(last_payload(&lure, lure_bytes) && lure.status == 11 && lure.len == SOT_PAYLOAD_MAX && !memcmp(lure_bytes, long_request, lure.len),
          "y queda guardado lo que llego hasta el limite");
    /* Con el slot abierto, deception no cambia lo que pasa: lo que el contrato acepta va al slot. */
    ask_gate(SOT_CTL_ATTENUATE, 5, SOT_ATT_READ);
    reopen_slot5();
    http_net("GET /admin HTTP/1.1\r\nHost: planta\r\n\r\n");
    CHECK(got_data(5), "deception con el slot en solo lectura: un GET va al slot de verdad, tambien a /admin");
    http_net(POST_LOGIN);
    CHECK(!got_data(5) && net_sees(NULL), "y con ese GET sin contestar, el señuelo al POST tampoco se adelanta: se corta");
    ask_gate(SOT_CTL_ATTENUATE, 5, SOT_ATT_READ | SOT_ATT_WRITE);
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "contrato http") != NULL, "`mercury status` muestra el contrato del slot 5");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 6, 0), "tabla de senuelos: panel-web") != NULL, "y su detalle, la tabla de senuelos");
    /* El slot 6 (v1.4) habla el mismo protocolo con otra clave: lo que es del 5 no lo abre el 6, y al revés. */
    net_open(net_id(6, 0), L_SLOT6_PORT);
    drain_all();
    sync_receiver(6);
    net_data(net_id(6, 0), (const uint8_t *)GET_ROOT, sizeof GET_ROOT - 1);
    record_t six = take_record(&slot_end[6]);
    CHECK(six.got && open_as(6, &six, &payload, &len) == MC_CAP_OK && len == sizeof GET_ROOT - 1 && open_as(5, &six, &payload, &len) != MC_CAP_OK,
          "HTTP por :8081 llega al slot 6, sellado con SU clave: el slot 5 no lo puede abrir");
    CHECK(!take_record(&slot_end[5]).got && last_event().slot == 6, "y el slot 5 no se entera");
    sot_tap_hdr_t tapped;
    static uint8_t sample[sizeof tapped + PROTO_MSG_MAX];
    int got_tap = 0, n;
    while ((n = sot_ring_get_rec(&tap_end, sample, sizeof sample)) > 0) {
        memcpy(&tapped, sample, sizeof tapped);
        got_tap = n;
    }
    CHECK(got_tap == (int)(sizeof tapped + sizeof GET_ROOT - 1) && tapped.slot == 6, "el slot 6 tiene gemelo: su pedido va al tap de Shadow Twin");
    drain_all();
}

/* RESP tampoco numera sus respuestas: la misma regla de orden vale para el slot 3 (v1.3). */
static void test_resp_answers_in_order(void)
{
    static const char ping[] = "*1\r\n$4\r\nPING\r\n";
    ask_gate(SOT_CTL_ATTENUATE, 3, SOT_ATT_READ);
    reopen_slot3();
    resp_net(ping);
    CHECK(got_data(3), "RESP: un PING pasa y queda esperando su respuesta");
    resp_net(SET_CMD(K_COLOR, V_AZUL));
    CHECK(!got_data(3) && net_sees(NULL), "un SET que la atenuacion frenaria, con el PING sin contestar: no se contesta el error por adelantado, se corta");
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_DECEPTION, 0);
    reopen_slot3();
    resp_net(ping);
    CHECK(got_data(3), "en deception, igual: el PING pasa");
    resp_net("*1\r\n+PING\r\n");
    CHECK(!got_data(3) && net_sees(NULL), "y el señuelo a un pedido mal formado tampoco se adelanta a esa respuesta");
    ask_gate(SOT_CTL_SET_PROFILE, SOT_PROFILE_HARDENING, 0);
    ask_gate(SOT_CTL_ATTENUATE, 3, SOT_ATT_READ | SOT_ATT_WRITE);
    drain_all();
}

static void test_absent_slot(void)
{
    net_open(S1, L_SLOT1_PORT);
    record_t refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE, "sin slot 1, una conexion a :5020 se cierra hacia la red");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "sin slot 1") != NULL, "y queda contada como sin slot");
    CHECK(strstr(ask_gate(SOT_CTL_ATTENUATE, 1, SOT_ATT_READ), "invalidos") != NULL, "atenuar el slot ausente se rechaza");
    const sot_merc_status_t *page = (const sot_merc_status_t *)status_vaddr;
    CHECK(page->slot_attenuation[1] == SOT_MERC_SLOT_ABSENT, "la pagina de estado lo publica como ausente");
    net_open(S0, L_SLOT0_PORT);
    CHECK(take_record(&slot_end[0]).got, "control: el slot 0 sigue recibiendo sus conexiones");
    CHECK(stub_notified[CH_SLOT1] == 0, "al slot ausente no se lo notifica nunca");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "sin sotfs en este sistema") != NULL && stub_notified[CH_FS] == 0,
          "sin sotfs en el sistema el gate lo informa y no notifica ese canal");
    /* Lo mismo el slot 2: su fila está en la tabla del gate, pero este "SDF" no lo mapea. */
    while (take_record(&net_end).got) {
    }
    net_open(S2, L_SLOT2_PORT);
    refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE && refused.header.conn == S2,
          "sin slot 2, una conexion a :20000 se cierra hacia la red");
    CHECK(page->nslots == L_SLOT_COUNT && page->slot_attenuation[2] == SOT_MERC_SLOT_ABSENT && stub_notified[CH_SLOT2] == 0,
          "la pagina de estado lo publica como ausente y nunca se lo notifica");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "slot2 [LucAs] puerto 20000 | ausente en este sistema") != NULL,
          "y `mercury status` lo dice");
    net_open(S3, L_SLOT3_PORT);
    refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE && stub_notified[CH_SLOT3] == 0, "y lo mismo con el slot 3");
    net_open(net_id(4, 0), L_SLOT4_PORT);
    refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE && sot_merc_slot_attenuation(page, 4) == SOT_MERC_SLOT_ABSENT,
          "y con el slot 4, que ademas la pagina de estado publica en su segundo arreglo");
}

int main(int argc, char **argv)
{
    bool without_slot1 = argc > 1 && !strcmp(argv[1], "sin-slot1");
    setup(!without_slot1);
    if (without_slot1) {
        test_absent_slot();
    } else {
        test_routing_by_port();
        test_links_are_separate();
        test_attenuation_per_slot();
        test_slot_cannot_touch_foreign_connection();
        test_tap_only_audited_slot();
        test_evidence_to_sotfs();
        test_mrepro();
        test_notifications();
        test_quota_isolation();
        test_epochs();
        test_decoy_tables();
        test_dnp3_dispatch();
        test_dnp3_correlation();
        test_dnp3_attenuation();
        test_dnp3_session();
        test_dnp3_decoys();
        test_dnp3_mrepro();
        test_resp();
        test_resp_answers_in_order();
        test_http();
    }
    printf("gate_test%s: %s\n", without_slot1 ? " sin-slot1" : "", fails ? "FALLA" : "ok");
    return fails ? 1 : 0;
}
