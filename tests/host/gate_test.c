/* SPDX-License-Identifier: MIT
 * Prueba de host de mercury/gate/gate.c: la separación entre slots.
 *
 * Compila el gate real (el mismo gate.c del sistema, con los reconocedores y
 * las claves que genera el build) contra un doble mínimo de Microkit
 * (tests/host/stubs/) y hace de todos sus vecinos por los mismos anillos:
 * net_stack, los dos slots, sotsh_orch y el lector del tap.
 *
 * Qué comprueba, y por qué acá: en QEMU los slots se portan bien. Que un slot
 * comprometido no pueda tocar las conexiones de otro, que cada enlace firme
 * con su clave y lleve su secuencia, que la atenuación de uno no alcance al
 * otro, y que llenar el cupo de conexiones de uno no le quite lugar al otro,
 * solo se puede mirar haciendo de slot hostil y de net_stack.
 *
 * uso: gate_test            los dos slots presentes, con sotfs
 *      gate_test sin-slot1  el slot 1 y sotfs ausentes (como en un SDF que no los mapea)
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
#include "modbus_tcp_request.h"
#include "modbus_tcp_response.h"

/* Lo que el gate exporta como PD. */
extern uintptr_t net_vaddr, slot0_vaddr, slot1_vaddr, tap_vaddr, ctl_vaddr, status_vaddr, events_vaddr,
    shadow_events_vaddr, fs_log_vaddr, shadow_verdict_vaddr;
void init(void);
void notified(microkit_channel ch);

/* Canales del gate en el SDF (mercury/gate/gate.c). */
enum { CH_NET = 1, CH_SHADOW = 2, CH_SLOT0 = 3, CH_SHELL = 4, CH_COMPOSITOR = 5, CH_UI = 6, CH_SLOT1 = 7, CH_FS = 8 };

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

static sot_duplex_t net_end, slot_end[2], shell_end;
static sot_ring_t tap_end;
static sot_ring_t fs_end;           /* la prueba hace de sotfs: consume la evidencia */
static sot_ring_t verdict_end;      /* y de mercury_shadow: produce veredictos */
static mc_capsule_ctx_t slot_rx[2];

typedef struct record {
    int got;                    /* 0 = no había nada */
    sot_stream_hdr_t header;
    uint8_t payload[SOT_STREAM_CHUNK];
} record_t;

static void send_record(sot_duplex_t *end, microkit_channel gate_channel, uint8_t type, uint16_t conn,
                        const void *data, uint32_t len)
{
    uint8_t rec[sizeof(sot_stream_hdr_t) + SOT_STREAM_CHUNK];
    sot_stream_hdr_t header = { .type = type, .conn = conn, .len = len };
    memcpy(rec, &header, sizeof header);
    if (len) {
        memcpy(rec + sizeof header, data, len);
    }
    sot_ring_put_rec(&end->tx, rec, (uint32_t)sizeof header + len);
    notified(gate_channel);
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
    return r;
}

static void net_open(uint16_t conn, uint16_t port)
{
    sot_stream_open_t o = { .peer_ip = 0x0100007f, .peer_port = 40000, .local_port = port };
    send_record(&net_end, CH_NET, SOT_STREAM_OPEN, conn, &o, sizeof o);
}

static void net_data(uint16_t conn, const uint8_t *msg, uint32_t len)
{
    send_record(&net_end, CH_NET, SOT_STREAM_DATA, conn, msg, len);
}

static const microkit_channel slot_channel[2] = { CH_SLOT0, CH_SLOT1 };

/* El id global (el que usan net_stack y el gate) del lugar `place` del cupo de `slot`. */
static uint16_t net_id(int slot, unsigned place)
{
    return (uint16_t)(slot * L_SLOT_CONNS + place);
}

#define S0 net_id(0, 0)     /* la primera conexión del slot 0 */
#define S1 net_id(1, 0)     /* la primera conexión del slot 1 */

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

static void receiver(mc_capsule_ctx_t *rx, const char *node, const uint8_t *public_key)
{
    memset(rx, 0, sizeof *rx);
    mc_node_id(node, rx->self_id);
    mc_node_id("sotos/pd/mercury_gate", rx->peer_id);
    memcpy(rx->grammar_hash, MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH, 32);
    rx->link_public = public_key;
}

static void setup(bool with_slot1)
{
    void *net = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot0 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *slot1 = region(SOT_DUPLEX_SPAN(L_STREAM_RING));
    void *ctl = region(SOT_DUPLEX_SPAN(L_CTL_RING));
    void *tap = region(L_TAP_RING + SOT_RING_ACK_BYTES);
    void *fs_log = region(L_FS_LOG_RING + SOT_RING_ACK_BYTES);
    void *verdict = region(L_VERDICT_RING + SOT_RING_ACK_BYTES);
    net_vaddr = (uintptr_t)net;
    slot0_vaddr = (uintptr_t)slot0;
    slot1_vaddr = with_slot1 ? (uintptr_t)slot1 : 0;
    fs_log_vaddr = with_slot1 ? (uintptr_t)fs_log : 0;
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
    sot_duplex_open(&shell_end, ctl, L_CTL_RING, 0);
    sot_ring_attach(&tap_end, tap, L_TAP_RING);
    sot_ring_attach(&fs_end, fs_log, L_FS_LOG_RING);
    receiver(&slot_rx[0], "sotos/slot/0", mc_gate_slot0_public);
    receiver(&slot_rx[1], "sotos/slot/1", mc_gate_slot1_public);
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
    net_open(net_id(0, 2), 8080);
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
    CHECK(strstr(ask_gate(SOT_CTL_ATTENUATE, 5, SOT_ATT_READ), "invalidos") != NULL, "atenuar un slot que no existe se rechaza");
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
    const char *status = ask_gate(SOT_CTL_STATUS, 0, 0);
    CHECK(strstr(status, "tabla de senuelos: bombeo") && strstr(status, "tabla de senuelos: medidor")
          && strstr(status, "lecturas de tabla 12 | escrituras con eco 4"), "y `mercury status` nombra la tabla de cada slot");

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
    while (take_record(&net_end).got || take_record(&slot_end[0]).got || take_record(&slot_end[1]).got) {
    }
}

/* Saturar un puerto no le quita lugar al otro, en los dos sentidos. La prueba
 * hace de net_stack: primero uno honesto (cada id sale del cupo de su puerto)
 * y después uno que miente (un id del cupo ajeno con el puerto saturado). */
static void test_quota_isolation(void)
{
    static const uint16_t port[2] = { L_SLOT0_PORT, L_SLOT1_PORT };
    for (int full = 0; full < 2; full++) {
        int other = 1 - full;
        drain_all();
        CHECK(fill_quota(full, port[full]) == L_SLOT_CONNS, "un slot recibe todas las conexiones de su cupo");
        const char *status = ask_gate(SOT_CTL_STATUS, 0, 0);
        CHECK(strstr(status, "cupo 4/4") != NULL, "y el gate informa su cupo lleno");
        /* Con ese cupo lleno, el otro slot recibe todas las suyas. */
        CHECK(fill_quota(other, port[other]) == L_SLOT_CONNS,
              "con el cupo de un slot lleno, el otro slot abre todas las conexiones del suyo");
        /* Y cada una funciona: un pedido por la última conexión del otro slot llega a ese slot. */
        net_data(net_id(other, L_SLOT_CONNS - 1), READ_0_2, sizeof READ_0_2);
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
        test_decoy_tables();
    }
    printf("gate_test%s: %s\n", without_slot1 ? " sin-slot1" : "", fails ? "FALLA" : "ok");
    return fails ? 1 : 0;
}
