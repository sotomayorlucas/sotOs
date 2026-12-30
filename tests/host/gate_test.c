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
 * con su clave y lleve su secuencia, y que la atenuación de uno no alcance al
 * otro, solo se puede mirar haciendo de slot hostil.
 *
 * uso: gate_test            los dos slots presentes
 *      gate_test sin-slot1  el slot 1 ausente (como en un SDF que no lo mapea)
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
#include "layout.h"
#include "capsule.h"
#define MC_LINK_NAMED_ONLY
#include "gate_slot0_pk.h"
#include "gate_slot1_pk.h"
#include "modbus_tcp_request.h"

/* Lo que el gate exporta como PD. */
extern uintptr_t net_vaddr, slot0_vaddr, slot1_vaddr, tap_vaddr, ctl_vaddr, status_vaddr, events_vaddr,
    shadow_events_vaddr;
void init(void);
void notified(microkit_channel ch);

/* Canales del gate en el SDF (mercury/gate/gate.c). */
enum { CH_NET = 1, CH_SHADOW = 2, CH_SLOT0 = 3, CH_SHELL = 4, CH_COMPOSITOR = 5, CH_UI = 6, CH_SLOT1 = 7 };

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
    net_vaddr = (uintptr_t)net;
    slot0_vaddr = (uintptr_t)slot0;
    slot1_vaddr = with_slot1 ? (uintptr_t)slot1 : 0;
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
    receiver(&slot_rx[0], "sotos/slot/0", mc_gate_slot0_public);
    receiver(&slot_rx[1], "sotos/slot/1", mc_gate_slot1_public);
}

/* ------------------------------------------------------------------ */
/* Casos                                                               */
/* ------------------------------------------------------------------ */

static void test_routing_by_port(void)
{
    net_open(0, L_SLOT0_PORT);
    record_t a = take_record(&slot_end[0]);
    CHECK(a.got && a.header.type == SOT_STREAM_OPEN && a.header.conn == 0, "una conexion a :502 se abre en el slot 0");
    CHECK(!take_record(&slot_end[1]).got, "y el slot 1 no se entera");
    net_open(1, L_SLOT1_PORT);
    record_t b = take_record(&slot_end[1]);
    CHECK(b.got && b.header.type == SOT_STREAM_OPEN && b.header.conn == 1, "una conexion a :5020 se abre en el slot 1");
    CHECK(!take_record(&slot_end[0]).got, "y el slot 0 no se entera");
    net_open(2, 8080);
    record_t refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE && refused.header.conn == 2,
          "una conexion a un puerto sin slot se cierra hacia la red");
    CHECK(!take_record(&slot_end[0]).got && !take_record(&slot_end[1]).got, "y no llega a ningun slot");
}

static void test_links_are_separate(void)
{
    const uint8_t *payload;
    size_t len;
    net_data(0, READ_0_2, sizeof READ_0_2);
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
    net_data(1, READ_0_2, sizeof READ_0_2);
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
    net_data(1, WRITE_100, sizeof WRITE_100);
    record_t reply = take_record(&net_end);
    CHECK(reply.got && reply.header.conn == 1 && reply.header.len == sizeof ILLEGAL_FUNCTION
          && !memcmp(reply.payload, ILLEGAL_FUNCTION, sizeof ILLEGAL_FUNCTION),
          "una escritura hacia el slot 1 la contesta el gate con una excepcion");
    CHECK(!take_record(&slot_end[1]).got, "y no llega al slot 1");
    net_data(0, WRITE_100, sizeof WRITE_100);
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

/* El slot 1 hace de slot comprometido: nombra la conexión 0, que es del slot 0. */
static void test_slot_cannot_touch_foreign_connection(void)
{
    while (take_record(&net_end).got) {
    }
    slot_send(1, SOT_STREAM_DATA, 0, READ_RESPONSE, sizeof READ_RESPONSE);
    CHECK(!take_record(&net_end).got, "una respuesta del slot 1 por una conexion del slot 0 no sale a la red");
    slot_send(1, SOT_STREAM_CLOSE, 0, NULL, 0);
    CHECK(!take_record(&net_end).got && !take_record(&slot_end[0]).got,
          "y un cierre del slot 1 no corta la conexion del slot 0");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "ajenos 2") != NULL, "el gate cuenta los dos intentos en el slot 1");
    /* La conexión 0 sigue viva y su pedido pendiente es el primero: el slot 0 lo contesta. */
    slot_send(0, SOT_STREAM_DATA, 0, READ_RESPONSE, sizeof READ_RESPONSE);
    record_t out = take_record(&net_end);
    CHECK(out.got && out.header.conn == 0 && out.header.len == sizeof READ_RESPONSE
          && !memcmp(out.payload, READ_RESPONSE, sizeof READ_RESPONSE),
          "la respuesta del slot 0 por su propia conexion si sale");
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
    net_data(1, READ_0_2, sizeof READ_0_2);
    CHECK(stub_notified[CH_SLOT1] == 1 && stub_notified[CH_SLOT0] == 0,
          "un pedido para el slot 1 notifica el canal del slot 1 y no el del slot 0");
    take_record(&slot_end[1]);
}

static void test_absent_slot(void)
{
    net_open(0, L_SLOT1_PORT);
    record_t refused = take_record(&net_end);
    CHECK(refused.got && refused.header.type == SOT_STREAM_CLOSE, "sin slot 1, una conexion a :5020 se cierra hacia la red");
    CHECK(strstr(ask_gate(SOT_CTL_STATUS, 0, 0), "sin slot 1") != NULL, "y queda contada como sin slot");
    CHECK(strstr(ask_gate(SOT_CTL_ATTENUATE, 1, SOT_ATT_READ), "invalidos") != NULL, "atenuar el slot ausente se rechaza");
    const sot_merc_status_t *page = (const sot_merc_status_t *)status_vaddr;
    CHECK(page->slot_attenuation[1] == SOT_MERC_SLOT_ABSENT, "la pagina de estado lo publica como ausente");
    net_open(1, L_SLOT0_PORT);
    CHECK(take_record(&slot_end[0]).got, "control: el slot 0 sigue recibiendo sus conexiones");
    CHECK(stub_notified[CH_SLOT1] == 0, "al slot ausente no se lo notifica nunca");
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
        test_notifications();
    }
    printf("gate_test%s: %s\n", without_slot1 ? " sin-slot1" : "", fails ? "FALLA" : "ok");
    return fails ? 1 : 0;
}
