/* SPDX-License-Identifier: MIT
 * proto_dnp3 · DNP3 sobre TCP para mercury_gate (el descriptor de proto.h).
 *
 * Un mensaje es una trama de enlace con un fragmento de aplicación entero, o un
 * sondeo del enlace (REQUEST_LINK_STATUS y su LINK_STATUS), que no lleva datos. El
 * veredicto tiene dos etapas, y conviene no confundirlas:
 *
 *   1. mercury/dnp3/dnp3_link.c, ESCRITA A MANO: comprueba que la trama mide lo
 *      que dice su LEN, el CRC-16 de la cabecera y el de cada bloque, y arma el
 *      registro sin CRC. Si falla, el estado es PROTO_E_STAGE + su código y el
 *      offset es el de la trama.
 *   2. Los reconocedores GENERADOS por comic-rs (dnp3_request, dnp3_response),
 *      sobre ese registro: sincronía, LEN, control, direcciones, transporte,
 *      control de aplicación, función, IIN. Si rechazan, el estado es el de
 *      comic y el offset es el del registro (uno más que en la trama, hasta
 *      el CRC de la cabecera).
 *
 * Atenuación: la clase de cada función sale de la tabla de dnp3_app.c.
 *
 * Correlación: una respuesta contesta a un pedido si
 * repite su secuencia de aplicación y trae sus direcciones invertidas. El
 * gate la busca entre los pedidos pendientes de la conexión; los anteriores al
 * que encuentra se dan por no contestados (una estación calla ante lo que no
 * es para ella, y eso no puede dejar la conexión inservible). Límites: la
 * secuencia es de 4 bits, así que dos pedidos pendientes con la misma
 * secuencia no se distinguen (se toma el más viejo); una respuesta de varios
 * fragmentos y una no solicitada no pertenecen al contrato de salida y no
 * salen. CONFIRM y las variantes "sin respuesta" no dejan nada pendiente.
 *
 * Seleccionar y operar (v0.8). Un OPERATE pasa solo si el pedido anterior de esa
 * conexión fue su SELECT: los mismos objetos, byte a byte, las mismas
 * direcciones, la secuencia siguiente (IEEE 1815, 4.4.4), y la estación ya lo
 * confirmó con el eco exacto de esos objetos, que es como dice que todos quedaron
 * seleccionados. Si no, se corta como un pedido fuera de contrato. Es la tabla
 * `select_rules` de acá abajo; la interpreta session.c y el estado lo guarda el
 * gate. Límites: la norma pone además un plazo, y el gate no tiene reloj: lo
 * sigue haciendo cumplir la estación. Y un OPERATE repetido, que una estación
 * contesta otra vez, acá no pasa: su SELECT ya se usó.
 *
 * Lo que contesta el gate lo arma dnp3_decoy.c como registro; acá se le ponen
 * los CRC. Los campos de un pedido aceptado salen de la cinta. A un pedido
 * rechazado solo se le contesta cuando el contrato lo rechazó de la función en
 * adelante: entonces las direcciones y las secuencias, que están antes en el
 * registro, ya pasaron sus predicados. Si lo rechazó el enlace, o un campo
 * anterior, el señuelo es callar, que es lo que hace una estación con una
 * trama que descarta.
 */
#include "proto.h"
#include <sot/ctl.h>
#include "dnp3_app.h"
#include "dnp3_decoy.h"
#include "dnp3_link.h"
#include "dnp3_request.h"
#include "dnp3_response.h"

/* Dónde cae el código de función en la TRAMA: cabecera, su CRC, transporte y control. */
#define WIRE_FUNCTION_OFFSET 12u

/* ------------------------------------------------------------------ */
/* Contratos                                                           */
/* ------------------------------------------------------------------ */

static uint64_t correlation_of(uint8_t app_seq, uint16_t master, uint16_t outstation)
{
    return ((uint64_t)master << 24) | ((uint64_t)outstation << 8) | app_seq;
}

/* La "secuencia" con que se correlaciona un sondeo del enlace: no lleva ninguna, y no puede
 * confundirse con las de aplicación, que son de cuatro bits. */
#define LINK_STATUS_SEQ 0xffu

/* ------------------------------------------------------------------ */
/* Seleccionar y operar                                                */
/* ------------------------------------------------------------------ */

enum { IDLE, SELECTING, SELECTED, NSTATES };
enum { EV_OTHER, EV_SELECT, EV_OPERATE, EV_REPLY, EV_NEUTRAL };

/* La marca de un evento es la secuencia que tiene que tener el SELECT que le corresponde, y
 * la clave, direcciones y objetos. EV_NEUTRAL (sondeos del enlace, CONFIRM) no es un paso. */
static const session_rule_t select_rules[] = {
    { IDLE,      EV_SELECT,  0, SELECTING, SESSION_REMEMBER },
    { IDLE,      EV_OPERATE, 0, IDLE,      SESSION_REFUSE },
    { IDLE,      SESSION_ANY, 0, IDLE,     SESSION_PASS },

    { SELECTING, EV_REPLY,   SESSION_IF_SAME_TAG | SESSION_IF_SAME_KEY, SELECTED, SESSION_PASS },
    { SELECTING, EV_REPLY,   SESSION_IF_SAME_TAG, IDLE, SESSION_PASS },     /* la estación no lo seleccionó */
    { SELECTING, EV_REPLY,   0, SELECTING, SESSION_PASS },                  /* contesta a un pedido anterior */
    { SELECTING, EV_NEUTRAL, 0, SELECTING, SESSION_PASS },
    { SELECTING, EV_SELECT,  0, SELECTING, SESSION_REMEMBER },
    { SELECTING, EV_OPERATE, 0, IDLE,      SESSION_REFUSE },                /* sin esperar la confirmación */
    { SELECTING, SESSION_ANY, 0, IDLE,     SESSION_PASS },

    { SELECTED,  EV_OPERATE, SESSION_IF_SAME_TAG | SESSION_IF_SAME_KEY, IDLE, SESSION_PASS },
    { SELECTED,  EV_OPERATE, 0, IDLE,      SESSION_REFUSE },
    { SELECTED,  EV_REPLY,   0, SELECTED,  SESSION_PASS },
    { SELECTED,  EV_NEUTRAL, 0, SELECTED,  SESSION_PASS },
    { SELECTED,  EV_SELECT,  0, SELECTING, SESSION_REMEMBER },
    { SELECTED,  SESSION_ANY, 0, IDLE,     SESSION_PASS },                  /* otro pedido en el medio la anula */
};
static const session_machine_t select_before_operate = {
    .name = "seleccionar antes de operar",
    .rules = select_rules, .nrules = sizeof select_rules / sizeof select_rules[0], .nstates = NSTATES,
    .err_at = DNP3_REC_FUNCTION,
};

/* Direcciones y objetos, desde el lado del maestro: la clave de un pedido y la de su respuesta
 * son iguales si los objetos lo son. */
_Static_assert(4 + 247 <= SESSION_KEY_MAX, "los objetos mas largos de un pedido se recuerdan enteros");
static session_event_t select_event(uint8_t event, uint8_t tag, uint16_t master, uint16_t outstation,
                                    const uint8_t *objects, uint32_t objects_len, uint8_t *key)
{
    key[0] = (uint8_t)master;
    key[1] = (uint8_t)(master >> 8);
    key[2] = (uint8_t)outstation;
    key[3] = (uint8_t)(outstation >> 8);
    for (uint32_t i = 0; i < objects_len; i++) {
        key[4 + i] = objects[i];
    }
    return (session_event_t){ .event = event, .tag = tag, .key_len = (uint16_t)(4 + objects_len), .key = key };
}

static uint8_t request_event(uint8_t function)
{
    switch (function) {
    case DNP3_FC_SELECT:  return EV_SELECT;
    case DNP3_FC_OPERATE: return EV_OPERATE;
    case DNP3_FC_CONFIRM: return EV_NEUTRAL;
    default:              return EV_OTHER;
    }
}

/* ------------------------------------------------------------------ */
/* Veredicto                                                           */
/* ------------------------------------------------------------------ */

/* Etapa 1 y etapa 2 sobre un pedido. Si acepta, `fields` apunta dentro de `record`. */
static int parse_request(const uint8_t *msg, uint32_t len, uint8_t *record, dnp3_decoy_request_t *fields,
                         uint32_t *err_at)
{
    comic_ev ev[DNP3_REQUEST_V2_EV_MAX];
    size_t nev = 0, at = 0;
    uint32_t record_len = 0;
    dnp3_link_status_t link = dnp3_deblock(msg, len, DNP3_REQUEST_FIXED, record, DNP3_RECORD_MAX, &record_len, err_at);
    if (link != DNP3_LINK_OK) return PROTO_E_STAGE + (int)link;
    int st = dnp3_request_v2_parse(record, record_len, ev, DNP3_REQUEST_V2_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st != COMIC_OK) return st;
    for (size_t i = 0; i < nev; i++) {
        switch (ev[i].id) {
        case DNP3_REQUEST_V2_F_link_ctrl:
            fields->link_status = ev[i].val == DNP3_CTRL_REQUEST_LINK_STATUS;
            break;
        case DNP3_REQUEST_V2_F_dst:
            fields->dst = (uint16_t)ev[i].val;
            break;
        case DNP3_REQUEST_V2_F_src:
            fields->src = (uint16_t)ev[i].val;
            break;
        case DNP3_REQUEST_V2_F_transport:
            fields->transport_seq = (uint8_t)(ev[i].val & 0x3f);
            break;
        case DNP3_REQUEST_V2_F_app_ctrl:
            fields->app_seq = (uint8_t)(ev[i].val & 0x0f);
            break;
        case DNP3_REQUEST_V2_F_fc:
            fields->function = (uint8_t)ev[i].val;
            break;
        case DNP3_REQUEST_V2_F_objects:
            fields->objects = record + ev[i].off;
            fields->objects_len = (uint8_t)ev[i].len;
            break;
        default:
            break;
        }
    }
    return COMIC_OK;
}

static int dnp3_request(const uint8_t *msg, uint32_t len, proto_request_t *out, uint32_t *err_at)
{
    uint8_t record[DNP3_RECORD_MAX];
    dnp3_decoy_request_t q = { 0 };
    int st = parse_request(msg, len, record, &q, err_at);
    if (st != COMIC_OK) return st;
    if (q.link_status) {
        out->function = 0;
        out->att_class = SOT_ATT_READ;
        out->expects_response = true;
        out->correlation = correlation_of(LINK_STATUS_SEQ, q.src, q.dst);
        out->step = select_event(EV_NEUTRAL, 0, q.src, q.dst, NULL, 0, out->step_key);
        return COMIC_OK;
    }
    dnp3_function_t function = dnp3_function(q.function);
    out->function = q.function;
    out->att_class = function.reads ? SOT_ATT_READ : SOT_ATT_WRITE;
    out->expects_response = function.has_response;
    out->correlation = correlation_of(q.app_seq, q.src, q.dst);
    uint8_t event = request_event(q.function);
    uint8_t tag = event == EV_OPERATE ? (uint8_t)((q.app_seq - 1u) & 0x0fu) : q.app_seq;
    out->step = select_event(event, tag, q.src, q.dst, q.objects, q.objects_len, out->step_key);
    return COMIC_OK;
}

static int dnp3_response(const uint8_t *msg, uint32_t len, proto_response_t *out, uint32_t *err_at)
{
    uint8_t record[DNP3_RECORD_MAX];
    comic_ev ev[DNP3_RESPONSE_V2_EV_MAX];
    size_t nev = 0, at = 0;
    uint32_t record_len = 0;
    uint16_t dst = 0, src = 0;
    uint8_t app_seq = LINK_STATUS_SEQ, iin2 = 0;
    const uint8_t *objects = NULL;
    uint32_t objects_len = 0;
    dnp3_link_status_t link = dnp3_deblock(msg, len, DNP3_RESPONSE_FIXED, record, sizeof record, &record_len, err_at);
    if (link != DNP3_LINK_OK) return PROTO_E_STAGE + (int)link;
    int st = dnp3_response_v2_parse(record, record_len, ev, DNP3_RESPONSE_V2_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st != COMIC_OK) return st;
    for (size_t i = 0; i < nev; i++) {
        if (ev[i].id == DNP3_RESPONSE_V2_F_dst) {
            dst = (uint16_t)ev[i].val;
        } else if (ev[i].id == DNP3_RESPONSE_V2_F_src) {
            src = (uint16_t)ev[i].val;
        } else if (ev[i].id == DNP3_RESPONSE_V2_F_app_ctrl) {
            app_seq = (uint8_t)(ev[i].val & 0x0f);
        } else if (ev[i].id == DNP3_RESPONSE_V2_F_fc) {
            out->function = (uint8_t)ev[i].val;
        } else if (ev[i].id == DNP3_RESPONSE_V2_F_iin2) {
            iin2 = (uint8_t)ev[i].val;
        } else if (ev[i].id == DNP3_RESPONSE_V2_F_objects) {
            objects = record + ev[i].off;
            objects_len = ev[i].len;
        }
    }
    out->correlation = correlation_of(app_seq, dst, src);
    /* Un sondeo del enlace no trae función ni secuencia. Una negativa no confirma nada: va sin objetos. */
    bool refused = (iin2 & DNP3_IIN2_REFUSAL) != 0;
    out->step = select_event(app_seq == LINK_STATUS_SEQ ? EV_NEUTRAL : EV_REPLY, app_seq, dst, src, objects,
                             refused ? 0 : objects_len, out->step_key);
    return COMIC_OK;
}

static uint8_t dnp3_peek_function(const uint8_t *msg, uint32_t len)
{
    return len > WIRE_FUNCTION_OFFSET ? msg[WIRE_FUNCTION_OFFSET] : 0;
}

/* ------------------------------------------------------------------ */
/* Lo que contesta el gate                                             */
/* ------------------------------------------------------------------ */

/* Pasa a trama el registro de respuesta `record`. */
static proto_answer_t as_frame(const uint8_t *record, size_t record_len, uint8_t *out, size_t cap, size_t *out_len)
{
    *out_len = record_len ? dnp3_enblock(record, (uint32_t)record_len, out, (uint32_t)cap) : 0;
    return *out_len ? PROTO_ANSWER_MESSAGE : PROTO_ANSWER_NONE;
}

static proto_answer_t dnp3_refuse(const uint8_t *msg, uint32_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t record[DNP3_RECORD_MAX], answer[DNP3_RECORD_MAX];
    dnp3_decoy_request_t q = { 0 };
    uint32_t err_at;
    if (parse_request(msg, len, record, &q, &err_at) != COMIC_OK) return PROTO_ANSWER_NONE;
    if (q.link_status || !dnp3_function(q.function).has_response) return PROTO_ANSWER_SILENCE;
    return as_frame(answer, dnp3_refusal(&q, answer, sizeof answer), out, cap, out_len);
}

static proto_answer_t dnp3_decoy_attenuated(const void *decoys, const uint8_t *msg, uint32_t len, uint8_t *out,
                                            size_t cap, size_t *out_len)
{
    uint8_t record[DNP3_RECORD_MAX], answer[DNP3_RECORD_MAX];
    dnp3_decoy_request_t q = { 0 };
    uint32_t err_at;
    if (parse_request(msg, len, record, &q, &err_at) != COMIC_OK) return PROTO_ANSWER_NONE;
    if (q.link_status) return as_frame(answer, dnp3_link_status(&q, answer, sizeof answer), out, cap, out_len);
    if (!dnp3_function(q.function).has_response) return PROTO_ANSWER_SILENCE;
    return as_frame(answer, dnp3_decoy_answer(decoys, &q, answer, sizeof answer), out, cap, out_len);
}

/* Lo poco de un pedido RECHAZADO en lo que se puede confiar cuando el contrato llegó
 * hasta la función: lo que está antes de ella en el registro. */
static dnp3_decoy_request_t validated_prefix(const uint8_t *record)
{
    dnp3_decoy_request_t q = { 0 };
    q.dst = (uint16_t)(record[DNP3_REC_DST] | (record[DNP3_REC_DST + 1] << 8));
    q.src = (uint16_t)(record[DNP3_REC_SRC] | (record[DNP3_REC_SRC + 1] << 8));
    q.transport_seq = record[DNP3_REC_TRANSPORT] & 0x3f;
    q.app_seq = record[DNP3_REC_APP_CTRL] & 0x0f;
    return q;
}

static proto_answer_t dnp3_decoy_rejected(const void *decoys, const uint8_t *msg, uint32_t len, int status,
                                          uint32_t err_at, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t record[DNP3_RECORD_MAX], answer[DNP3_RECORD_MAX];
    uint32_t record_len = 0, link_at = 0;
    if (status == PROTO_E_SESSION) {            /* un OPERATE sin su SELECT: el pedido en sí está bien */
        dnp3_decoy_request_t operate = { 0 };
        if (parse_request(msg, len, record, &operate, &link_at) != COMIC_OK) return PROTO_ANSWER_SILENCE;
        return as_frame(answer, dnp3_no_select_answer(decoys, &operate, answer, sizeof answer), out, cap, out_len);
    }
    if (status >= PROTO_E_STAGE || err_at < DNP3_REC_FUNCTION) return PROTO_ANSWER_SILENCE;
    uint8_t iin2 = dnp3_decoy_reject_iin2(decoys, (uint16_t)status, err_at);
    if (iin2 == 0) return PROTO_ANSWER_SILENCE;
    if (dnp3_deblock(msg, len, DNP3_REQUEST_FIXED, record, sizeof record, &record_len, &link_at) != DNP3_LINK_OK
        || record_len <= DNP3_REC_FUNCTION) {
        return PROTO_ANSWER_SILENCE;
    }
    dnp3_decoy_request_t q = validated_prefix(record);
    return as_frame(answer, dnp3_null_response(decoys, &q, iin2, answer, sizeof answer), out, cap, out_len);
}

static const char *dnp3_decoys_name(const void *decoys)
{
    return ((const dnp3_decoy_table_t *)decoys)->name;
}

const gate_proto_t proto_dnp3 = {
    .name = "dnp3",
    .contracts = "dnp3.request v2, dnp3.response v2 + CRC-16 de enlace a mano",
    .request_hash = DNP3_REQUEST_V2_GRAMMAR_HASH,
    .length_offset = 2,
    .skips_unanswered = true,
    .reject_answers_unchecked = false,
    .machine = &select_before_operate,
    .frame = dnp3_frame_size,
    .request = dnp3_request,
    .response = dnp3_response,
    .peek_function = dnp3_peek_function,
    .refuse = dnp3_refuse,
    .decoy_attenuated = dnp3_decoy_attenuated,
    .decoy_rejected = dnp3_decoy_rejected,
    .decoys_name = dnp3_decoys_name,
};
