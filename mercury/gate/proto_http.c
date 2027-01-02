/* SPDX-License-Identifier: MIT
 * proto_http · HTTP/1.1, en un subconjunto estricto, para mercury_gate (el descriptor de proto.h).
 *
 * Igual que en DNP3 y en RESP, el veredicto tiene dos etapas:
 *   1. mercury/http/http_wire.c, ESCRITA A MANO: las líneas, las cabeceras y el
 *      largo del cuerpo. Es la que no deja pasar dos maneras de decir dónde
 *      termina un pedido. Arma un registro. Si falla, el estado es
 *      PROTO_E_STAGE + su motivo y el offset es el del mensaje.
 *   2. Los reconocedores GENERADOS (http_request, http_response), sobre el
 *      registro: qué métodos, qué largo de destino, cuántas cabeceras y qué cuerpo.
 *
 * Atenuación: GET y HEAD leen; POST, PUT, DELETE y PATCH escriben. Con un slot
 * en solo lectura, de los seis métodos pasan dos.
 *
 * Correlación. HTTP/1.1 no numera los pedidos: la respuesta es la del más
 * viejo. La máquina de sesión de acá abajo no admite otro pedido hasta que se
 * conteste el anterior (un cliente que los encadena se queda sin conexión), y
 * exige que la respuesta sea de la forma que corresponde al pedido: la de un
 * HEAD no trae Content-Length ni cuerpo, y toda otra trae Content-Length.
 * Que esa diferencia dependa del pedido es lo que un contrato de un solo
 * mensaje no puede decir, y es donde dos programas suelen no coincidir sobre
 * dónde termina una respuesta.
 */
#include "proto.h"
#include <sot/ctl.h>
#include "http_decoy.h"
#include "http_request.h"
#include "http_response.h"
#include "http_wire.h"

/* ------------------------------------------------------------------ */
/* Un pedido, y una respuesta de su forma                              */
/* ------------------------------------------------------------------ */

enum { IDLE, WANTS_BODY, WANTS_HEAD, NSTATES };
enum { ASK, ASK_HEAD, GOT_SIZED, GOT_BARE };

/* Todo lo que no figura se rechaza (session.h): un pedido con otro sin contestar, una respuesta
 * sin Content-Length a lo que no era un HEAD, y una con Content-Length a un HEAD. */
static const session_rule_t turn_rules[] = {
    { IDLE,       ASK,       0, WANTS_BODY, SESSION_PASS },
    { IDLE,       ASK_HEAD,  0, WANTS_HEAD, SESSION_PASS },
    { WANTS_BODY, GOT_SIZED, 0, IDLE,       SESSION_PASS },
    { WANTS_HEAD, GOT_BARE,  0, IDLE,       SESSION_PASS },
};
static const session_machine_t one_at_a_time = {
    .name = "de a un pedido, y respuesta de su forma",
    .rules = turn_rules, .nrules = sizeof turn_rules / sizeof turn_rules[0], .nstates = NSTATES,
    .err_at = HTTP_REC_METHOD,
};

/* ------------------------------------------------------------------ */
/* Veredicto                                                           */
/* ------------------------------------------------------------------ */

/* Etapa 1 y etapa 2 sobre un pedido. Si acepta, `q->target` apunta dentro de `record`. */
static int parse_request(const uint8_t *msg, uint32_t len, uint8_t *record, http_decoy_request_t *q,
                         uint32_t *err_at)
{
    comic_ev ev[HTTP_REQUEST_V1_EV_MAX];
    size_t nev = 0, at = 0;
    uint32_t record_len = 0;
    http_wire_status_t wire = http_request_record(msg, len, record, HTTP_RECORD_MAX, &record_len, err_at);
    if (wire != HTTP_WIRE_OK) return PROTO_E_STAGE + (int)wire;
    int st = http_request_v1_parse(record, record_len, ev, HTTP_REQUEST_V1_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st != COMIC_OK) return st;
    *q = (http_decoy_request_t){ 0 };
    for (size_t i = 0; i < nev; i++) {
        if (ev[i].id == HTTP_REQUEST_V1_F_method) {
            q->method = (uint8_t)ev[i].val;
        } else if (ev[i].id == HTTP_REQUEST_V1_F_target) {
            q->target = record + ev[i].off;
            q->target_len = ev[i].len;
        }
    }
    return COMIC_OK;
}

static int http_request(const uint8_t *msg, uint32_t len, proto_request_t *out, uint32_t *err_at)
{
    uint8_t record[HTTP_RECORD_MAX];
    http_decoy_request_t q;
    int st = parse_request(msg, len, record, &q, err_at);
    if (st != COMIC_OK) return st;
    out->function = q.method;
    out->att_class = http_method_reads(q.method) ? SOT_ATT_READ : SOT_ATT_WRITE;
    out->expects_response = true;
    out->correlation = 0;                       /* HTTP/1.1 no numera: es la del más viejo */
    out->step = (session_event_t){ .event = q.method == HTTP_OP_HEAD ? ASK_HEAD : ASK };
    return COMIC_OK;
}

static int http_response(const uint8_t *msg, uint32_t len, proto_response_t *out, uint32_t *err_at)
{
    uint8_t record[HTTP_RECORD_MAX];
    comic_ev ev[HTTP_RESPONSE_V1_EV_MAX];
    size_t nev = 0, at = 0;
    uint32_t record_len = 0;
    uint64_t code = 0, sized = 0;
    http_wire_status_t wire = http_response_record(msg, len, record, sizeof record, &record_len, err_at);
    if (wire != HTTP_WIRE_OK) return PROTO_E_STAGE + (int)wire;
    int st = http_response_v1_parse(record, record_len, ev, HTTP_RESPONSE_V1_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st != COMIC_OK) return st;
    for (size_t i = 0; i < nev; i++) {
        if (ev[i].id == HTTP_RESPONSE_V1_F_code) {
            code = ev[i].val;
        } else if (ev[i].id == HTTP_RESPONSE_V1_F_sized) {
            sized = ev[i].val;
        }
    }
    out->function = (uint8_t)(code / 100);      /* la clase del código: 2, 3, 4 o 5 */
    out->correlation = 0;
    out->step = (session_event_t){ .event = sized ? GOT_SIZED : GOT_BARE };
    return COMIC_OK;
}

static uint8_t http_peek_function(const uint8_t *msg, uint32_t len)
{
    return http_peek_method(msg, len);
}

/* ------------------------------------------------------------------ */
/* Lo que contesta el gate                                             */
/* ------------------------------------------------------------------ */

static proto_answer_t answered(size_t n, size_t *out_len, proto_answer_t otherwise)
{
    *out_len = n;
    return n ? PROTO_ANSWER_MESSAGE : otherwise;
}

static proto_answer_t http_refuse(const uint8_t *msg, uint32_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t record[HTTP_RECORD_MAX];
    http_decoy_request_t q;
    uint32_t err_at;
    if (parse_request(msg, len, record, &q, &err_at) != COMIC_OK) return PROTO_ANSWER_NONE;
    return answered(http_refusal(&q, out, cap), out_len, PROTO_ANSWER_NONE);
}

static proto_answer_t http_decoy_attenuated(const void *decoys, const uint8_t *msg, uint32_t len, uint8_t *out,
                                            size_t cap, size_t *out_len)
{
    uint8_t record[HTTP_RECORD_MAX];
    http_decoy_request_t q;
    uint32_t err_at;
    if (parse_request(msg, len, record, &q, &err_at) != COMIC_OK) return PROTO_ANSWER_NONE;
    return answered(http_decoy_answer(decoys, &q, out, cap), out_len, PROTO_ANSWER_NONE);
}

static proto_answer_t http_decoy_rejected(const void *decoys, const uint8_t *msg, uint32_t len, int status,
                                          uint32_t err_at, uint8_t *out, size_t cap, size_t *out_len)
{
    (void)msg;
    (void)len;
    (void)err_at;
    bool closes = false;
    size_t n = http_decoy_reject(decoys, (uint16_t)status, &closes, out, cap);
    *out_len = n;
    if (n == 0) return PROTO_ANSWER_SILENCE;
    return closes ? PROTO_ANSWER_LAST : PROTO_ANSWER_MESSAGE;
}

/* A bytes que no se pudieron delimitar (no entran en un mensaje, o sus cabeceras no terminan), lo
 * que contesta un servidor antes de cortar: que el pedido es demasiado grande. */
static proto_answer_t http_decoy_unframed(const void *decoys, uint8_t *out, size_t cap, size_t *out_len)
{
    *out_len = http_decoy_too_large(decoys, out, cap);
    return *out_len ? PROTO_ANSWER_LAST : PROTO_ANSWER_NONE;
}

static const char *http_decoys_name(const void *decoys)
{
    return ((const http_decoy_table_t *)decoys)->name;
}

const gate_proto_t proto_http = {
    .name = "http",
    .contracts = "http.request v1, http.response v1 + lineas y cabeceras a mano",
    .request_hash = HTTP_REQUEST_V1_GRAMMAR_HASH,
    .length_offset = 0,                         /* no hay un campo fijo: el largo está en una cabecera */
    .skips_unanswered = false,
    .reject_answers_unchecked = false,
    .answers_in_order = true,
    .machine = &one_at_a_time,
    .frame = http_frame_size,
    .request = http_request,
    .response = http_response,
    .peek_function = http_peek_function,
    .refuse = http_refuse,
    .decoy_attenuated = http_decoy_attenuated,
    .decoy_rejected = http_decoy_rejected,
    .decoys_name = http_decoys_name,
    .decoy_unframed = http_decoy_unframed,
};
