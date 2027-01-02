/* SPDX-License-Identifier: MIT
 * proto_resp · RESP2 (el protocolo de Redis) para mercury_gate (el descriptor de proto.h).
 *
 * Igual que en DNP3, el veredicto tiene dos etapas:
 *   1. mercury/resp/resp_wire.c, ESCRITA A MANO: los largos en decimal, los fines
 *      de línea y el nombre del comando. Arma un registro. Si falla, el estado es
 *      PROTO_E_STAGE + su código y el offset es el del mensaje.
 *   2. Los reconocedores GENERADOS (resp_request, resp_reply), sobre el registro:
 *      qué comandos, con cuántos argumentos y de qué largo.
 *
 * Atenuación: PING, GET, EXISTS y STRLEN leen; SET, DEL e INCR escriben.
 *
 * Correlación. RESP no numera los pedidos: la respuesta es la del más viejo. Lo
 * único que se puede exigir es que sea de la CLASE que corresponde a ese
 * comando, y eso lo dice la máquina de sesión de acá abajo: después de un GET,
 * un valor, un nulo o un error, y ninguna otra cosa. Para que "ese comando" sea
 * uno, la máquina no admite otro pedido hasta que se conteste el anterior. Es
 * más estricto que Redis, que acepta pedidos encadenados: un cliente que los
 * encadena se queda sin conexión.
 */
#include "proto.h"
#include <sot/ctl.h>
#include "resp_decoy.h"
#include "resp_reply.h"
#include "resp_request.h"
#include "resp_wire.h"

/* ------------------------------------------------------------------ */
/* Un pedido, y una respuesta de su clase                              */
/* ------------------------------------------------------------------ */

enum { IDLE, WANTS_TEXT, WANTS_NUMBER, WANTS_VALUE, NSTATES };
enum { ASK_TEXT, ASK_NUMBER, ASK_VALUE, GOT_TEXT, GOT_NUMBER, GOT_VALUE, GOT_ERROR };

/* Todo lo que no figura se rechaza (session.h): un pedido con otro sin contestar, y una
 * respuesta de otra clase. */
static const session_rule_t turn_rules[] = {
    { IDLE,         ASK_TEXT,   0, WANTS_TEXT,   SESSION_PASS },
    { IDLE,         ASK_NUMBER, 0, WANTS_NUMBER, SESSION_PASS },
    { IDLE,         ASK_VALUE,  0, WANTS_VALUE,  SESSION_PASS },
    { WANTS_TEXT,   GOT_TEXT,   0, IDLE, SESSION_PASS },
    { WANTS_TEXT,   GOT_ERROR,  0, IDLE, SESSION_PASS },
    { WANTS_NUMBER, GOT_NUMBER, 0, IDLE, SESSION_PASS },
    { WANTS_NUMBER, GOT_ERROR,  0, IDLE, SESSION_PASS },
    { WANTS_VALUE,  GOT_VALUE,  0, IDLE, SESSION_PASS },
    { WANTS_VALUE,  GOT_ERROR,  0, IDLE, SESSION_PASS },
};
static const session_machine_t one_at_a_time = {
    .name = "de a un pedido, y respuesta de su clase",
    .rules = turn_rules, .nrules = sizeof turn_rules / sizeof turn_rules[0], .nstates = NSTATES,
    .err_at = RESP_REC_OP,
};

static uint8_t event_of_command(uint8_t op)
{
    switch (op) {
    case RESP_OP_PING: case RESP_OP_SET: return ASK_TEXT;
    case RESP_OP_GET:                    return ASK_VALUE;
    default:                             return ASK_NUMBER;
    }
}

static uint8_t event_of_reply(uint8_t kind)
{
    switch (kind) {
    case RESP_TEXT:    return GOT_TEXT;
    case RESP_INTEGER: return GOT_NUMBER;
    case RESP_ERROR:   return GOT_ERROR;
    default:           return GOT_VALUE;        /* un valor, o el nulo */
    }
}

/* ------------------------------------------------------------------ */
/* Veredicto                                                           */
/* ------------------------------------------------------------------ */

static bool reads(uint8_t op)
{
    return op == RESP_OP_PING || op == RESP_OP_GET || op == RESP_OP_EXISTS || op == RESP_OP_STRLEN;
}

/* Etapa 1 y etapa 2 sobre un pedido. Si acepta, `q->key` apunta dentro de `record`. */
static int parse_request(const uint8_t *msg, uint32_t len, uint8_t *record, resp_decoy_request_t *q, uint32_t *err_at)
{
    comic_ev ev[RESP_REQUEST_V1_EV_MAX];
    size_t nev = 0, at = 0;
    uint32_t record_len = 0;
    resp_wire_status_t wire = resp_request_record(msg, len, record, RESP_RECORD_MAX, &record_len, err_at);
    if (wire != RESP_WIRE_OK) return PROTO_E_STAGE + (int)wire;
    int st = resp_request_v1_parse(record, record_len, ev, RESP_REQUEST_V1_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st != COMIC_OK) return st;
    *q = (resp_decoy_request_t){ 0 };
    for (size_t i = 0; i < nev; i++) {
        switch (ev[i].id) {
        case RESP_REQUEST_V1_F_op:
            q->op = (uint8_t)ev[i].val;
            break;
        case RESP_REQUEST_V1_F_get_key: case RESP_REQUEST_V1_F_exists_key: case RESP_REQUEST_V1_F_strlen_key:
        case RESP_REQUEST_V1_F_set_key: case RESP_REQUEST_V1_F_del_key: case RESP_REQUEST_V1_F_incr_key:
            q->key = record + ev[i].off;
            q->key_len = (uint8_t)ev[i].len;
            break;
        default:
            break;
        }
    }
    return COMIC_OK;
}

static int resp_request(const uint8_t *msg, uint32_t len, proto_request_t *out, uint32_t *err_at)
{
    uint8_t record[RESP_RECORD_MAX];
    resp_decoy_request_t q;
    int st = parse_request(msg, len, record, &q, err_at);
    if (st != COMIC_OK) return st;
    out->function = q.op;
    out->att_class = reads(q.op) ? SOT_ATT_READ : SOT_ATT_WRITE;
    out->expects_response = true;
    out->correlation = 0;                       /* RESP no numera: es la del más viejo */
    out->step = (session_event_t){ .event = event_of_command(q.op) };
    return COMIC_OK;
}

static int resp_response(const uint8_t *msg, uint32_t len, proto_response_t *out, uint32_t *err_at)
{
    uint8_t record[RESP_RECORD_MAX];
    comic_ev ev[RESP_REPLY_V1_EV_MAX];
    size_t nev = 0, at = 0;
    uint32_t record_len = 0;
    resp_wire_status_t wire = resp_reply_record(msg, len, record, sizeof record, &record_len, err_at);
    if (wire != RESP_WIRE_OK) return PROTO_E_STAGE + (int)wire;
    int st = resp_reply_v1_parse(record, record_len, ev, RESP_REPLY_V1_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st != COMIC_OK) return st;
    out->function = (uint8_t)ev[0].val;         /* el primer campo del contrato es la clase */
    out->correlation = 0;
    out->step = (session_event_t){ .event = event_of_reply(out->function) };
    return COMIC_OK;
}

static uint8_t resp_peek_function(const uint8_t *msg, uint32_t len)
{
    uint8_t record[RESP_RECORD_MAX];
    uint32_t record_len, err_at;
    if (resp_request_record(msg, len, record, sizeof record, &record_len, &err_at) != RESP_WIRE_OK) return 0;
    return record[RESP_REC_OP];
}

/* ------------------------------------------------------------------ */
/* Lo que contesta el gate                                             */
/* ------------------------------------------------------------------ */

static proto_answer_t answered(size_t n, size_t *out_len, proto_answer_t otherwise)
{
    *out_len = n;
    return n ? PROTO_ANSWER_MESSAGE : otherwise;
}

static proto_answer_t resp_refuse(const uint8_t *msg, uint32_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t record[RESP_RECORD_MAX];
    resp_decoy_request_t q;
    uint32_t err_at;
    if (parse_request(msg, len, record, &q, &err_at) != COMIC_OK) return PROTO_ANSWER_NONE;
    return answered(resp_refusal(&q, out, cap), out_len, PROTO_ANSWER_NONE);
}

static proto_answer_t resp_decoy_attenuated(const void *decoys, const uint8_t *msg, uint32_t len, uint8_t *out, size_t cap,
                                            size_t *out_len)
{
    uint8_t record[RESP_RECORD_MAX];
    resp_decoy_request_t q;
    uint32_t err_at;
    if (parse_request(msg, len, record, &q, &err_at) != COMIC_OK) return PROTO_ANSWER_NONE;
    return answered(resp_decoy_answer(decoys, &q, out, cap), out_len, PROTO_ANSWER_NONE);
}

static proto_answer_t resp_decoy_rejected(const void *decoys, const uint8_t *msg, uint32_t len, int status, uint32_t err_at,
                                          uint8_t *out, size_t cap, size_t *out_len)
{
    (void)msg;
    (void)len;
    (void)err_at;
    return answered(resp_decoy_reject(decoys, (uint16_t)status, out, cap), out_len, PROTO_ANSWER_SILENCE);
}

static const char *resp_decoys_name(const void *decoys)
{
    return ((const resp_decoy_table_t *)decoys)->name;
}

const gate_proto_t proto_resp = {
    .name = "resp",
    .contracts = "resp.request v1, resp.reply v1 + largos en decimal a mano",
    .request_hash = RESP_REQUEST_V1_GRAMMAR_HASH,
    .length_offset = 1,
    .skips_unanswered = false,
    .reject_answers_unchecked = false,
    .answers_in_order = true,
    .machine = &one_at_a_time,
    .frame = resp_frame_size,
    .request = resp_request,
    .response = resp_response,
    .peek_function = resp_peek_function,
    .refuse = resp_refuse,
    .decoy_attenuated = resp_decoy_attenuated,
    .decoy_rejected = resp_decoy_rejected,
    .decoys_name = resp_decoys_name,
};
