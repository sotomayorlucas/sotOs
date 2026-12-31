/* SPDX-License-Identifier: MIT
 * proto_modbus · Modbus/TCP para mercury_gate (el descriptor de proto.h).
 *
 * Es lo que hasta v0.3 estaba escrito dentro de gate.c, sin cambios de
 * comportamiento: la delimitación por la longitud MBAP, los dos reconocedores
 * generados (modbus_tcp_request, modbus_tcp_response), la clase de cada
 * función, la correlación por transacción, unidad y función, y las respuestas
 * que arma el gate (la excepción y los señuelos de decoy.c).
 *
 * Todo es función de sus argumentos. Los campos de un mensaje aceptado salen
 * de la cinta del reconocedor; lo único que se lee por offset es lo que hace
 * falta para contestarle una excepción a un pedido que el contrato rechazó,
 * donde no hay cinta.
 */
#include "proto.h"
#include <sot/ctl.h>
#include "decoy.h"
#include "modbus_tcp_request.h"
#include "modbus_tcp_response.h"

#define ADU_MAX 260u
#define EXCEPTION_BYTES 9u
#define EXC_ILLEGAL_FUNCTION 1u

/* ------------------------------------------------------------------ */
/* Delimitación                                                        */
/* ------------------------------------------------------------------ */

static int modbus_frame(const uint8_t *b, uint32_t n)
{
    if (n < 6) return 0;
    uint32_t total = 6u + (((uint32_t)b[4] << 8) | b[5]);
    if (total < 8 || total > ADU_MAX) return -1;
    return n >= total ? (int)total : 0;
}

/* ------------------------------------------------------------------ */
/* Contratos                                                           */
/* ------------------------------------------------------------------ */

/* Lo que una respuesta repite del pedido. La excepción a la función f lleva f | 0x80. */
static uint64_t correlation_of(uint16_t tid, uint8_t unit, uint8_t fc)
{
    return ((uint64_t)tid << 16) | ((uint64_t)unit << 8) | (fc & 0x7fu);
}

/* Los campos de un pedido aceptado, leídos de su cinta. Cada función nombra
 * distinto su dirección y su cantidad o valor; acá se juntan. */
static decoy_request_t request_fields(const comic_ev *ev, size_t nev)
{
    decoy_request_t q = { 0 };
    for (size_t i = 0; i < nev; i++) {
        switch (ev[i].id) {
        case MODBUS_TCP_REQUEST_V1_F_tid:
            q.tid = (uint16_t)ev[i].val;
            break;
        case MODBUS_TCP_REQUEST_V1_F_unit:
            q.unit = (uint8_t)ev[i].val;
            break;
        case MODBUS_TCP_REQUEST_V1_F_fc:
            q.fc = (uint8_t)ev[i].val;
            break;
        case MODBUS_TCP_REQUEST_V1_F_rc_addr: case MODBUS_TCP_REQUEST_V1_F_di_addr:
        case MODBUS_TCP_REQUEST_V1_F_hr_addr: case MODBUS_TCP_REQUEST_V1_F_ir_addr:
        case MODBUS_TCP_REQUEST_V1_F_wsc_addr: case MODBUS_TCP_REQUEST_V1_F_wsr_addr:
        case MODBUS_TCP_REQUEST_V1_F_wmc_addr: case MODBUS_TCP_REQUEST_V1_F_wmr_addr:
            q.addr = (uint16_t)ev[i].val;
            break;
        case MODBUS_TCP_REQUEST_V1_F_rc_qty: case MODBUS_TCP_REQUEST_V1_F_di_qty:
        case MODBUS_TCP_REQUEST_V1_F_hr_qty: case MODBUS_TCP_REQUEST_V1_F_ir_qty:
        case MODBUS_TCP_REQUEST_V1_F_wsc_value: case MODBUS_TCP_REQUEST_V1_F_wsr_value:
        case MODBUS_TCP_REQUEST_V1_F_wmc_qty: case MODBUS_TCP_REQUEST_V1_F_wmr_qty:
            q.quantity_or_value = (uint16_t)ev[i].val;
            break;
        default:
            break;
        }
    }
    return q;
}

/* El reconocedor de pedidos y, si acepta, sus campos. */
static int parse_request(const uint8_t *msg, uint32_t len, decoy_request_t *fields, uint32_t *err_at)
{
    comic_ev ev[MODBUS_TCP_REQUEST_V1_EV_MAX];
    size_t nev = 0, at = 0;
    int st = modbus_tcp_request_v1_parse(msg, len, ev, MODBUS_TCP_REQUEST_V1_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st == COMIC_OK) {
        *fields = request_fields(ev, nev);
    }
    return st;
}

static int modbus_request(const uint8_t *msg, uint32_t len, proto_request_t *out, uint32_t *err_at)
{
    decoy_request_t q;
    int st = parse_request(msg, len, &q, err_at);
    if (st != COMIC_OK) return st;
    out->function = q.fc;
    out->att_class = q.fc <= 4 ? SOT_ATT_READ : SOT_ATT_WRITE;      /* 01 a 04 leen; 05, 06, 15 y 16 escriben */
    out->expects_response = true;
    out->correlation = correlation_of(q.tid, q.unit, q.fc);
    return COMIC_OK;
}

static int modbus_response(const uint8_t *msg, uint32_t len, proto_response_t *out, uint32_t *err_at)
{
    comic_ev ev[MODBUS_TCP_RESPONSE_V1_EV_MAX];
    size_t nev = 0, at = 0;
    uint8_t fc = 0, unit = 0;
    uint16_t tid = 0;
    int st = modbus_tcp_response_v1_parse(msg, len, ev, MODBUS_TCP_RESPONSE_V1_EV_MAX, &nev, &at);
    *err_at = (uint32_t)at;
    if (st != COMIC_OK) return st;
    for (size_t i = 0; i < nev; i++) {
        if (ev[i].id == MODBUS_TCP_RESPONSE_V1_F_fc) {
            fc = (uint8_t)ev[i].val;
        } else if (ev[i].id == MODBUS_TCP_RESPONSE_V1_F_unit) {
            unit = (uint8_t)ev[i].val;
        } else if (ev[i].id == MODBUS_TCP_RESPONSE_V1_F_tid) {
            tid = (uint16_t)ev[i].val;
        }
    }
    out->function = fc;
    out->correlation = correlation_of(tid, unit, fc);
    return COMIC_OK;
}

static uint8_t modbus_peek_function(const uint8_t *msg, uint32_t len)
{
    return len > 7 ? msg[7] : 0;
}

/* ------------------------------------------------------------------ */
/* Lo que contesta el gate                                             */
/* ------------------------------------------------------------------ */

/* Una excepción Modbus al pedido `req`, del que se repiten transacción, unidad y función. */
static proto_answer_t exception(const uint8_t *req, uint32_t len, uint8_t code, uint8_t *out, size_t cap, size_t *out_len)
{
    if (len < 8 || cap < EXCEPTION_BYTES) return PROTO_ANSWER_NONE;
    const uint8_t r[EXCEPTION_BYTES] = { req[0], req[1], 0, 0, 0, 3, req[6], (uint8_t)(req[7] | 0x80), code };
    for (unsigned i = 0; i < EXCEPTION_BYTES; i++) {
        out[i] = r[i];
    }
    *out_len = EXCEPTION_BYTES;
    return PROTO_ANSWER_MESSAGE;
}

static proto_answer_t modbus_refuse(const uint8_t *msg, uint32_t len, uint8_t *out, size_t cap, size_t *out_len)
{
    return exception(msg, len, EXC_ILLEGAL_FUNCTION, out, cap, out_len);
}

static proto_answer_t modbus_decoy_attenuated(const void *decoys, const uint8_t *msg, uint32_t len, uint8_t *out,
                                              size_t cap, size_t *out_len)
{
    decoy_request_t q;
    uint32_t err_at;
    if (parse_request(msg, len, &q, &err_at) != COMIC_OK) return PROTO_ANSWER_NONE;
    uint8_t refused = decoy_device_exception(decoys, &q);      /* lo que contestaría el equipo que se aparenta */
    if (refused) return exception(msg, len, refused, out, cap, out_len);
    *out_len = decoy_answer(decoys, &q, out, cap);
    return *out_len ? PROTO_ANSWER_MESSAGE : PROTO_ANSWER_NONE;
}

static proto_answer_t modbus_decoy_rejected(const void *decoys, const uint8_t *msg, uint32_t len, int status,
                                            uint32_t err_at, uint8_t *out, size_t cap, size_t *out_len)
{
    return exception(msg, len, decoy_exception_for(decoys, (uint16_t)status, err_at), out, cap, out_len);
}

static const char *modbus_decoys_name(const void *decoys)
{
    return ((const decoy_table_t *)decoys)->name;
}

const gate_proto_t proto_modbus_tcp = {
    .name = "modbus-tcp",
    .contracts = "modbus.tcp.request v1, modbus.tcp.response v1",
    .request_hash = MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH,
    .length_offset = 4,
    .skips_unanswered = false,
    .reject_answers_unchecked = true,
    .frame = modbus_frame,
    .request = modbus_request,
    .response = modbus_response,
    .peek_function = modbus_peek_function,
    .refuse = modbus_refuse,
    .decoy_attenuated = modbus_decoy_attenuated,
    .decoy_rejected = modbus_decoy_rejected,
    .decoys_name = modbus_decoys_name,
};
