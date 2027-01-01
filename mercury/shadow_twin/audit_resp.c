/* SPDX-License-Identifier: MIT
 * audit_resp · cómo se lee a un servidor RESP (Redis) legado desde afuera.
 *
 * Oráculo. El contrato resp_request reconoce el registro que arma la etapa
 * escrita a mano (mercury/resp/resp_wire.c): el oráculo pasa por la misma, así
 * que comic-vm da una segunda opinión sobre la parte generada y no sobre los
 * largos en decimal.
 *
 * Qué hizo el legado. Una respuesta de error ("-...") es una negativa; RESP no
 * le pone número, así que todas cuentan con el código 1. Cualquier otra
 * respuesta es que lo atendió. Todo comando se contesta: callar es rechazar.
 *
 * Proyección. Una respuesta no repite nada de su pedido. Lo único que se
 * observa es si es de la clase que corresponde al comando.
 *
 * El legado guarda lo que se le escribe, así que cada muestra va a un gemelo
 * recién arrancado: un GET se juzga contra una base vacía.
 */
#include "audit.h"
#include <sot/evidence.h>
#include "resp_request.h"
#include "resp_wire.h"

#define ERROR_REPLY 1u

static bool resp_oracle_input(const uint8_t *msg, uint32_t len, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    uint32_t err_at;
    return resp_request_record(msg, len, out, cap, out_len, &err_at) == RESP_WIRE_OK;
}

static bool resp_expects_reply(const uint8_t *msg, uint32_t len)
{
    (void)msg;
    (void)len;
    return true;
}

static uint16_t resp_reply_verdict(const uint8_t *reply, uint32_t len)
{
    if (len == 0) return SOT_TWIN_SILENT;
    return reply[0] == '-' ? ERROR_REPLY : SOT_TWIN_ACCEPTED;
}

static uint8_t op_of(const uint8_t *msg, uint32_t len)
{
    uint8_t record[RESP_RECORD_MAX];
    uint32_t record_len, err_at;
    if (resp_request_record(msg, len, record, sizeof record, &record_len, &err_at) != RESP_WIRE_OK) return RESP_OP_UNKNOWN;
    return record[RESP_REC_OP];
}

static bool resp_projection_matches(const uint8_t *msg, uint32_t len, const uint8_t *reply, uint32_t reply_len)
{
    if (reply_len == 0) return false;
    switch (op_of(msg, len)) {
    case RESP_OP_PING: case RESP_OP_SET: return reply[0] == '+';
    case RESP_OP_GET:                    return reply[0] == '$';
    default:                             return reply[0] == ':';
    }
}

const audit_proto_t audit_resp = {
    .name = "resp",
    .request_hash = RESP_REQUEST_V1_GRAMMAR_HASH,
    .fresh_twin_per_sample = true,      /* una base de datos recuerda: es lo que hace */
    .oracle_input = resp_oracle_input,
    .expects_reply = resp_expects_reply,
    .reply_verdict = resp_reply_verdict,
    .projection_matches = resp_projection_matches,
    .peek_function = op_of,
};
