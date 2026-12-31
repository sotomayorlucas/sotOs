/* SPDX-License-Identifier: MIT
 * audit_modbus · cómo se lee a un servidor Modbus/TCP legado desde afuera.
 *
 * Es lo que hasta v0.3 estaba dentro de shadow.c, sin cambios. En MercuriOS el
 * sandbox corría un arnés que proyectaba los campos tal como libmodbus los
 * había parseado. Acá el gemelo es el binario sin instrumentar, así que la
 * proyección sale de su respuesta: Modbus devuelve en eco la dirección y el
 * valor de las escrituras, y la cantidad de bytes de una lectura es función de
 * la cantidad pedida. La dirección de una lectura NO se puede observar así
 * (OPEN_PROBLEMS P-06).
 */
#include "audit.h"
#include <string.h>
#include <sot/evidence.h>
#include "modbus_tcp_request.h"

/* El contrato reconoce el mensaje del cable tal cual. */
static bool modbus_oracle_input(const uint8_t *msg, uint32_t len, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    if (len > cap) return false;
    memcpy(out, msg, len);
    *out_len = len;
    return true;
}

/* Todo pedido Modbus/TCP lleva respuesta. */
static bool modbus_expects_reply(const uint8_t *msg, uint32_t len)
{
    (void)msg;
    (void)len;
    return true;
}

static bool is_exception(const uint8_t *reply, uint32_t len)
{
    return len >= 9 && (reply[7] & 0x80);
}

static uint16_t modbus_reply_verdict(const uint8_t *reply, uint32_t len)
{
    if (len == 0) return SOT_TWIN_SILENT;
    if (is_exception(reply, len)) return reply[8];      /* el código de excepción */
    return SOT_TWIN_ACCEPTED;
}

static bool modbus_projection_matches(const uint8_t *req, uint32_t len, const uint8_t *rep, uint32_t reply_len)
{
    if (len < 12 || reply_len < 9) return false;
    if (memcmp(req, rep, 2) != 0 || req[6] != rep[6] || req[7] != rep[7]) return false;   /* tid, unidad, función */
    uint32_t qty = ((uint32_t)req[10] << 8) | req[11];
    switch (req[7]) {
    case 1: case 2:
        return rep[8] == (qty + 7) / 8;
    case 3: case 4:
        return rep[8] == qty * 2;
    case 5: case 6: case 15: case 16:
        return reply_len >= 12 && memcmp(req + 8, rep + 8, 4) == 0;   /* dirección y valor/cantidad */
    default:
        return false;
    }
}

static uint8_t modbus_peek_function(const uint8_t *msg, uint32_t len)
{
    return len > 7 ? msg[7] : 0;
}

const audit_proto_t audit_modbus_tcp = {
    .name = "modbus-tcp",
    .request_hash = MODBUS_TCP_REQUEST_V1_GRAMMAR_HASH,
    .fresh_twin_per_sample = false,     /* cada pedido Modbus se contesta por sí solo */
    .oracle_input = modbus_oracle_input,
    .expects_reply = modbus_expects_reply,
    .reply_verdict = modbus_reply_verdict,
    .projection_matches = modbus_projection_matches,
    .peek_function = modbus_peek_function,
};
