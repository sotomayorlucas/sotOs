/* SPDX-License-Identifier: MIT
 * audit_dnp3 · cómo se lee a una estación remota DNP3 legada desde afuera.
 *
 * Oráculo. El contrato dnp3_request no reconoce la trama del cable sino el
 * registro que deja la etapa de enlace (mercury/dnp3/dnp3_link.c), así que el
 * oráculo pasa por esa misma etapa antes de darle la entrada a comic-vm. Es EL
 * MISMO código C que usa el gate: la segunda opinión de comic-vm vale para la
 * parte generada del contrato, no para los CRC, que tienen una sola
 * implementación en el sistema (y una segunda, en Python, solo en las pruebas).
 *
 * Qué hizo el legado. Una estación que no hace lo pedido lo dice en IIN2
 * (función no soportada, objeto desconocido, error de parámetros): eso es un
 * rechazo, con esos bits como código. Si contesta sin ninguno de los tres,
 * actuó. Si calla ante un pedido que lleva respuesta, rechazó; ante uno que no
 * la lleva (CONFIRM, las variantes "sin respuesta") callar es lo esperado.
 *
 * Proyección. Lo único que una respuesta DNP3 repite siempre del pedido es la
 * secuencia de aplicación; es lo que se compara. A un sondeo del enlace, que
 * contestó LINK_STATUS. Qué objetos entendió el
 * legado no se puede observar así en general (OPEN_PROBLEMS P-06).
 *
 * Estado del legado. Una estación DNP3 recuerda cosas entre pedidos: opendnp3,
 * por ejemplo, no contesta un pedido idéntico al anterior con la misma
 * secuencia (lo toma por una retransmisión). El gemelo se reinicia después de
 * CADA muestra (`fresh_twin_per_sample`), así que cada una se juzga contra una
 * estación recién arrancada. Consecuencia: un OPERATE que la frontera dejó pasar
 * no encuentra su SELECT en el gemelo; el gemelo lo contesta igual (con el estado
 * "sin selección" en el eco), y eso cuenta como que lo atendió. Los que la
 * frontera cortó por llegar sin su SELECT no se le dan (shadow.c).
 *
 * Las respuestas vienen de código legado: se leen por offset dentro del
 * registro solo después de comprobar que tiene esos bytes. Una respuesta que
 * no es una trama bien armada cuenta como "contestó".
 */
#include "audit.h"
#include <sot/evidence.h>
#include "dnp3_app.h"
#include "dnp3_link.h"
#include "dnp3_request.h"

#define WIRE_FUNCTION_OFFSET 12u    /* cabecera, su CRC, transporte y control de aplicación */

static bool dnp3_oracle_input(const uint8_t *msg, uint32_t len, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    uint32_t err_at;
    return dnp3_deblock(msg, len, DNP3_REQUEST_FIXED, out, cap, out_len, &err_at) == DNP3_LINK_OK;
}

static bool dnp3_expects_reply(const uint8_t *msg, uint32_t len)
{
    uint8_t record[DNP3_RECORD_MAX];
    uint32_t record_len = 0, err_at;
    if (dnp3_deblock(msg, len, DNP3_REQUEST_FIXED, record, sizeof record, &record_len, &err_at) != DNP3_LINK_OK) return true;
    if (record_len <= DNP3_REC_FUNCTION) return true;       /* un sondeo del enlace, u otra trama sin función */
    return dnp3_function(record[DNP3_REC_FUNCTION]).has_response;
}

static uint16_t dnp3_reply_verdict(const uint8_t *reply, uint32_t len)
{
    uint8_t record[DNP3_RECORD_MAX];
    uint32_t record_len = 0, err_at;
    if (len == 0) return SOT_TWIN_SILENT;
    if (dnp3_deblock(reply, len, DNP3_RESPONSE_FIXED, record, sizeof record, &record_len, &err_at) != DNP3_LINK_OK) {
        return SOT_TWIN_ACCEPTED;
    }
    if (record_len <= DNP3_REC_IIN2) return SOT_TWIN_ACCEPTED;
    uint8_t refusal = record[DNP3_REC_IIN2] & DNP3_IIN2_REFUSAL;
    return refusal ? refusal : SOT_TWIN_ACCEPTED;
}

static bool dnp3_projection_matches(const uint8_t *msg, uint32_t len, const uint8_t *reply, uint32_t reply_len)
{
    uint8_t request[DNP3_RECORD_MAX], response[DNP3_RECORD_MAX];
    uint32_t request_len = 0, response_len = 0, err_at;
    if (dnp3_deblock(msg, len, DNP3_REQUEST_FIXED, request, sizeof request, &request_len, &err_at) != DNP3_LINK_OK) return false;
    if (dnp3_deblock(reply, reply_len, DNP3_RESPONSE_FIXED, response, sizeof response, &response_len, &err_at) != DNP3_LINK_OK) return false;
    if (request[DNP3_REC_CTRL] == DNP3_CTRL_REQUEST_LINK_STATUS) return response[DNP3_REC_CTRL] == DNP3_CTRL_LINK_STATUS;
    if (request_len <= DNP3_REC_FUNCTION || response_len <= DNP3_REC_FUNCTION) return false;
    return response[DNP3_REC_FUNCTION] == DNP3_FC_RESPONSE
           && (response[DNP3_REC_APP_CTRL] & 0x0f) == (request[DNP3_REC_APP_CTRL] & 0x0f);
}

static uint8_t dnp3_peek_function(const uint8_t *msg, uint32_t len)
{
    return len > WIRE_FUNCTION_OFFSET ? msg[WIRE_FUNCTION_OFFSET] : 0;
}

const audit_proto_t audit_dnp3 = {
    .name = "dnp3",
    .request_hash = DNP3_REQUEST_V2_GRAMMAR_HASH,
    .fresh_twin_per_sample = true,      /* una estación recuerda la secuencia y el último pedido */
    .oracle_input = dnp3_oracle_input,
    .expects_reply = dnp3_expects_reply,
    .reply_verdict = dnp3_reply_verdict,
    .projection_matches = dnp3_projection_matches,
    .peek_function = dnp3_peek_function,
};
