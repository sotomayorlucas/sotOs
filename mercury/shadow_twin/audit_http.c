/* SPDX-License-Identifier: MIT
 * audit_http · cómo se lee a un servidor HTTP legado desde afuera (v1.4).
 *
 * Oráculo. El contrato http_request reconoce el registro que arma la etapa
 * escrita a mano (mercury/http/http_wire.c): el oráculo pasa por la misma, así
 * que comic-vm da una segunda opinión sobre la parte generada (qué métodos, qué
 * largos) y no sobre las líneas y las cabeceras.
 *
 * Qué hizo el legado. Toda respuesta HTTP empieza con `HTTP/1.x ` y un código de
 * tres cifras. 2xx y 3xx es que lo atendió. 4xx y 5xx es una negativa, y su
 * código es la clase (4 o 5): los códigos de un gemelo van de 1 a 0xfe y el 404
 * no entra. Todo pedido se contesta: callar es rechazar. Lo que no empieza como
 * una respuesta HTTP cuenta como silencio.
 *
 * Proyección. Una respuesta HTTP no repite nada de su pedido. Lo único que se
 * observa es su forma: la de un HEAD no trae cuerpo, y toda otra trae
 * Content-Length. Si no coincide, el legado leyó otro método que el contrato.
 *
 * El legado guarda la nota que se le escribe, así que cada muestra va a un
 * gemelo recién arrancado: un GET se juzga siempre contra el mismo estado.
 *
 * Es lo que hace interesante auditar HTTP: los dos servidores de notas (el de
 * LucAs y el de Windows) leen con tolerancia, a propósito. Un pedido con fines
 * de línea de un solo LF, o sin Host, la frontera lo rechaza y el gemelo lo
 * atiende: diferencial Tipo I, con su `.mrepro`.
 */
#include "audit.h"
#include <sot/evidence.h>
#include "http_request.h"
#include "http_wire.h"

static bool http_oracle_input(const uint8_t *msg, uint32_t len, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    uint32_t err_at;
    return http_request_record(msg, len, out, cap, out_len, &err_at) == HTTP_WIRE_OK;
}

static bool http_expects_reply(const uint8_t *msg, uint32_t len)
{
    (void)msg;
    (void)len;
    return true;
}

/* El código de estado de una respuesta, o 0 si no tiene la forma `HTTP/1.x DDD`. */
static unsigned status_code(const uint8_t *reply, uint32_t len)
{
    static const char start[] = "HTTP/1.";
    if (len < 12) return 0;
    for (unsigned i = 0; i < sizeof start - 1; i++) {
        if (reply[i] != (uint8_t)start[i]) return 0;
    }
    if (reply[8] != ' ') return 0;
    unsigned code = 0;
    for (unsigned i = 9; i < 12; i++) {
        if (reply[i] < '0' || reply[i] > '9') return 0;
        code = code * 10 + (unsigned)(reply[i] - '0');
    }
    return code;
}

static uint16_t http_reply_verdict(const uint8_t *reply, uint32_t len)
{
    unsigned code = status_code(reply, len);
    if (code == 0) return SOT_TWIN_SILENT;
    return code >= 400 ? (uint16_t)(code / 100) : SOT_TWIN_ACCEPTED;
}

static uint8_t http_peek(const uint8_t *msg, uint32_t len)
{
    return http_peek_method(msg, len);
}

static bool http_projection_matches(const uint8_t *msg, uint32_t len, const uint8_t *reply, uint32_t reply_len)
{
    uint8_t record[HTTP_RECORD_MAX];
    uint32_t record_len, err_at;
    if (status_code(reply, reply_len) == 0) return false;
    /* Una respuesta que la etapa no puede leer (otra versión, cabeceras rotas) no es de la forma de nada. */
    if (http_response_record(reply, reply_len, record, sizeof record, &record_len, &err_at) != HTTP_WIRE_OK) return false;
    bool sized = record[HTTP_REC_SIZED] != 0;
    return http_peek_method(msg, len) == HTTP_OP_HEAD ? !sized && record[HTTP_REC_BODY_LEN] == 0 : sized;
}

const audit_proto_t audit_http = {
    .name = "http",
    .request_hash = HTTP_REQUEST_V1_GRAMMAR_HASH,
    .fresh_twin_per_sample = true,      /* el servidor recuerda su nota */
    .oracle_input = http_oracle_input,
    .expects_reply = http_expects_reply,
    .reply_verdict = http_reply_verdict,
    .projection_matches = http_projection_matches,
    .peek_function = http_peek,
};
