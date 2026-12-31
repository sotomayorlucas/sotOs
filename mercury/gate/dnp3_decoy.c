/* SPDX-License-Identifier: MIT */
#include "dnp3_decoy.h"
#include "dnp3_app.h"
#include "dnp3_link.h"

#define CTRL_OUTSTATION_UNCONFIRMED 0x44u   /* DIR=0, PRM=1, datos de usuario sin confirmación */
#define TRANSPORT_SINGLE 0xC0u              /* FIR y FIN: un solo segmento */
#define APP_SINGLE 0xC0u                    /* FIR y FIN: un solo fragmento */
#define RESPONSE_OBJECTS_MAX 245u

/* Encabezados de objeto de lo que estas respuestas llevan (grupo, variación, calificador). */
#define GROUP_BINARY_INPUT 1u
#define GROUP_ANALOG_INPUT 30u
#define GROUP_RELAY_CONTROL 12u             /* variación 1: bloque de control de relé (CROB) */
#define GROUP_TIME_DELAY 52u
#define GROUP_CLASS_DATA 60u
#define VARIATION_WITH_FLAGS 2u
#define QUALIFIER_RANGE_8 0x00u             /* índices inicial y final de un byte */
#define QUALIFIER_COUNT_8 0x07u             /* cantidad de un byte */
#define QUALIFIER_COUNT_INDEX_8 0x17u       /* cantidad e índices de un byte */
#define FLAG_ONLINE 0x01u
#define CROB_BYTES 11u                      /* código, cantidad, dos tiempos de 32 bits y el estado, al final */
#define STATUS_NO_SELECT 2u                 /* IEEE 1815, tabla de estados de un control */

static void put16(uint8_t *at, uint16_t v)
{
    at[0] = (uint8_t)v;
    at[1] = (uint8_t)(v >> 8);
}

/* Escribe la parte fija de una respuesta a `q` con `objects_len` bytes de objetos y
 * devuelve dónde van. La secuencia de aplicación es la del pedido y las direcciones van
 * invertidas. */
static uint8_t *response_header(const dnp3_decoy_request_t *q, uint8_t iin1, uint8_t iin2, uint32_t objects_len,
                                uint8_t *out)
{
    out[DNP3_REC_OBJECTS_LEN] = (uint8_t)objects_len;
    out[DNP3_REC_SYNC] = 0x05;
    out[DNP3_REC_SYNC + 1] = 0x64;
    out[DNP3_REC_LEN] = (uint8_t)(DNP3_LINK_LEN_MIN + DNP3_RESPONSE_FIXED + objects_len);
    out[DNP3_REC_CTRL] = CTRL_OUTSTATION_UNCONFIRMED;
    put16(out + DNP3_REC_DST, q->src);
    put16(out + DNP3_REC_SRC, q->dst);
    out[DNP3_REC_TRANSPORT] = (uint8_t)(TRANSPORT_SINGLE | (q->transport_seq & 0x3fu));
    out[DNP3_REC_APP_CTRL] = (uint8_t)(APP_SINGLE | (q->app_seq & 0x0fu));
    out[DNP3_REC_FUNCTION] = DNP3_FC_RESPONSE;
    out[DNP3_REC_IIN1] = iin1;
    out[DNP3_REC_IIN2] = iin2;
    return out + DNP3_REC_RESPONSE_OBJECTS;
}

static int fits(uint32_t objects_len, size_t cap)
{
    return objects_len <= RESPONSE_OBJECTS_MAX && DNP3_REC_RESPONSE_OBJECTS + objects_len <= cap;
}

static size_t null_response(const dnp3_decoy_request_t *q, uint8_t iin1, uint8_t iin2, uint8_t *out, size_t cap)
{
    if (!fits(0, cap)) return 0;
    response_header(q, iin1, iin2, 0, out);
    return DNP3_REC_RESPONSE_OBJECTS;
}

size_t dnp3_null_response(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t iin2, uint8_t *out, size_t cap)
{
    return null_response(q, t->iin1, iin2, out, cap);
}

size_t dnp3_refusal(const dnp3_decoy_request_t *q, uint8_t *out, size_t cap)
{
    if (!dnp3_function(q->function).has_response) return 0;
    return null_response(q, 0, DNP3_IIN2_NO_FUNC_CODE_SUPPORT, out, cap);
}

/* Bytes de las entradas binarias de la tabla, con su encabezado; 0 si no tiene. */
static uint32_t binaries_size(const dnp3_decoy_table_t *t)
{
    return t->nbinaries ? 5u + t->nbinaries : 0;
}

static uint32_t analogs_size(const dnp3_decoy_table_t *t)
{
    return t->nanalogs ? 5u + 3u * t->nanalogs : 0;
}

static uint8_t *put_binaries(const dnp3_decoy_table_t *t, uint8_t *at)
{
    if (!t->nbinaries) return at;
    at[0] = GROUP_BINARY_INPUT;
    at[1] = VARIATION_WITH_FLAGS;
    at[2] = QUALIFIER_RANGE_8;
    at[3] = 0;
    at[4] = (uint8_t)(t->nbinaries - 1);
    for (unsigned i = 0; i < t->nbinaries; i++) {
        at[5 + i] = t->binaries[i];
    }
    return at + 5 + t->nbinaries;
}

static uint8_t *put_analogs(const dnp3_decoy_table_t *t, uint8_t *at)
{
    if (!t->nanalogs) return at;
    at[0] = GROUP_ANALOG_INPUT;
    at[1] = VARIATION_WITH_FLAGS;
    at[2] = QUALIFIER_RANGE_8;
    at[3] = 0;
    at[4] = (uint8_t)(t->nanalogs - 1);
    at += 5;
    for (unsigned i = 0; i < t->nanalogs; i++) {
        at[0] = FLAG_ONLINE;
        put16(at + 1, t->analogs[i]);
        at += 3;
    }
    return at;
}

/* Lectura: la telemetría de la tabla. Qué parte, lo decide el grupo del primer objeto
 * pedido: datos de clase, todo; entradas binarias o analógicas, esas; otra cosa, la
 * respuesta de una estación que no tiene ese objeto. */
static size_t answer_read(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t *out, size_t cap)
{
    uint8_t group = q->objects_len ? q->objects[0] : 0;
    int with_binaries = group == GROUP_CLASS_DATA || group == GROUP_BINARY_INPUT;
    int with_analogs = group == GROUP_CLASS_DATA || group == GROUP_ANALOG_INPUT;
    if (!with_binaries && !with_analogs) return null_response(q, t->iin1, DNP3_IIN2_OBJECT_UNKNOWN, out, cap);
    uint32_t size = (with_binaries ? binaries_size(t) : 0) + (with_analogs ? analogs_size(t) : 0);
    if (!fits(size, cap)) return 0;
    uint8_t *at = response_header(q, t->iin1, 0, size, out);
    if (with_binaries) {
        at = put_binaries(t, at);
    }
    if (with_analogs) {
        put_analogs(t, at);
    }
    return DNP3_REC_RESPONSE_OBJECTS + size;
}

/* Control (seleccionar, operar): el eco de los objetos del pedido, que es lo que contesta
 * una estación que lo aceptó. */
static size_t answer_echo(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t *out, size_t cap)
{
    if (!fits(q->objects_len, cap)) return 0;
    uint8_t *at = response_header(q, t->iin1, 0, q->objects_len, out);
    for (unsigned i = 0; i < q->objects_len; i++) {
        at[i] = q->objects[i];
    }
    return DNP3_REC_RESPONSE_OBJECTS + q->objects_len;
}

/* ¿Los objetos son controles de relé con índice de un byte, enteros y nada más? */
static int only_relay_controls(const dnp3_decoy_request_t *q)
{
    const uint8_t *o = q->objects;
    return q->objects_len > 4 && o[0] == GROUP_RELAY_CONTROL && o[1] == 1 && o[2] == QUALIFIER_COUNT_INDEX_8
           && o[3] > 0 && q->objects_len == 4u + o[3] * (1u + CROB_BYTES);
}

size_t dnp3_no_select_answer(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t *out, size_t cap)
{
    if (!only_relay_controls(q)) return null_response(q, t->iin1, DNP3_IIN2_PARAMETER_ERROR, out, cap);
    size_t n = answer_echo(t, q, out, cap);
    if (n == 0) return 0;
    uint8_t *control = out + DNP3_REC_RESPONSE_OBJECTS + 4;
    for (unsigned i = 0; i < q->objects[3]; i++) {
        control[i * (1u + CROB_BYTES) + CROB_BYTES] = STATUS_NO_SELECT;
    }
    return n;
}

size_t dnp3_link_status(const dnp3_decoy_request_t *q, uint8_t *out, size_t cap)
{
    if (cap < DNP3_REC_TRANSPORT) return 0;
    out[DNP3_REC_OBJECTS_LEN] = 0;
    out[DNP3_REC_SYNC] = 0x05;
    out[DNP3_REC_SYNC + 1] = 0x64;
    out[DNP3_REC_LEN] = DNP3_LINK_LEN_MIN;
    out[DNP3_REC_CTRL] = DNP3_CTRL_LINK_STATUS;
    put16(out + DNP3_REC_DST, q->src);
    put16(out + DNP3_REC_SRC, q->dst);
    return DNP3_REC_TRANSPORT;
}

/* Reinicio o medición de demora: un objeto de demora en milisegundos. */
static size_t answer_delay(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint16_t ms, uint8_t *out, size_t cap)
{
    if (!fits(6, cap)) return 0;
    uint8_t *at = response_header(q, t->iin1, 0, 6, out);
    at[0] = GROUP_TIME_DELAY;
    at[1] = VARIATION_WITH_FLAGS;       /* variación 2: demora fina, en milisegundos */
    at[2] = QUALIFIER_COUNT_8;
    at[3] = 1;
    put16(at + 4, ms);
    return DNP3_REC_RESPONSE_OBJECTS + 6;
}

size_t dnp3_decoy_answer(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t *out, size_t cap)
{
    if (!dnp3_function(q->function).has_response) return 0;
    switch (q->function) {
    case DNP3_FC_READ:
        return answer_read(t, q, out, cap);
    case DNP3_FC_SELECT: case DNP3_FC_OPERATE: case DNP3_FC_DIRECT_OPERATE:
        return answer_echo(t, q, out, cap);
    case DNP3_FC_COLD_RESTART: case DNP3_FC_WARM_RESTART:
        return answer_delay(t, q, t->restart_delay_ms, out, cap);
    case DNP3_FC_DELAY_MEASURE:
        return answer_delay(t, q, 0, out, cap);
    default:
        return null_response(q, t->iin1, 0, out, cap);      /* escribir, congelar, reasignar: hecho */
    }
}

uint8_t dnp3_decoy_reject_iin2(const dnp3_decoy_table_t *t, uint16_t status, uint32_t err_at)
{
    for (unsigned i = 0; i < t->nrejects; i++) {
        const dnp3_decoy_reject_t *r = &t->rejects[i];
        if (r->status == status && (r->err_at == DNP3_DECOY_ANY_OFFSET || r->err_at == err_at)) return r->iin2;
    }
    return 0;
}
