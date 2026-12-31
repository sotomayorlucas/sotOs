/* SPDX-License-Identifier: MIT */
#include "decoy.h"

#define MBAP_BYTES 7u           /* tid, protocolo, longitud, unidad */

static const decoy_range_t *range_of(const decoy_table_t *t, uint8_t space, uint16_t addr)
{
    for (unsigned i = 0; i < t->nranges; i++) {
        const decoy_range_t *r = &t->ranges[i];
        if (r->space == space && addr >= r->first && (uint32_t)addr - r->first < r->count) return r;
    }
    return NULL;
}

static uint16_t register_at(const decoy_table_t *t, uint8_t space, uint16_t addr)
{
    const decoy_range_t *r = range_of(t, space, addr);
    return r ? (uint16_t)(r->base + (uint16_t)(addr - r->first) * r->step) : t->fill;
}

static unsigned bit_at(const decoy_table_t *t, uint8_t space, uint16_t addr)
{
    const decoy_range_t *r = range_of(t, space, addr);
    return r ? (r->base >> ((addr - r->first) & 15u)) & 1u : 0u;
}

/* Cabecera MBAP y función: lo que toda respuesta repite del pedido. `pdu_data`
 * son los bytes que siguen a la función. Devuelve dónde empiezan. */
static uint8_t *header(const decoy_request_t *q, uint8_t *out, uint32_t pdu_data)
{
    uint32_t length = 2u + pdu_data;        /* unidad + función + datos */
    out[0] = (uint8_t)(q->tid >> 8);
    out[1] = (uint8_t)q->tid;
    out[2] = 0;
    out[3] = 0;
    out[4] = (uint8_t)(length >> 8);
    out[5] = (uint8_t)length;
    out[6] = q->unit;
    out[7] = q->fc;
    return out + MBAP_BYTES + 1;
}

/* Lectura de bits (01, 02): cantidad de bytes y los bits, el primero en el bit 0. */
static size_t answer_bits(const decoy_table_t *t, const decoy_request_t *q, uint8_t *out, size_t cap)
{
    uint32_t quantity = q->quantity_or_value;
    uint32_t bytes = (quantity + 7) / 8;
    if (quantity == 0 || quantity > 2000 || MBAP_BYTES + 2 + bytes > cap) return 0;
    uint8_t *data = header(q, out, 1 + bytes);
    data[0] = (uint8_t)bytes;
    for (uint32_t i = 0; i < bytes; i++) {
        data[1 + i] = 0;
    }
    for (uint32_t i = 0; i < quantity; i++) {
        data[1 + i / 8] |= (uint8_t)(bit_at(t, q->fc, (uint16_t)(q->addr + i)) << (i % 8));
    }
    return MBAP_BYTES + 2 + bytes;
}

/* Lectura de registros (03, 04): cantidad de bytes y los valores, big-endian. */
static size_t answer_registers(const decoy_table_t *t, const decoy_request_t *q, uint8_t *out, size_t cap)
{
    uint32_t quantity = q->quantity_or_value;
    uint32_t bytes = quantity * 2;
    if (quantity == 0 || quantity > 125 || MBAP_BYTES + 2 + bytes > cap) return 0;
    uint8_t *data = header(q, out, 1 + bytes);
    data[0] = (uint8_t)bytes;
    for (uint32_t i = 0; i < quantity; i++) {
        uint16_t value = register_at(t, q->fc, (uint16_t)(q->addr + i));
        data[1 + 2 * i] = (uint8_t)(value >> 8);
        data[2 + 2 * i] = (uint8_t)value;
    }
    return MBAP_BYTES + 2 + bytes;
}

/* Escrituras (05, 06, 15, 16): el eco de dirección y valor (o cantidad). */
static size_t answer_write(const decoy_request_t *q, uint8_t *out, size_t cap)
{
    if (MBAP_BYTES + 5 > cap) return 0;
    uint8_t *data = header(q, out, 4);
    data[0] = (uint8_t)(q->addr >> 8);
    data[1] = (uint8_t)q->addr;
    data[2] = (uint8_t)(q->quantity_or_value >> 8);
    data[3] = (uint8_t)q->quantity_or_value;
    return MBAP_BYTES + 5;
}

size_t decoy_answer(const decoy_table_t *t, const decoy_request_t *q, uint8_t *out, size_t cap)
{
    switch (q->fc) {
    case 1: case 2:
        return answer_bits(t, q, out, cap);
    case 3: case 4:
        return answer_registers(t, q, out, cap);
    case 5: case 6: case 15: case 16:
        return answer_write(q, out, cap);
    default:
        return 0;
    }
}

uint8_t decoy_device_exception(const decoy_table_t *t, const decoy_request_t *q)
{
    if (t->functions != 0 && (q->fc >= 32 || !(t->functions & (1u << q->fc)))) return 1;       /* ILLEGAL FUNCTION */
    if (!t->strict_map || q->fc < 1 || q->fc > 4) return 0;
    uint32_t quantity = q->quantity_or_value;
    for (uint32_t i = 0; i < quantity && i < 2000u; i++) {
        if (!range_of(t, q->fc, (uint16_t)(q->addr + i))) return 2;                             /* ILLEGAL DATA ADDRESS */
    }
    return 0;
}

uint8_t decoy_exception_for(const decoy_table_t *t, uint16_t status, uint32_t err_at)
{
    for (unsigned i = 0; i < t->nrejects; i++) {
        const decoy_reject_t *r = &t->rejects[i];
        if (r->status == status && (r->err_at == DECOY_ANY_OFFSET || r->err_at == err_at)) return r->exception;
    }
    return t->default_exception;
}
