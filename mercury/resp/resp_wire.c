/* SPDX-License-Identifier: MIT */
#include "resp_wire.h"

#define DIGITS_MAX 3u           /* de un largo o una cantidad: ningún mensaje llega a 1000 bytes */
#define NOT_YET 0
#define MALFORMED (-1)

typedef struct command {
    const char *name;
    uint8_t op;
} command_t;

static const command_t commands[] = {
    { "ping", RESP_OP_PING }, { "get", RESP_OP_GET }, { "exists", RESP_OP_EXISTS }, { "strlen", RESP_OP_STRLEN },
    { "set", RESP_OP_SET },   { "del", RESP_OP_DEL }, { "incr", RESP_OP_INCR },
};
#define NCOMMANDS (sizeof commands / sizeof commands[0])

const char *resp_command_name(uint8_t op)
{
    for (unsigned i = 0; i < NCOMMANDS; i++) {
        if (commands[i].op == op) return commands[i].name;
    }
    return "?";
}

static uint8_t lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
}

static uint8_t command_op(const uint8_t *text, uint32_t len)
{
    for (unsigned i = 0; i < NCOMMANDS; i++) {
        const char *name = commands[i].name;
        uint32_t at = 0;
        while (at < len && name[at] && lower(text[at]) == (uint8_t)name[at]) {
            at++;
        }
        if (at == len && !name[at]) return commands[i].op;
    }
    return RESP_OP_UNKNOWN;
}

/* ------------------------------------------------------------------ */
/* Lectura con límites                                                 */
/* ------------------------------------------------------------------ */

/* Las tres devuelven cuántos bytes ocupa lo leído, NOT_YET si todavía no está entero o
 * MALFORMED. Nunca leen en `n` ni más allá. */

static int read_crlf(const uint8_t *b, uint32_t n)
{
    if (n > 0 && b[0] != '\r') return MALFORMED;
    if (n > 1 && b[1] != '\n') return MALFORMED;
    return n > 1 ? 2 : NOT_YET;
}

/* Un número sin signo en su única escritura, de hasta DIGITS_MAX cifras, y su fin de línea. */
static int read_number(const uint8_t *b, uint32_t n, uint32_t *value)
{
    uint32_t digits = 0, v = 0;
    while (digits < n && b[digits] >= '0' && b[digits] <= '9') {
        if (digits == DIGITS_MAX || (digits == 1 && b[0] == '0')) return MALFORMED;
        v = v * 10 + (uint32_t)(b[digits] - '0');
        digits++;
    }
    if (digits == n) return NOT_YET;
    if (digits == 0) return MALFORMED;
    int end = read_crlf(b + digits, n - digits);
    if (end <= 0) return end;
    *value = v;
    return (int)digits + end;
}

/* Texto hasta el fin de línea. No admite un CR ni un LF sueltos. */
static int read_line(const uint8_t *b, uint32_t n, uint32_t *text_len)
{
    for (uint32_t i = 0; i < n; i++) {
        if (b[i] == '\n') return MALFORMED;
        if (b[i] != '\r') continue;
        int end = read_crlf(b + i, n - i);
        if (end <= 0) return end;
        *text_len = i;
        return (int)i + end;
    }
    return NOT_YET;
}

/* Una cadena con largo, desde después del '$': dónde empieza su texto y cuánto mide. */
static int read_bulk(const uint8_t *b, uint32_t n, uint32_t *text_at, uint32_t *text_len)
{
    int header = read_number(b, n, text_len);
    if (header <= 0) return header;
    *text_at = (uint32_t)header;
    if (*text_len > RESP_MSG_MAX) return MALFORMED;
    if (n - *text_at < *text_len) return NOT_YET;
    int end = read_crlf(b + *text_at + *text_len, n - *text_at - *text_len);
    return end <= 0 ? end : (int)(*text_at + *text_len) + end;
}

/* ------------------------------------------------------------------ */
/* Delimitación                                                        */
/* ------------------------------------------------------------------ */

static int single_size(const uint8_t *b, uint32_t n)
{
    uint32_t at, len;
    int size;
    if (n == 0) return NOT_YET;
    switch (b[0]) {
    case '$':
        size = read_bulk(b + 1, n - 1, &at, &len);
        break;
    case '+': case '-': case ':':
        size = read_line(b + 1, n - 1, &len);
        break;
    default:
        return MALFORMED;
    }
    return size <= 0 ? size : size + 1;
}

/* "$-1\r\n": el valor que no existe. Solo es una respuesta. */
static int nil_size(const uint8_t *b, uint32_t n)
{
    static const uint8_t nil[] = { '$', '-', '1', '\r', '\n' };
    for (uint32_t i = 0; i < sizeof nil; i++) {
        if (i == n) return NOT_YET;
        if (b[i] != nil[i]) return MALFORMED;
    }
    return sizeof nil;
}

int resp_frame_size(const uint8_t *b, uint32_t n)
{
    uint32_t count, at;
    if (n == 0) return NOT_YET;
    if (b[0] == '$' && (n == 1 || b[1] == '-')) return nil_size(b, n);
    if (b[0] != '*') return single_size(b, n);
    int size = read_number(b + 1, n - 1, &count);
    if (size <= 0) return size;
    if (count == 0 || count > RESP_ARGS_MAX) return MALFORMED;
    at = 1 + (uint32_t)size;
    for (uint32_t i = 0; i < count; i++) {
        size = single_size(b + at, n - at);
        if (size <= 0) return size;
        at += (uint32_t)size;
    }
    return (int)at;
}

/* ------------------------------------------------------------------ */
/* Registros                                                           */
/* ------------------------------------------------------------------ */

/* Agrega largo y bytes. false si no entra, o si el largo no se puede escribir en un byte. */
static bool put_counted(uint8_t *record, uint32_t cap, uint32_t *at, const uint8_t *text, uint32_t len)
{
    if (len > 255 || cap - *at < 1 + len) return false;
    record[(*at)++] = (uint8_t)len;
    for (uint32_t i = 0; i < len; i++) {
        record[(*at)++] = text[i];
    }
    return true;
}

resp_wire_status_t resp_request_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                       uint32_t *record_len, uint32_t *err_at)
{
    uint32_t count, text_at, text_len, out = RESP_REC_ARGS;
    *record_len = 0;
    *err_at = 0;
    if (cap < RESP_REC_ARGS) return RESP_WIRE_E_LENGTH;
    if (len == 0 || msg[0] != '*') return RESP_WIRE_E_FORM;
    int size = read_number(msg + 1, len - 1, &count);
    if (size <= 0 || count == 0 || count > RESP_ARGS_MAX) return RESP_WIRE_E_FORM;
    uint32_t at = 1 + (uint32_t)size;
    for (uint32_t i = 0; i < count; i++) {
        *err_at = at;
        if (at == len) return RESP_WIRE_E_FORM;
        if (msg[at] != '$') return RESP_WIRE_E_ELEMENT;
        size = read_bulk(msg + at + 1, len - at - 1, &text_at, &text_len);
        if (size <= 0) return RESP_WIRE_E_FORM;
        const uint8_t *text = msg + at + 1 + text_at;
        if (i == 0) {
            record[RESP_REC_OP] = command_op(text, text_len);
        } else if (!put_counted(record, cap, &out, text, text_len)) {
            return RESP_WIRE_E_LENGTH;
        }
        at += 1 + (uint32_t)size;
    }
    *err_at = at;
    if (at != len) return RESP_WIRE_E_FORM;
    record[RESP_REC_ARGC] = (uint8_t)count;
    *record_len = out;
    *err_at = 0;
    return RESP_WIRE_OK;
}

/* Un entero de RESP: signo opcional y hasta 19 cifras en su única escritura ("-0" no lo es). */
static bool read_integer(const uint8_t *text, uint32_t len, bool *negative, uint64_t *magnitude)
{
    uint32_t at = 0;
    uint64_t v = 0;
    *negative = len > 0 && text[0] == '-';
    at += *negative ? 1 : 0;
    uint32_t digits = len - at;
    if (digits == 0 || digits > 19 || (text[at] == '0' && (digits > 1 || *negative))) return false;
    for (; at < len; at++) {
        if (text[at] < '0' || text[at] > '9') return false;
        v = v * 10 + (uint64_t)(text[at] - '0');        /* 19 cifras entran en 64 bits */
    }
    *magnitude = v;
    return true;
}

static resp_wire_status_t integer_record(const uint8_t *text, uint32_t len, uint8_t *record, uint32_t cap, uint32_t *record_len)
{
    bool negative;
    uint64_t magnitude;
    if (!read_integer(text, len, &negative, &magnitude)) return RESP_WIRE_E_FORM;
    if (cap < 10) return RESP_WIRE_E_LENGTH;
    record[1] = negative;
    for (unsigned i = 0; i < 8; i++) {
        record[2 + i] = (uint8_t)(magnitude >> (8 * (7 - i)));
    }
    *record_len = 10;
    return RESP_WIRE_OK;
}

resp_wire_status_t resp_reply_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                     uint32_t *record_len, uint32_t *err_at)
{
    uint32_t text_at = 0, text_len = 0, out = 1;
    *record_len = 0;
    *err_at = 0;
    if (cap < 1) return RESP_WIRE_E_LENGTH;
    if (len == 0) return RESP_WIRE_E_FORM;
    if (nil_size(msg, len) == (int)len) {
        record[0] = RESP_NIL;
        *record_len = 1;
        return RESP_WIRE_OK;
    }
    bool bulk = msg[0] == '$';
    int size = bulk ? read_bulk(msg + 1, len - 1, &text_at, &text_len) : read_line(msg + 1, len - 1, &text_len);
    if (size <= 0 || 1 + (uint32_t)size != len) return RESP_WIRE_E_FORM;
    const uint8_t *text = msg + 1 + text_at;
    switch (msg[0]) {
    case '+': record[0] = RESP_TEXT; break;
    case '-': record[0] = RESP_ERROR; break;
    case '$': record[0] = RESP_VALUE; break;
    case ':':
        record[0] = RESP_INTEGER;
        return integer_record(text, text_len, record, cap, record_len);
    default:
        return RESP_WIRE_E_FORM;
    }
    if (!put_counted(record, cap, &out, text, text_len)) return RESP_WIRE_E_LENGTH;
    *record_len = out;
    return RESP_WIRE_OK;
}
