/* SPDX-License-Identifier: MIT */
#include "resp_decoy.h"
#include "resp_wire.h"

/* Un texto que se arma de a partes. Si algo no entra, el resultado es nada. */
typedef struct builder {
    uint8_t *out;
    size_t cap, len;
    int overflow;
} builder_t;

static void put(builder_t *b, char c)
{
    if (b->len == b->cap) {
        b->overflow = 1;
        return;
    }
    b->out[b->len++] = (uint8_t)c;
}

static void put_text(builder_t *b, const char *s)
{
    while (*s) {
        put(b, *s++);
    }
}

static void put_number(builder_t *b, uint32_t v)
{
    char digits[10];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n) {
        put(b, digits[--n]);
    }
}

static size_t finish(builder_t *b)
{
    put_text(b, "\r\n");
    return b->overflow ? 0 : b->len;
}

static size_t line(char kind, const char *text, uint8_t *out, size_t cap)
{
    builder_t b = { .out = out, .cap = cap };
    put(&b, kind);
    put_text(&b, text);
    return finish(&b);
}

static size_t integer(uint32_t v, uint8_t *out, size_t cap)
{
    builder_t b = { .out = out, .cap = cap };
    put(&b, ':');
    put_number(&b, v);
    return finish(&b);
}

static uint32_t length(const char *s)
{
    uint32_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

static size_t bulk(const char *text, uint8_t *out, size_t cap)
{
    builder_t b = { .out = out, .cap = cap };
    put(&b, '$');
    put_number(&b, length(text));
    put_text(&b, "\r\n");
    put_text(&b, text);
    return finish(&b);
}

/* El valor que la tabla le da a la clave del pedido, o NULL. */
static const char *lookup(const resp_decoy_table_t *t, const resp_decoy_request_t *q)
{
    for (unsigned i = 0; i < t->npairs; i++) {
        const char *key = t->pairs[i].key;
        uint32_t at = 0;
        while (at < q->key_len && key[at] && (uint8_t)key[at] == q->key[at]) {
            at++;
        }
        if (at == q->key_len && !key[at]) return t->pairs[i].value;
    }
    return NULL;
}

size_t resp_refusal(const resp_decoy_request_t *q, uint8_t *out, size_t cap)
{
    builder_t b = { .out = out, .cap = cap };
    put_text(&b, "-NOPERM this user has no permissions to run the '");
    put_text(&b, resp_command_name(q->op));
    put_text(&b, "' command");
    return finish(&b);
}

size_t resp_decoy_answer(const resp_decoy_table_t *t, const resp_decoy_request_t *q, uint8_t *out, size_t cap)
{
    const char *value = q->key ? lookup(t, q) : NULL;
    switch (q->op) {
    case RESP_OP_PING:   return line('+', "PONG", out, cap);
    case RESP_OP_GET:    return value ? bulk(value, out, cap) : line('$', "-1", out, cap);
    case RESP_OP_EXISTS: return integer(value ? 1 : 0, out, cap);
    case RESP_OP_STRLEN: return integer(value ? length(value) : 0, out, cap);
    case RESP_OP_SET:    return line('+', "OK", out, cap);
    case RESP_OP_DEL:    return integer(value ? 1 : 0, out, cap);
    case RESP_OP_INCR:   return integer(1, out, cap);
    default:             return 0;
    }
}

size_t resp_decoy_reject(const resp_decoy_table_t *t, uint16_t status, uint8_t *out, size_t cap)
{
    for (unsigned i = 0; i < t->nerrors; i++) {
        if (t->errors[i].status == status) return line('-', t->errors[i].text, out, cap);
    }
    return 0;
}
