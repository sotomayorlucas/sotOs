/* SPDX-License-Identifier: MIT */
#include "http_decoy.h"
#include <stdbool.h>
#include "http_wire.h"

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

static void put_header(builder_t *b, const char *name, const char *value)
{
    put_text(b, name);
    put_text(b, ": ");
    put_text(b, value);
    put_text(b, "\r\n");
}

static uint32_t length(const char *s)
{
    uint32_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

/* Una respuesta entera. Sin cuerpo (`body` NULL) es la de un HEAD: sin Content-Length. */
static size_t reply(const char *server, uint16_t code, const char *reason, const char *extra, const char *type,
                    const char *body, uint8_t *out, size_t cap)
{
    builder_t b = { .out = out, .cap = cap };
    put_text(&b, "HTTP/1.1 ");
    put_number(&b, code);
    put(&b, ' ');
    put_text(&b, reason);
    put_text(&b, "\r\n");
    if (server) put_header(&b, "Server", server);
    if (type) put_header(&b, "Content-Type", type);
    if (extra) {
        put_text(&b, extra);
        put_text(&b, "\r\n");
    }
    if (body) {
        put_text(&b, "Content-Length: ");
        put_number(&b, length(body));
        put_text(&b, "\r\n");
    }
    put_text(&b, "\r\n");
    if (body) put_text(&b, body);
    return b.overflow ? 0 : b.len;
}

/* Si el destino del pedido, sin lo que sigue a un '?', es `target`. */
static bool same_target(const http_decoy_request_t *q, const char *target)
{
    uint32_t at = 0;
    while (at < q->target_len && q->target[at] != '?' && target[at] && q->target[at] == (uint8_t)target[at]) {
        at++;
    }
    return (at == q->target_len || q->target[at] == '?') && !target[at];
}

size_t http_refusal(const http_decoy_request_t *q, uint8_t *out, size_t cap)
{
    /* Un método que escribe, frenado por "solo lectura": ese método no se admite. Uno que lee
     * solo se frena con el slot cerrado del todo: prohibido. */
    const char *body = q->method == HTTP_OP_HEAD ? NULL : "";
    if (http_method_reads(q->method)) return reply(NULL, 403, "Forbidden", NULL, NULL, body, out, cap);
    return reply(NULL, 405, "Method Not Allowed", "Allow: GET, HEAD", NULL, body, out, cap);
}

size_t http_decoy_answer(const http_decoy_table_t *t, const http_decoy_request_t *q, uint8_t *out, size_t cap)
{
    const http_decoy_page_t *page = &t->missing;
    bool writes = !http_method_reads(q->method);
    for (unsigned i = 0; i < t->npages; i++) {
        if (t->pages[i].writes == writes && same_target(q, t->pages[i].target)) {
            page = &t->pages[i];
            break;
        }
    }
    const char *body = q->method == HTTP_OP_HEAD ? NULL : page->body;
    return reply(t->server, page->code, page->reason, page->extra, page->type, body, out, cap);
}

size_t http_decoy_reject(const http_decoy_table_t *t, uint16_t status, bool *closes, uint8_t *out, size_t cap)
{
    const http_decoy_error_t *error = &t->other_error;
    for (unsigned i = 0; i < t->nerrors; i++) {
        if (t->errors[i].status == status) {
            error = &t->errors[i];
            break;
        }
    }
    *closes = error->closes != 0;
    return reply(t->server, error->code, error->reason, error->extra, NULL, "", out, cap);
}

size_t http_decoy_too_large(const http_decoy_table_t *t, uint8_t *out, size_t cap)
{
    return reply(t->server, t->too_large.code, t->too_large.reason, t->too_large.extra, NULL, "", out, cap);
}
