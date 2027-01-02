/* SPDX-License-Identifier: MIT */
#include "http_wire.h"

#define NOT_YET 0
#define MALFORMED (-1)
#define NONE 0xffffffffu        /* "no está", para un offset */

typedef struct method {
    const char *name;
    uint8_t op;
} method_t;

static const method_t methods[] = {
    { "GET", HTTP_OP_GET },   { "HEAD", HTTP_OP_HEAD },     { "POST", HTTP_OP_POST },
    { "PUT", HTTP_OP_PUT },   { "DELETE", HTTP_OP_DELETE }, { "PATCH", HTTP_OP_PATCH },
};
#define NMETHODS (sizeof methods / sizeof methods[0])

const char *http_method_name(uint8_t method)
{
    for (unsigned i = 0; i < NMETHODS; i++) {
        if (methods[i].op == method) return methods[i].name;
    }
    return "?";
}

bool http_method_reads(uint8_t method)
{
    return method == HTTP_OP_GET || method == HTTP_OP_HEAD;
}

const char *http_wire_reason(http_wire_status_t status)
{
    switch (status) {
    case HTTP_WIRE_OK:          return "bien formado";
    case HTTP_WIRE_E_SIZE:      return "el mensaje no entra en el limite";
    case HTTP_WIRE_E_END:       return "las cabeceras no terminan en una linea vacia";
    case HTTP_WIRE_E_LINE:      return "la linea inicial no es METODO destino version";
    case HTTP_WIRE_E_TARGET:    return "el destino no esta en forma de origen";
    case HTTP_WIRE_E_VERSION:   return "la version no es HTTP/1.1";
    case HTTP_WIRE_E_STATUS:    return "la linea de estado no es HTTP/1.1 DDD razon";
    case HTTP_WIRE_E_FOLD:      return "una linea plegada";
    case HTTP_WIRE_E_HEADER:    return "una cabecera mal formada";
    case HTTP_WIRE_E_LIMIT:     return "una cabecera mas larga que su limite";
    case HTTP_WIRE_E_HOST:      return "Host falta, esta repetida o esta vacia";
    case HTTP_WIRE_E_TRANSFER:  return "hay Transfer-Encoding";
    case HTTP_WIRE_E_TE_AND_CL: return "hay Transfer-Encoding y Content-Length";
    case HTTP_WIRE_E_LENGTH:    return "Content-Length repetido o mal escrito";
    case HTTP_WIRE_E_BODY:      return "el cuerpo no mide lo que dice Content-Length";
    }
    return "?";
}

/* ------------------------------------------------------------------ */
/* Clases de bytes                                                     */
/* ------------------------------------------------------------------ */

/* Un carácter de token (RFC 9110, 5.6.2): letras, cifras y !#$%&'*+-.^_`|~ */
static bool is_token(uint8_t c)
{
    static const char marks[] = "!#$%&'*+-.^_`|~";
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return true;
    for (unsigned i = 0; marks[i]; i++) {
        if (c == (uint8_t)marks[i]) return true;
    }
    return false;
}

static bool is_blank(uint8_t c)
{
    return c == ' ' || c == '\t';
}

/* Imprimible de ASCII, sin el espacio. */
static bool is_visible(uint8_t c)
{
    return c >= 0x21 && c <= 0x7e;
}

static uint8_t lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
}

/* Si `text` es `name` (en minúsculas), sin distinguir mayúsculas. */
static bool is_name(const uint8_t *text, uint32_t len, const char *name)
{
    uint32_t at = 0;
    while (at < len && name[at] && lower(text[at]) == (uint8_t)name[at]) {
        at++;
    }
    return at == len && !name[at];
}

/* Si `text` es exactamente `word`. */
static bool is_word(const uint8_t *text, uint32_t len, const char *word)
{
    uint32_t at = 0;
    while (at < len && word[at] && text[at] == (uint8_t)word[at]) {
        at++;
    }
    return at == len && !word[at];
}

/* ------------------------------------------------------------------ */
/* Líneas                                                              */
/* ------------------------------------------------------------------ */

/* Dónde está el primer CR LF de b[from, n), o NONE. */
static uint32_t find_crlf(const uint8_t *b, uint32_t from, uint32_t n)
{
    for (uint32_t i = from; i + 1 < n; i++) {
        if (b[i] == '\r' && b[i + 1] == '\n') return i;
    }
    return NONE;
}

/* Dónde termina el bloque de cabeceras de b[0, n): el offset que sigue a la línea vacía, o NONE. */
static uint32_t find_head_end(const uint8_t *b, uint32_t n)
{
    for (uint32_t i = 0; i + 3 < n; i++) {
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') return i + 4;
    }
    return NONE;
}

/* Un número sin signo de hasta tres cifras. Con `strict`, en su única escritura: sin ceros a la
 * izquierda. Ningún mensaje llega a 1000 bytes. */
static bool read_length(const uint8_t *text, uint32_t len, bool strict, uint32_t *value)
{
    uint32_t v = 0;
    if (len == 0 || len > 3 || (strict && len > 1 && text[0] == '0')) return false;
    for (uint32_t i = 0; i < len; i++) {
        if (text[i] < '0' || text[i] > '9') return false;
        v = v * 10 + (uint32_t)(text[i] - '0');
    }
    *value = v;
    return true;
}

/* Una línea de cabecera, partida: el nombre es line[0, colon) y el valor, sin los espacios de los
 * bordes, line[value_at, value_end). */
typedef struct header {
    uint32_t colon, value_at, value_end;
} header_t;

/* Parte b[at, eol) en nombre y valor. false si no tiene dos puntos. */
static bool split_header(const uint8_t *b, uint32_t at, uint32_t eol, header_t *h)
{
    h->colon = at;
    while (h->colon < eol && b[h->colon] != ':') {
        h->colon++;
    }
    if (h->colon == eol) return false;
    h->value_at = h->colon + 1;
    h->value_end = eol;
    while (h->value_at < h->value_end && is_blank(b[h->value_at])) {
        h->value_at++;
    }
    while (h->value_end > h->value_at && is_blank(b[h->value_end - 1])) {
        h->value_end--;
    }
    return true;
}

/* Si el bloque de cabeceras b[from, head_end) tiene alguna con ese nombre; y, si `value` no es
 * NULL, lo que dice la primera cuando es un número de hasta tres cifras (si no, 0). Mira solo los
 * nombres: no juzga la forma de nada. */
static bool has_header(const uint8_t *b, uint32_t from, uint32_t head_end, const char *name, uint32_t *value)
{
    uint32_t at = from;
    while (at + 2 < head_end) {
        uint32_t eol = find_crlf(b, at, head_end);
        header_t h;
        if (split_header(b, at, eol, &h) && is_name(b + at, h.colon - at, name)) {
            if (value && !read_length(b + h.value_at, h.value_end - h.value_at, false, value)) {
                *value = 0;
            }
            return true;
        }
        at = eol + 2;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Delimitación                                                        */
/* ------------------------------------------------------------------ */

int http_frame_size(const uint8_t *b, uint32_t n)
{
    uint32_t seen = n < HTTP_MSG_MAX ? n : HTTP_MSG_MAX;
    uint32_t head_end = find_head_end(b, seen), body = 0;
    if (head_end == NONE) return n < HTTP_MSG_MAX ? NOT_YET : MALFORMED;
    uint32_t first = find_crlf(b, 0, head_end);
    has_header(b, first + 2, head_end, "content-length", &body);
    if (head_end + body > HTTP_MSG_MAX) return MALFORMED;
    return n < head_end + body ? NOT_YET : (int)(head_end + body);
}

/* ------------------------------------------------------------------ */
/* Cabeceras                                                           */
/* ------------------------------------------------------------------ */

/* Lo que dejaron las cabeceras de un mensaje. */
typedef struct head {
    uint32_t end;               /* dónde termina el bloque: ahí empieza el cuerpo */
    uint32_t count;
    bool has_host, has_length;
    uint32_t length;            /* lo que dice Content-Length */
} head_t;

/* Una línea de cabecera, b[at, eol): su forma y, para las tres que importan, lo que dice. */
static http_wire_status_t check_header(const uint8_t *b, uint32_t at, uint32_t eol, bool other_length,
                                       head_t *head, uint32_t *err_at)
{
    header_t h;
    *err_at = at;
    if (is_blank(b[at])) return HTTP_WIRE_E_FOLD;
    if (!split_header(b, at, eol, &h) || h.colon == at) return HTTP_WIRE_E_HEADER;
    for (uint32_t i = at; i < h.colon; i++) {
        *err_at = i;
        if (!is_token(b[i])) return HTTP_WIRE_E_HEADER;
    }
    *err_at = at;
    if (h.colon - at > HTTP_NAME_MAX) return HTTP_WIRE_E_LIMIT;
    for (uint32_t i = h.value_at; i < h.value_end; i++) {
        *err_at = i;
        if (!is_visible(b[i]) && !is_blank(b[i])) return HTTP_WIRE_E_HEADER;
    }
    *err_at = at;
    if (h.value_end - h.value_at > HTTP_VALUE_MAX) return HTTP_WIRE_E_LIMIT;
    head->count++;
    if (is_name(b + at, h.colon - at, "host")) {
        if (head->has_host || h.value_at == h.value_end) return HTTP_WIRE_E_HOST;
        head->has_host = true;
    } else if (is_name(b + at, h.colon - at, "transfer-encoding")) {
        return other_length ? HTTP_WIRE_E_TE_AND_CL : HTTP_WIRE_E_TRANSFER;
    } else if (is_name(b + at, h.colon - at, "content-length")) {
        if (head->has_length) return HTTP_WIRE_E_LENGTH;
        if (!read_length(b + h.value_at, h.value_end - h.value_at, true, &head->length)) {
            return HTTP_WIRE_E_LENGTH;
        }
        head->has_length = true;
    }
    return HTTP_WIRE_OK;
}

/* Las cabeceras de msg, desde `from` (después de la línea inicial) hasta la línea vacía, y que el
 * cuerpo mida lo que dicen. */
static http_wire_status_t check_head(const uint8_t *msg, uint32_t len, uint32_t from, head_t *head,
                                     uint32_t *err_at)
{
    bool any_length = has_header(msg, from, head->end, "content-length", 0);
    for (uint32_t at = from; at + 2 < head->end;) {
        uint32_t eol = find_crlf(msg, at, head->end);
        http_wire_status_t st = check_header(msg, at, eol, any_length, head, err_at);
        if (st != HTTP_WIRE_OK) return st;
        at = eol + 2;
    }
    *err_at = head->end;
    if (len - head->end != (head->has_length ? head->length : 0)) return HTTP_WIRE_E_BODY;
    return HTTP_WIRE_OK;
}

/* Lo primero de todo mensaje: que entre, y dónde terminan su línea inicial y sus cabeceras. */
static http_wire_status_t find_lines(const uint8_t *msg, uint32_t len, uint32_t *first_end, head_t *head,
                                     uint32_t *err_at)
{
    *head = (head_t){ 0 };
    *err_at = HTTP_MSG_MAX;
    if (len > HTTP_MSG_MAX) return HTTP_WIRE_E_SIZE;
    head->end = find_head_end(msg, len);
    *err_at = len;
    if (head->end == NONE) return HTTP_WIRE_E_END;
    *first_end = find_crlf(msg, 0, head->end);
    return HTTP_WIRE_OK;
}

/* ------------------------------------------------------------------ */
/* Pedidos                                                             */
/* ------------------------------------------------------------------ */

static uint8_t method_op(const uint8_t *text, uint32_t len)
{
    for (unsigned i = 0; i < NMETHODS; i++) {
        if (is_word(text, len, methods[i].name)) return methods[i].op;
    }
    return HTTP_OP_UNKNOWN;
}

uint8_t http_peek_method(const uint8_t *msg, uint32_t len)
{
    uint32_t at = 0;
    while (at < len && is_token(msg[at])) {
        at++;
    }
    return at < len && msg[at] == ' ' ? method_op(msg, at) : HTTP_OP_UNKNOWN;
}

/* `MÉTODO SP destino SP HTTP/1.1`, en msg[0, eol). */
static http_wire_status_t check_request_line(const uint8_t *msg, uint32_t eol, http_request_view_t *view,
                                             uint32_t *err_at)
{
    uint32_t at = 0;
    while (at < eol && is_token(msg[at])) {
        at++;
    }
    *err_at = at;
    if (at == 0 || at == eol || msg[at] != ' ') return HTTP_WIRE_E_LINE;
    view->method = method_op(msg, at);
    uint32_t target = at + 1;
    at = target;
    while (at < eol && is_visible(msg[at])) {
        at++;
    }
    *err_at = target;
    if (at == target || msg[target] != '/') return HTTP_WIRE_E_TARGET;
    *err_at = at;
    if (at == eol) return HTTP_WIRE_E_LINE;
    if (msg[at] != ' ') return HTTP_WIRE_E_TARGET;
    view->target = msg + target;
    view->target_len = at - target;
    *err_at = at + 1;
    return is_word(msg + at + 1, eol - at - 1, "HTTP/1.1") ? HTTP_WIRE_OK : HTTP_WIRE_E_VERSION;
}

http_wire_status_t http_request_view(const uint8_t *msg, uint32_t len, http_request_view_t *view,
                                     uint32_t *err_at)
{
    head_t head;
    uint32_t first_end;
    *view = (http_request_view_t){ 0 };
    http_wire_status_t st = find_lines(msg, len, &first_end, &head, err_at);
    if (st == HTTP_WIRE_OK) st = check_request_line(msg, first_end, view, err_at);
    if (st == HTTP_WIRE_OK) st = check_head(msg, len, first_end + 2, &head, err_at);
    if (st != HTTP_WIRE_OK) return st;
    *err_at = head.end - 2;                     /* la línea vacía: ahí se supo que Host no estaba */
    if (!head.has_host) return HTTP_WIRE_E_HOST;
    view->headers = head.count;
    view->body_at = head.end;
    view->body_len = len - head.end;
    *err_at = 0;
    return HTTP_WIRE_OK;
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

http_wire_status_t http_request_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                       uint32_t *record_len, uint32_t *err_at)
{
    http_request_view_t view;
    uint32_t out = HTTP_REC_TARGET_LEN;
    *record_len = 0;
    http_wire_status_t st = http_request_view(msg, len, &view, err_at);
    if (st != HTTP_WIRE_OK) return st;
    *err_at = 0;
    if (cap < 1 || view.headers > 255) return HTTP_WIRE_E_SIZE;
    record[HTTP_REC_METHOD] = view.method;
    if (!put_counted(record, cap, &out, view.target, view.target_len) || out == cap) return HTTP_WIRE_E_SIZE;
    record[out++] = (uint8_t)view.headers;
    if (!put_counted(record, cap, &out, msg + view.body_at, view.body_len)) return HTTP_WIRE_E_SIZE;
    *record_len = out;
    return HTTP_WIRE_OK;
}

/* `HTTP/1.1 DDD razón`, en msg[0, eol). */
static http_wire_status_t check_status_line(const uint8_t *msg, uint32_t eol, uint32_t *code,
                                            uint32_t *err_at)
{
    *err_at = 0;
    if (eol < 9 || !is_word(msg, 9, "HTTP/1.1 ")) return HTTP_WIRE_E_VERSION;
    *err_at = 9;
    if (eol < 12 || !read_length(msg + 9, 3, false, code)) return HTTP_WIRE_E_STATUS;
    *err_at = 12;
    if (eol == 12 || msg[12] != ' ') return HTTP_WIRE_E_STATUS;
    for (uint32_t i = 13; i < eol; i++) {
        *err_at = i;
        if (!is_visible(msg[i]) && !is_blank(msg[i])) return HTTP_WIRE_E_STATUS;
    }
    return HTTP_WIRE_OK;
}

http_wire_status_t http_response_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                        uint32_t *record_len, uint32_t *err_at)
{
    head_t head;
    uint32_t first_end, code = 0, out = HTTP_REC_BODY_LEN;
    *record_len = 0;
    http_wire_status_t st = find_lines(msg, len, &first_end, &head, err_at);
    if (st == HTTP_WIRE_OK) st = check_status_line(msg, first_end, &code, err_at);
    if (st == HTTP_WIRE_OK) st = check_head(msg, len, first_end + 2, &head, err_at);
    if (st != HTTP_WIRE_OK) return st;
    *err_at = 0;
    if (cap < HTTP_REC_BODY_LEN || head.count > 255) return HTTP_WIRE_E_SIZE;
    record[HTTP_REC_CODE] = (uint8_t)(code >> 8);
    record[HTTP_REC_CODE + 1] = (uint8_t)code;
    record[HTTP_REC_HEADERS] = (uint8_t)head.count;
    record[HTTP_REC_SIZED] = head.has_length;
    if (!put_counted(record, cap, &out, msg + head.end, len - head.end)) return HTTP_WIRE_E_SIZE;
    *record_len = out;
    return HTTP_WIRE_OK;
}
