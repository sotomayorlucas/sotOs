/* SPDX-License-Identifier: MIT
 * web_http · ver web_http.h. */
#include "web_http.h"
#include <string.h>
#include <sot/web.h>

#define WORD_MAX 12u

static bool is_token(uint8_t c)
{
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
    switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
    case '-': case '.': case '^': case '_': case '`': case '|': case '~':
        return true;
    default:
        return false;
    }
}

static uint8_t lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c;
}

/* Si los `n` bytes de `name` son `want` (en minúsculas, terminado en NUL), sin distinguir mayúsculas. */
static bool name_is(const uint8_t *name, uint32_t n, const char *want)
{
    uint32_t i = 0;
    for (; i < n && want[i]; i++) {
        if (lower(name[i]) != (uint8_t)want[i]) return false;
    }
    return i == n && !want[i];
}

/* Dónde termina la línea que empieza en `at` (el offset de su CR), o -1 si no termina antes de `end`.
 * Un CR o un LF sueltos no son fin de línea: son un byte que no va (-2). */
static int line_end(const uint8_t *b, uint32_t at, uint32_t end)
{
    for (uint32_t i = at; i < end; i++) {
        if (b[i] == '\n') return -2;
        if (b[i] == '\r') {
            if (i + 1 >= end) return -1;
            return b[i + 1] == '\n' ? (int)i : -2;
        }
    }
    return -1;
}

/* La línea inicial: `MÉTODO SP destino SP HTTP/1.1`. 0, o el código del rechazo. */
static int request_line(const uint8_t *b, uint32_t len, web_req_t *req)
{
    static const char version[] = "HTTP/1.1";
    uint32_t at, path = 0, query = 0;
    if (len >= 4 && b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ') {
        req->method = WEB_GET;
        at = 4;
    } else if (len >= 5 && b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T' && b[4] == ' ') {
        req->method = WEB_POST;
        at = 5;
    } else {
        /* Un método bien escrito que no se atiende es 405; lo demás es 400. */
        uint32_t i = 0;
        while (i < len && is_token(b[i])) i++;
        return i > 0 && i < len && b[i] == ' ' ? 405 : 400;
    }
    if (at >= len || b[at] != '/') return 400;
    bool in_query = false;
    for (; at < len && b[at] != ' '; at++) {
        uint8_t c = b[at];
        if (c <= 0x20 || c >= 0x7f) return 400;
        if (!in_query && c == '?') {
            in_query = true;
        } else if (!in_query) {
            if (path >= WEB_PATH_MAX) return 414;
            req->path[path++] = (char)c;
        } else {
            if (query >= WEB_QUERY_MAX) return 414;
            req->query[query++] = (char)c;
        }
    }
    req->path[path] = 0;
    req->query[query] = 0;
    if (at >= len || len - at != 1 + sizeof version - 1) return at >= len ? 400 : 505;
    for (uint32_t i = 0; i < sizeof version - 1; i++) {
        if (b[at + 1 + i] != (uint8_t)version[i]) return 505;
    }
    return 0;
}

/* Un número decimal en su única escritura: sin signo, sin ceros a la izquierda. -1 si no lo es. */
static int64_t canonical_number(const uint8_t *v, uint32_t n)
{
    int64_t value = 0;
    if (n == 0 || n > 9 || (n > 1 && v[0] == '0')) return -1;
    for (uint32_t i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') return -1;
        value = value * 10 + (v[i] - '0');
    }
    return value;
}

int web_http_parse(const uint8_t *b, uint32_t n, web_req_t *req)
{
    uint32_t limit = n < WEB_HEAD_MAX ? n : WEB_HEAD_MAX;
    uint32_t at = 0, hosts = 0, lengths = 0, tokens = 0;
    int64_t body = 0;
    bool first = true;
    req->method = 0;
    req->path[0] = req->query[0] = req->token[0] = 0;
    req->token_len = req->body_at = req->body_len = 0;
    for (;;) {
        int end = line_end(b, at, limit);
        if (end == -2) return -400;
        if (end < 0) return n >= WEB_HEAD_MAX ? -431 : 0;       /* no terminan dentro del límite, o falta */
        uint32_t len = (uint32_t)end - at;
        if (first) {
            int code = request_line(b + at, len, req);
            if (code) return -code;
            first = false;
        } else if (len == 0) {
            at = (uint32_t)end + 2;
            break;                                              /* la línea vacía: fin de las cabeceras */
        } else {
            const uint8_t *line = b + at;
            uint32_t colon = 0;
            /* El nombre es un token pegado a los dos puntos. Una línea plegada (que empieza con
             * espacio o tabulador) tiene el nombre vacío, y cae acá. */
            while (colon < len && is_token(line[colon])) colon++;
            if (colon == 0 || colon >= len || line[colon] != ':') return -400;
            uint32_t v0 = colon + 1, v1 = len;
            while (v0 < v1 && (line[v0] == ' ' || line[v0] == '\t')) v0++;
            while (v1 > v0 && (line[v1 - 1] == ' ' || line[v1 - 1] == '\t')) v1--;
            for (uint32_t i = v0; i < v1; i++) {
                if ((line[i] < 0x20 && line[i] != '\t') || line[i] == 0x7f) return -400;
            }
            if (name_is(line, colon, "host")) {
                if (v1 == v0) return -400;
                hosts++;
            } else if (name_is(line, colon, "transfer-encoding")) {
                return -400;
            } else if (name_is(line, colon, "content-length")) {
                body = canonical_number(line + v0, v1 - v0);
                if (body < 0 || ++lengths > 1) return -400;
            } else if (name_is(line, colon, "x-sot-token")) {
                if (++tokens > 1 || v1 == v0) return -400;
                req->token_len = v1 - v0 > WEB_TOKEN_MAX ? WEB_TOKEN_MAX : v1 - v0;
                for (uint32_t i = 0; i < req->token_len; i++) {
                    req->token[i] = (char)line[v0 + i];
                }
                req->token[req->token_len] = 0;
            }
        }
        at = (uint32_t)end + 2;
    }
    if (hosts != 1) return -400;
    if (body > (int64_t)WEB_BODY_MAX) return -413;
    if (body > 0 && req->method == WEB_GET) return -400;       /* un GET con cuerpo: no lo manda nadie que no esté probando algo */
    req->body_at = at;
    req->body_len = (uint32_t)body;
    if (n - at < (uint32_t)body) return 0;                      /* falta cuerpo */
    return (int)(at + (uint32_t)body);
}

/* ---- el cuerpo de POST /api/action ---- */

/* El valor de `name` en un cuerpo `a=b&c=d`. Solo letras minúsculas y dígitos, hasta WORD_MAX.
 * -1: el cuerpo no tiene esa forma o la clave está repetida. 0: no está. 1: está, en `value`. */
static int form_field(const uint8_t *b, uint32_t n, const char *name, char value[WORD_MAX + 1])
{
    int found = 0;
    uint32_t at = 0;
    while (at < n) {
        uint32_t k0 = at, k1, v1;
        while (at < n && b[at] != '=' && b[at] != '&') at++;
        if (at >= n || b[at] != '=' || at == k0) return -1;
        k1 = at++;
        uint32_t v0 = at;
        while (at < n && b[at] != '&') {
            if (!((b[at] >= 'a' && b[at] <= 'z') || (b[at] >= '0' && b[at] <= '9'))) return -1;
            at++;
        }
        v1 = at;
        if (v1 == v0 || v1 - v0 > WORD_MAX) return -1;
        if (at < n && ++at == n) return -1;                     /* un '&' al final */
        if (k1 - k0 == strlen(name) && !memcmp(b + k0, name, k1 - k0)) {
            if (found) return -1;
            memcpy(value, b + v0, v1 - v0);
            value[v1 - v0] = 0;
            found = 1;
        }
    }
    return found;
}

/* De las palabras del formulario a un pedido de sot/web.h. false si no es ninguno de la lista. */
bool web_action_parse(const uint8_t *body, uint32_t n, uint16_t *action, uint8_t *slot, uint32_t *arg)
{
    char what[WORD_MAX + 1], where[WORD_MAX + 1] = "", how[WORD_MAX + 1] = "";
    int has_slot, has_arg;
    if (form_field(body, n, "accion", what) != 1) return false;
    has_slot = form_field(body, n, "slot", where);
    has_arg = form_field(body, n, "arg", how);
    if (has_slot < 0 || has_arg < 0) return false;
    *slot = 0;
    *arg = 0;
    if (has_slot) {
        if (where[0] < '0' || where[0] > '9' || where[1]) return false;        /* un dígito: los slots van de 0 a 9 */
        *slot = (uint8_t)(where[0] - '0');
    }
    if (!strcmp(what, "atenuar") && has_slot && has_arg) {
        *action = SOT_WEB_ACT_ATTENUATE;
        if (!strcmp(how, "rw")) *arg = SOT_WEB_ATT_RW;
        else if (!strcmp(how, "ro")) *arg = SOT_WEB_ATT_RO;
        else if (!strcmp(how, "none")) *arg = SOT_WEB_ATT_NONE;
        else return false;
        return true;
    }
    if (!strcmp(what, "perfil") && !has_slot && has_arg) {
        *action = SOT_WEB_ACT_PROFILE;
        if (!strcmp(how, "hardening")) *arg = 0;
        else if (!strcmp(how, "deception")) *arg = 1;
        else return false;
        return true;
    }
    if (!strcmp(what, "reset") && has_slot && !has_arg) {
        *action = SOT_WEB_ACT_SLOT_RESET;
        return true;
    }
    if (!strcmp(what, "zwm") && !has_slot && !has_arg) {
        *action = SOT_WEB_ACT_WM_RESTART;
        return true;
    }
    if (!strcmp(what, "paquete") && !has_slot && !has_arg) {
        *action = SOT_WEB_ACT_BUNDLE;
        return true;
    }
    return false;
}

const char *web_http_reason(int code)
{
    switch (code) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 431: return "Request Header Fields Too Large";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default: return "Error";
    }
}
