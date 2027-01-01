/* SPDX-License-Identifier: MIT
 * http_server · el "código legado" de un slot HTTP: un servidor de notas, mínimo.
 *
 * Guarda una nota corta en memoria y la devuelve:
 *
 *     GET  /                    una página chica
 *     GET  /api/v1/status       un contador, en JSON
 *     GET  /api/v1/notes        la nota
 *     POST /api/v1/notes        guarda el cuerpo como nota (PUT la reemplaza, DELETE la borra)
 *     HEAD de cualquiera de los GET: las cabeceras, sin cuerpo
 *
 * No sabe que existe Mercury ni seL4. Es un proceso Linux y se puede correr en el
 * host:
 *
 *     qemu-aarch64 build/guest/http_server.elf 8080
 *
 * LO QUE CONTESTA está dentro del subconjunto que deja pasar la frontera
 * (mercury/http/http_wire.h): cada respuesta mide menos de 292 bytes, lleva un
 * Content-Length exacto y ningún Transfer-Encoding, y la de un HEAD no lleva
 * Content-Length ni cuerpo.
 *
 * LO QUE ACEPTA es bastante más que ese subconjunto, como cualquier servidor
 * escrito sin pensar en quién tiene adelante. Lee con tolerancia: fines de línea
 * de un solo LF, varios espacios entre palabras, HTTP/1.0, el método en
 * minúsculas, un Content-Length con signo o con ceros adelante, y no exige Host.
 * No es un descuido de este archivo: es la línea de base contra la que Shadow
 * Twin compara. Cada una de esas cosas la frontera la rechaza y este programa la
 * atendería.
 *
 * Límites: un cliente por vez, pedidos de hasta 1023 bytes, una nota de hasta
 * 200. Solo usa las llamadas al sistema de la libc mínima (socket, bind, listen,
 * accept, recv, send, close, write).
 */
#include <mlibc.h>
#include <linux_extra.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#define IN_MAX 1024
#define NOTE_MAX 200
#define OUT_MAX 292             /* lo que entra en una cápsula de la frontera */

static char note[NOTE_MAX + 1];
static int note_len;
static unsigned served;

/* ------------------------------------------------------------------ */
/* Lectura tolerante de un pedido                                      */
/* ------------------------------------------------------------------ */

typedef struct request {
    char method[8];             /* en mayúsculas */
    char path[128];             /* sin lo que sigue a un '?' */
    const char *body;
    int body_len;
} request_t;

static char upper(char c)
{
    return c >= 'a' && c <= 'z' ? (char)(c - 32) : c;
}

static char lower(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
}

static int is_blank(char c)
{
    return c == ' ' || c == '\t';
}

/* Dónde terminan las cabeceras de in[0, n): después de una línea vacía, termine como termine.
 * 0 si todavía no llegó. */
static int head_end(const char *in, int n)
{
    for (int i = 0; i + 1 < n; i++) {
        if (in[i] != '\n') continue;
        if (in[i + 1] == '\n') return i + 2;
        if (i + 2 < n && in[i + 1] == '\r' && in[i + 2] == '\n') return i + 3;
    }
    return 0;
}

/* El valor de Content-Length en las cabeceras in[0, end), o 0 si no está. Tolerante: no mira
 * mayúsculas, saltea espacios y un signo, y lee las cifras que haya. */
static int content_length(const char *in, int end)
{
    static const char name[] = "content-length:";
    for (int i = 0; i + (int)sizeof name - 1 < end; i++) {
        int k = 0;
        if (i > 0 && in[i - 1] != '\n') continue;
        while (name[k] && lower(in[i + k]) == name[k]) {
            k++;
        }
        if (name[k]) continue;
        int at = i + k, v = 0;
        while (at < end && (is_blank(in[at]) || in[at] == '+')) {
            at++;
        }
        while (at < end && in[at] >= '0' && in[at] <= '9' && v < 100000) {
            v = v * 10 + (in[at++] - '0');
        }
        return v;
    }
    return 0;
}

/* Si una palabra termina antes de `c`: en un blanco, un fin de línea o `stop` (0 es "ninguno"). */
static int ends_word(char c, char stop)
{
    return is_blank(c) || c == '\r' || c == '\n' || (stop && c == stop);
}

/* Copia a `out` la palabra que empieza en in[*at], pasada por `change` si no es NULL. Deja *at
 * donde terminó. 0 si no hay palabra o no entra. */
static int word(const char *in, int *at, int end, char *out, int cap, char (*change)(char), char stop)
{
    int n = 0;
    while (*at < end && !ends_word(in[*at], stop)) {
        if (n + 1 >= cap) return 0;
        out[n++] = change ? change(in[*at]) : in[*at];
        (*at)++;
    }
    out[n] = 0;
    return n > 0;
}

static void skip_blanks(const char *in, int *at, int end)
{
    while (*at < end && is_blank(in[*at])) {
        (*at)++;
    }
}

/* De los bytes de un pedido entero a sus partes. 0 si la primera línea no tiene método y camino.
 * De esa línea no mira más: ni lo que sigue a un '?', ni la versión. */
static int parse(const char *in, int end, int n, request_t *r)
{
    int at = 0;
    skip_blanks(in, &at, end);
    if (!word(in, &at, end, r->method, sizeof r->method, upper, 0)) return 0;
    skip_blanks(in, &at, end);
    if (!word(in, &at, end, r->path, sizeof r->path, NULL, '?')) return 0;
    r->body = in + end;
    r->body_len = n - end;
    return 1;
}

/* ------------------------------------------------------------------ */
/* Respuestas                                                          */
/* ------------------------------------------------------------------ */

/* Manda una respuesta entera. Con `head`, la de un HEAD: sin Content-Length ni cuerpo. */
static void reply(int s, int head, const char *status, const char *type, const char *extra, const char *body,
                  int body_len)
{
    char out[OUT_MAX];
    int n = snprintf(out, sizeof out, "HTTP/1.1 %s\r\nContent-Type: %s\r\n%s", status, type, extra);
    if (!head) n += snprintf(out + n, sizeof out - (size_t)n, "Content-Length: %d\r\n", body_len);
    n += snprintf(out + n, sizeof out - (size_t)n, "\r\n");
    if (!head && n + body_len <= (int)sizeof out) {
        memcpy(out + n, body, (size_t)body_len);
        n += body_len;
    }
    send(s, out, (size_t)n, 0);
}

static void reply_text(int s, int head, const char *status, const char *type, const char *extra,
                       const char *body)
{
    reply(s, head, status, type, extra, body, (int)strlen(body));
}

static int is(const char *a, const char *b)
{
    return !strcmp(a, b);
}

/* Atiende un pedido ya partido. */
static void run(int s, const request_t *r)
{
    char json[96];
    int head = is(r->method, "HEAD");
    int reads = head || is(r->method, "GET");
    int on_notes = is(r->path, "/api/v1/notes");
    served++;
    printf("%s %s (%d bytes)\n", r->method, r->path, r->body_len);
    if (is(r->path, "/") && reads) {
        reply_text(s, head, "200 OK", "text/html", "",
                   "<h1>Notas de planta</h1><p>La nota esta en /api/v1/notes</p>");
    } else if (is(r->path, "/api/v1/status") && reads) {
        snprintf(json, sizeof json, "{\"status\":\"ok\",\"requests\":%u,\"note_bytes\":%d}", served,
                 note_len);
        reply_text(s, head, "200 OK", "application/json", "", json);
    } else if (on_notes && reads) {
        reply(s, head, "200 OK", "text/plain", "", note, note_len);
    } else if (on_notes && (is(r->method, "POST") || is(r->method, "PUT"))) {
        if (r->body_len > NOTE_MAX) {
            reply_text(s, 0, "413 Content Too Large", "text/plain", "", "la nota no entra\n");
            return;
        }
        memcpy(note, r->body, (size_t)r->body_len);
        note_len = r->body_len;
        snprintf(json, sizeof json, "{\"saved\":%d}", note_len);
        reply_text(s, 0, is(r->method, "POST") ? "201 Created" : "200 OK", "application/json", "", json);
    } else if (on_notes && is(r->method, "DELETE")) {
        note_len = 0;
        reply_text(s, 0, "200 OK", "application/json", "", "{\"deleted\":true}");
    } else if (on_notes) {
        reply_text(s, 0, "405 Method Not Allowed", "text/plain", "Allow: GET, HEAD, POST, PUT, DELETE\r\n",
                   "ese metodo no\n");
    } else if (is(r->path, "/") || is(r->path, "/api/v1/status")) {
        reply_text(s, 0, "405 Method Not Allowed", "text/plain", "Allow: GET, HEAD\r\n", "ese metodo no\n");
    } else {
        reply_text(s, head, "404 Not Found", "text/plain", "", "no existe\n");
    }
}

/* ------------------------------------------------------------------ */
/* Conexiones                                                          */
/* ------------------------------------------------------------------ */

static void serve(int s)
{
    static char in[IN_MAX];
    int have = 0;
    for (;;) {
        int end = head_end(in, have);
        int total = end ? end + content_length(in, end) : 0;
        if (end && total <= have) {
            request_t r;
            if (!parse(in, end, total, &r)) {
                reply_text(s, 0, "400 Bad Request", "text/plain", "", "no entiendo el pedido\n");
                return;
            }
            run(s, &r);
            memmove(in, in + total, (size_t)(have - total));       /* lo que sigue es otro pedido */
            have -= total;
            continue;
        }
        if (have == IN_MAX - 1 || total >= IN_MAX) {
            reply_text(s, 0, "413 Content Too Large", "text/plain", "", "el pedido no entra\n");
            return;
        }
        ssize_t n = recv(s, in + have, (size_t)(IN_MAX - 1 - have), 0);
        if (n <= 0) return;
        have += (int)n;
    }
}

static int parse_port(const char *s)
{
    int port = 0;
    for (; *s >= '0' && *s <= '9'; s++) {
        port = port * 10 + (*s - '0');
    }
    return port;
}

int main(int argc, char **argv)
{
    int port = argc > 1 ? parse_port(argv[1]) : 8080;
    struct sockaddr_in at;
    memset(&at, 0, sizeof at);
    at.sin_family = AF_INET;
    at.sin_port = htons((uint16_t)port);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr *)&at, sizeof at) < 0 || listen(listener, 4) < 0) {
        printf("http_server: no pude escuchar en %d (errno %d)\n", port, errno);
        return 1;
    }
    printf("http_server: servidor de notas, escuchando en :%d\n", port);
    for (;;) {
        int s = accept(listener, NULL, NULL);
        if (s < 0) return 1;
        printf("cliente conectado\n");
        serve(s);
        printf("cliente desconectado\n");
        close(s);
    }
}
