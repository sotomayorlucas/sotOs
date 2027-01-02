/* SPDX-License-Identifier: MIT
 * Prueba de userland/sotweb/web_http.c: lo que sot_web acepta de la red, y nada más.
 *
 * Tres partes:
 *   1. Pedidos escritos a mano: los que un navegador manda de verdad pasan, y cada regla del
 *      contrato de web_http.h tiene al menos un pedido que la rompe y se rechaza con su código.
 *   2. Todo pedido aceptado, cortado en cualquier punto, "todavía falta"; y nunca se acepta más de
 *      lo que hay.
 *   3. Las acciones: las cinco formas que valen, y una lista de las que no.
 *   4. Un millón de pedidos rotos al azar a partir de los buenos: bajo ASan, ninguno hace leer
 *      fuera del buffer, y lo que se acepta cumple el contrato.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sot/web.h>
#include "web_http.h"

static unsigned checks, failures;
#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; printf("FALLA %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* Copia exacta en memoria propia: ASan ve una lectura un byte más allá. */
static int parse(const char *text, size_t n, web_req_t *q)
{
    uint8_t *copy = malloc(n ? n : 1);
    memcpy(copy, text, n);
    int r = web_http_parse(copy, (uint32_t)n, q);
    free(copy);
    return r;
}

static int code_of(const char *text)
{
    web_req_t q;
    return parse(text, strlen(text), &q);
}

#define HOST "Host: 10.0.2.15:9090\r\n"
#define TOKEN "0123456789abcdef01234567"

static void good_requests(void)
{
    web_req_t q;
    const char *get = "GET /api/state?since=42 HTTP/1.1\r\n" HOST "User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n"
                      "Accept: */*\r\nAccept-Language: es-AR,es;q=0.8\r\nAccept-Encoding: gzip, deflate\r\n"
                      "X-Sot-Token: " TOKEN "\r\nConnection: keep-alive\r\n\r\n";
    int r = parse(get, strlen(get), &q);
    CHECK(r == (int)strlen(get), "un GET de navegador: %d", r);
    CHECK(q.method == WEB_GET && !strcmp(q.path, "/api/state") && !strcmp(q.query, "since=42"), "ruta %s, consulta %s", q.path, q.query);
    CHECK(q.token_len == 24 && !strcmp(q.token, TOKEN) && q.body_len == 0, "token %s", q.token);

    const char *post = "POST /api/action HTTP/1.1\r\n" HOST "x-sot-token:   " TOKEN "  \r\nContent-Type: application/x-www-form-urlencoded\r\n"
                       "Content-Length: 28\r\n\r\naccion=atenuar&slot=3&arg=ro";
    r = parse(post, strlen(post), &q);
    CHECK(r == (int)strlen(post) && q.method == WEB_POST && q.body_len == 28, "un POST: %d, cuerpo %u", r, q.body_len);
    CHECK(!memcmp(post + q.body_at, "accion=atenuar&slot=3&arg=ro", 28), "el cuerpo empieza en %u", q.body_at);
    CHECK(q.token_len == 24 && !strcmp(q.token, TOKEN), "el nombre de la cabecera no distingue mayusculas, y el valor va sin los espacios de los bordes: '%s'", q.token);

    r = code_of("GET / HTTP/1.1\r\n" HOST "\r\n");
    CHECK(r == 40, "el pedido mas corto: %d", r);
    /* Lo que viene después de un pedido entero no es de él. */
    const char *two = "GET / HTTP/1.1\r\n" HOST "\r\nGET /otra";
    CHECK(parse(two, strlen(two), &q) == 40, "un pedido y el comienzo de otro");
    /* Sin token: se acepta el pedido; quien decide es sot_web. */
    CHECK(code_of("GET /app.js HTTP/1.1\r\n" HOST "\r\n") > 0, "sin token");
    parse("GET /app.js HTTP/1.1\r\n" HOST "\r\n", 46, &q);
    CHECK(q.token_len == 0 && q.token[0] == 0, "sin token, el largo es 0");
}

static void bad_requests(void)
{
    static const struct { int want; const char *why, *text; } CASES[] = {
        { -400, "un LF solo como fin de linea", "GET / HTTP/1.1\n" HOST "\r\n" },
        { -400, "un CR suelto en una cabecera", "GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n" },
        { -400, "dos espacios antes del destino", "GET  / HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "el destino no empieza con /", "GET api HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "destino absoluto", "GET http://x/ HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "un byte fuera de ASCII en el destino", "GET /\xc3\xb1 HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "un tabulador en el destino", "GET /a\tb HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "sin version", "GET /\r\n" HOST "\r\n" },
        { -505, "HTTP/1.0", "GET / HTTP/1.0\r\n" HOST "\r\n" },
        { -505, "HTTP/2", "GET / HTTP/2\r\n" HOST "\r\n" },
        { -505, "un espacio despues de la version", "GET / HTTP/1.1 \r\n" HOST "\r\n" },
        { -405, "un metodo que no se atiende", "DELETE / HTTP/1.1\r\n" HOST "\r\n" },
        { -405, "HEAD", "HEAD / HTTP/1.1\r\n" HOST "\r\n" },
        { -405, "OPTIONS: nadie de otro origen puede preguntar que se permite", "OPTIONS /api/action HTTP/1.1\r\n" HOST "\r\n" },
        { -405, "el metodo en minusculas: es otro metodo, y no se atiende", "get / HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "un metodo que no es una palabra", "G(T / HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "la linea inicial vacia", "\r\n" HOST "\r\n" },
        { -414, "una ruta mas larga que el limite", "GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n" HOST "\r\n" },
        { -400, "sin Host", "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n" },
        { -400, "Host dos veces", "GET / HTTP/1.1\r\n" HOST HOST "\r\n" },
        { -400, "Host vacia", "GET / HTTP/1.1\r\nHost:   \r\n\r\n" },
        { -400, "una linea plegada", "GET / HTTP/1.1\r\n" HOST "X-A: 1\r\n  sigue\r\n\r\n" },
        { -400, "una cabecera sin dos puntos", "GET / HTTP/1.1\r\n" HOST "Basura\r\n\r\n" },
        { -400, "espacio antes de los dos puntos", "GET / HTTP/1.1\r\n" HOST "X-A : 1\r\n\r\n" },
        { -400, "nombre de cabecera vacio", "GET / HTTP/1.1\r\n" HOST ": 1\r\n\r\n" },
        { -400, "un control en un valor", "GET / HTTP/1.1\r\n" HOST "X-A: a\x01" "b\r\n\r\n" },
        { -400, "Transfer-Encoding", "POST /api/action HTTP/1.1\r\n" HOST "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n" },
        { -400, "Transfer-Encoding y Content-Length", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 3\r\ntransfer-encoding: chunked\r\n\r\nabc" },
        { -400, "Content-Length dos veces", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc" },
        { -400, "Content-Length con ceros a la izquierda", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 03\r\n\r\nabc" },
        { -400, "Content-Length con signo", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: +3\r\n\r\nabc" },
        { -400, "Content-Length que no es un numero", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 3, 3\r\n\r\nabc" },
        { -400, "Content-Length vacio", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length:\r\n\r\n" },
        { -400, "Content-Length enorme", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 99999999999999999999\r\n\r\n" },
        { -413, "un cuerpo mas largo que el limite", "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 257\r\n\r\n" },
        { -400, "un GET con cuerpo", "GET / HTTP/1.1\r\n" HOST "Content-Length: 1\r\n\r\nx" },
        { -400, "el token dos veces", "GET /api/state HTTP/1.1\r\n" HOST "X-Sot-Token: a\r\nX-Sot-Token: b\r\n\r\n" },
        { -400, "el token vacio", "GET /api/state HTTP/1.1\r\n" HOST "X-Sot-Token:\r\n\r\n" },
    };
    for (unsigned i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        int r = code_of(CASES[i].text);
        CHECK(r == CASES[i].want, "%s: dio %d y se esperaba %d", CASES[i].why, r, CASES[i].want);
    }
    /* Los límites de la ruta y de la consulta, justo: el largo máximo pasa entero y uno más no. */
    static char edge[256];
    web_req_t e;
    snprintf(edge, sizeof edge, "GET /%.*s?%.*s HTTP/1.1\r\n" HOST "\r\n", (int)WEB_PATH_MAX - 1,
             "ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp", (int)WEB_QUERY_MAX,
             "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq");
    CHECK(parse(edge, strlen(edge), &e) > 0 && strlen(e.path) == WEB_PATH_MAX && strlen(e.query) == WEB_QUERY_MAX,
          "ruta y consulta del largo maximo: %zu y %zu", strlen(e.path), strlen(e.query));
    snprintf(edge, sizeof edge, "GET /%.*s HTTP/1.1\r\n" HOST "\r\n", (int)WEB_PATH_MAX,
             "ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp");
    CHECK(parse(edge, strlen(edge), &e) == -414, "una ruta de un byte mas que el limite");
    snprintf(edge, sizeof edge, "GET /?%.*s HTTP/1.1\r\n" HOST "\r\n", (int)WEB_QUERY_MAX + 1,
             "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq");
    CHECK(parse(edge, strlen(edge), &e) == -414, "una consulta de un byte mas que el limite");

    /* Content-Length: 0 en un GET es lo que manda algún cliente, y no es un cuerpo. */
    CHECK(code_of("GET / HTTP/1.1\r\n" HOST "Content-Length: 0\r\n\r\n") > 0, "un GET con Content-Length: 0");
    CHECK(code_of("POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 256\r\n\r\n") == 0, "un cuerpo de exactamente el limite: falta");

    /* Cabeceras que no terminan: mientras entren en el límite falta; cuando se llenó, se rechaza. */
    static char big[WEB_HEAD_MAX + 64];
    int n = snprintf(big, sizeof big, "GET / HTTP/1.1\r\n" HOST "X-Relleno: ");
    memset(big + n, 'a', sizeof big - (size_t)n);
    web_req_t q;
    CHECK(parse(big, WEB_HEAD_MAX - 1, &q) == 0, "cabeceras sin terminar, un byte menos que el limite");
    CHECK(parse(big, WEB_HEAD_MAX, &q) == -431, "cabeceras sin terminar en el limite");
    CHECK(parse(big, sizeof big, &q) == -431, "y pasado el limite");
    /* Un token más largo que lo que se guarda: se trunca, y su largo ya no es el de uno válido. */
    const char *longer = "GET /api/state HTTP/1.1\r\n" HOST "X-Sot-Token: " TOKEN TOKEN TOKEN "\r\n\r\n";
    CHECK(parse(longer, strlen(longer), &q) > 0 && q.token_len == WEB_TOKEN_MAX && q.token[WEB_TOKEN_MAX] == 0, "token largo: %u", q.token_len);
}

/* Todo prefijo propio de un pedido aceptado es "falta" (o, si corta un fin de línea por la mitad, falta). */
static void prefixes(void)
{
    static const char *const GOOD[] = {
        "GET /api/state?since=7 HTTP/1.1\r\n" HOST "X-Sot-Token: " TOKEN "\r\nAccept: */*\r\n\r\n",
        "POST /api/action HTTP/1.1\r\n" HOST "Content-Length: 10\r\n\r\naccion=zwm",
    };
    for (unsigned g = 0; g < 2; g++) {
        size_t full = strlen(GOOD[g]);
        web_req_t q;
        for (size_t n = 0; n < full; n++) {
            int r = parse(GOOD[g], n, &q);
            CHECK(r == 0, "pedido %u cortado en %zu: dio %d", g, n, r);
        }
        CHECK(parse(GOOD[g], full, &q) == (int)full, "pedido %u entero", g);
    }
}

static void actions(void)
{
    static const struct { const char *body; int ok; uint16_t action; uint8_t slot; uint32_t arg; } CASES[] = {
        { "accion=atenuar&slot=3&arg=ro", 1, SOT_WEB_ACT_ATTENUATE, 3, SOT_WEB_ATT_RO },
        { "accion=atenuar&slot=0&arg=rw", 1, SOT_WEB_ACT_ATTENUATE, 0, SOT_WEB_ATT_RW },
        { "arg=none&slot=9&accion=atenuar", 1, SOT_WEB_ACT_ATTENUATE, 9, SOT_WEB_ATT_NONE },
        { "accion=perfil&arg=deception", 1, SOT_WEB_ACT_PROFILE, 0, 1 },
        { "accion=perfil&arg=hardening", 1, SOT_WEB_ACT_PROFILE, 0, 0 },
        { "accion=reset&slot=1", 1, SOT_WEB_ACT_SLOT_RESET, 1, 0 },
        { "accion=zwm", 1, SOT_WEB_ACT_WM_RESTART, 0, 0 },
        { "accion=paquete", 1, SOT_WEB_ACT_BUNDLE, 0, 0 },
        { "", 0, 0, 0, 0 }, { "accion=", 0, 0, 0, 0 }, { "accion", 0, 0, 0, 0 }, { "=zwm", 0, 0, 0, 0 },
        { "accion=zwm&", 0, 0, 0, 0 }, { "&accion=zwm", 0, 0, 0, 0 }, { "accion=zwm&&slot=1", 0, 0, 0, 0 },
        { "accion=zwm&accion=paquete", 0, 0, 0, 0 },            /* una clave repetida: ¿cuál vale? ninguna */
        { "accion=reset&slot=1&slot=2", 0, 0, 0, 0 },
        { "accion=ZWM", 0, 0, 0, 0 }, { "accion=zwm ", 0, 0, 0, 0 }, { "accion=z%77m", 0, 0, 0, 0 },
        { "accion=apagar", 0, 0, 0, 0 }, { "accion=exec&arg=rm", 0, 0, 0, 0 },
        { "accion=atenuar&slot=3", 0, 0, 0, 0 }, { "accion=atenuar&arg=ro", 0, 0, 0, 0 },
        { "accion=atenuar&slot=3&arg=wo", 0, 0, 0, 0 },          /* `wo` existe en la consola; el panel no lo ofrece */
        { "accion=atenuar&slot=10&arg=ro", 0, 0, 0, 0 }, { "accion=atenuar&slot=a&arg=ro", 0, 0, 0, 0 },
        { "accion=atenuar&slot=-1&arg=ro", 0, 0, 0, 0 },
        { "accion=perfil&arg=deception&slot=1", 0, 0, 0, 0 }, { "accion=perfil", 0, 0, 0, 0 }, { "accion=perfil&arg=off", 0, 0, 0, 0 },
        { "accion=reset", 0, 0, 0, 0 }, { "accion=reset&slot=1&arg=ya", 0, 0, 0, 0 },
        { "accion=zwm&slot=1", 0, 0, 0, 0 }, { "accion=paquete&arg=1", 0, 0, 0, 0 },
        { "accion=aaaaaaaaaaaaa", 0, 0, 0, 0 },                 /* 13 letras: más que una palabra */
        { "accion=zwm&otra=cosa", 1, SOT_WEB_ACT_WM_RESTART, 0, 0 },     /* una clave que no se usa, bien formada: se ignora */
        { "accion=zwm&otra=Cosa", 0, 0, 0, 0 },
    };
    for (unsigned i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        uint16_t action = 0xffff;
        uint8_t slot = 0xff;
        uint32_t arg = 0xffffffff;
        size_t n = strlen(CASES[i].body);
        uint8_t *copy = malloc(n ? n : 1);
        memcpy(copy, CASES[i].body, n);
        bool ok = web_action_parse(copy, (uint32_t)n, &action, &slot, &arg);
        free(copy);
        CHECK(ok == (CASES[i].ok != 0), "'%s': %s", CASES[i].body, ok ? "se acepto" : "se rechazo");
        if (ok && CASES[i].ok) {
            CHECK(action == CASES[i].action && slot == CASES[i].slot && arg == CASES[i].arg, "'%s': accion %u, slot %u, arg %u",
                  CASES[i].body, action, slot, arg);
        }
    }
    /* La acción que solo avisa no se puede pedir desde la red. */
    uint16_t action;
    uint8_t slot;
    uint32_t arg;
    for (int a = 0; a < 2; a++) {
        const char *body = a ? "accion=6" : "accion=denegado";
        CHECK(!web_action_parse((const uint8_t *)body, (uint32_t)strlen(body), &action, &slot, &arg), "'%s'", body);
    }
}

static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void)
{
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return (uint32_t)(rng >> 16);
}

static void fuzz(unsigned rounds)
{
    static const char *const SEEDS[] = {
        "GET /api/state?since=7 HTTP/1.1\r\n" HOST "X-Sot-Token: " TOKEN "\r\nAccept: */*\r\n\r\n",
        "POST /api/action HTTP/1.1\r\n" HOST "X-Sot-Token: " TOKEN "\r\nContent-Length: 28\r\n\r\naccion=atenuar&slot=3&arg=ro",
        "GET / HTTP/1.1\r\n" HOST "\r\n",
    };
    static const char ALPHABET[] = "\r\n :/?=&-0123456789GETPOSTHhostcontent-lengthtransfer-encodingx-sot-token\t\x00\x7f\xff";
    unsigned accepted = 0;
    for (unsigned round = 0; round < rounds; round++) {
        const char *seed = SEEDS[rnd() % 3];
        size_t n = strlen(seed);
        uint8_t *m = malloc(n + 8);
        memcpy(m, seed, n);
        for (unsigned k = 1 + rnd() % 3; k; k--) {
            size_t at = rnd() % n;
            switch (rnd() % 4) {
            case 0: m[at] = (uint8_t)ALPHABET[rnd() % (sizeof ALPHABET - 1)]; break;
            case 1: memmove(m + at, m + at + 1, n - at - 1); n--; break;                 /* borra un byte */
            case 2: memmove(m + at + 1, m + at, n - at); m[at] = (uint8_t)ALPHABET[rnd() % (sizeof ALPHABET - 1)]; n++; break;
            default: n = at + 1; break;                                                  /* corta */
            }
            if (n < 2) break;
        }
        uint8_t *exact = malloc(n);
        memcpy(exact, m, n);
        web_req_t q;
        memset(&q, 0xa5, sizeof q);
        int r = web_http_parse(exact, (uint32_t)n, &q);
        if (r > 0) {
            accepted++;
            bool fine = (uint32_t)r <= n && (q.method == WEB_GET || q.method == WEB_POST) && q.path[0] == '/'
                        && strlen(q.path) <= WEB_PATH_MAX && strlen(q.query) <= WEB_QUERY_MAX && q.token_len <= WEB_TOKEN_MAX
                        && strlen(q.token) == q.token_len && q.body_len <= WEB_BODY_MAX && q.body_at + q.body_len == (uint32_t)r
                        && q.body_at >= 4 && !memcmp(exact + q.body_at - 4, "\r\n\r\n", 4);
            if (fine && q.method == WEB_GET) fine = q.body_len == 0;
            /* Lo aceptado no tiene ni un fin de línea que no sea CR LF antes del cuerpo. */
            for (uint32_t i = 0; fine && i < q.body_at; i++) {
                if (exact[i] == '\n') fine = i > 0 && exact[i - 1] == '\r';
                if (exact[i] == '\r') fine = i + 1 < q.body_at && exact[i + 1] == '\n';
            }
            if (!fine) {
                failures++;
                printf("FALLA: ronda %u: se acepto un pedido que no cumple el contrato (r=%d, n=%zu)\n", round, r, n);
            }
        } else if (r < 0) {
            int code = -r;
            if (code != 400 && code != 405 && code != 413 && code != 414 && code != 431 && code != 505) {
                failures++;
                printf("FALLA: ronda %u: codigo %d\n", round, code);
            }
        }
        checks++;
        free(exact);
        free(m);
    }
    CHECK(accepted > rounds / 50, "de %u pedidos rotos al azar se aceptaron %u: la prueba casi no ejercita el camino bueno", rounds, accepted);
}

int main(void)
{
    good_requests();
    bad_requests();
    prefixes();
    actions();
    fuzz(1000000);
    CHECK(!strcmp(web_http_reason(401), "Unauthorized") && !strcmp(web_http_reason(999), "Error"), "las frases");
    printf("web_http_test: %u comprobaciones, %u fallas\n", checks, failures);
    return failures ? 1 : 0;
}
