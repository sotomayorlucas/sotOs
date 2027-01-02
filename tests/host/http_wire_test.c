/* SPDX-License-Identifier: MIT
 * Prueba de host del HTTP/1.1 estricto de la frontera (v1.3): la etapa escrita a
 * mano (mercury/http/http_wire.c), los dos reconocedores generados por comic-rs
 * (http_request, http_response), los señuelos (mercury/gate/http_decoy.c) y el
 * descriptor que los junta para el gate (mercury/gate/proto_http.c).
 *
 * Tres partes:
 *
 * 1. El corpus de tests/http_vectors.py, que trae para cada mensaje lo que
 *    calcula un modelo independiente en Python (tests/http_model.py): qué tiene
 *    que decir la delimitación, quién rechaza, con qué motivo y en qué offset, y
 *    qué registro sale. Además, para cada mensaje:
 *      - dado de a un byte, la delimitación nunca devuelve más de lo que hay,
 *        dice "falta" hasta que está entero, y lo que venga detrás no la cambia;
 *      - cada llamada recibe el mensaje y el registro en memoria del tamaño
 *        justo, para que un acceso de más lo vea un sanitizador.
 * 2. Los señuelos: toda respuesta que arma la tabla del slot 5, para cada método
 *    y cada destino, entra en una cápsula y la acepta el contrato de salida; la
 *    de un HEAD no trae cuerpo ni Content-Length.
 * 3. El descriptor: clase de cada método para la atenuación, lo que contesta el
 *    gate, y la máquina de sesión (de a un pedido, y respuesta de su forma).
 *
 * Qué no prueba: nada sobre el flujo TCP ni sobre el gate (eso es de
 * tests/host/gate_test.c, cuando el protocolo tenga un slot).
 *
 * uso: http_wire_test CORPUS
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sot/ctl.h>
#include "http_decoy.h"
#include "http_request.h"
#include "http_response.h"
#include "http_wire.h"
#include "proto.h"

static unsigned checks, failures;
#define CHECK(cond, line, what)                                         \
    do {                                                                \
        checks++;                                                       \
        if (!(cond)) {                                                  \
            failures++;                                                 \
            printf("FALLA linea %u: %s\n", (unsigned)(line), what);     \
        }                                                               \
    } while (0)

static size_t from_hex(const char *hex, uint8_t *out)
{
    size_t n = 0;
    unsigned byte;
    for (; hex[0] && hex[0] != '-' && sscanf(hex, "%2x", &byte) == 1; hex += 2) {
        out[n++] = (uint8_t)byte;
    }
    return n;
}

/* Lo que dicen las dos etapas, con la misma forma que el corpus. El registro recibe memoria del
 * tamaño del mensaje: nunca es más largo que él. */
static void judge(char side, const uint8_t *msg, uint32_t len, char *text)
{
    uint8_t *record = malloc(len ? len : 1);
    uint32_t record_len = 0, err_at = 0;
    size_t at = 0;
    http_wire_status_t wire = side == 'Q' ? http_request_record(msg, len, record, len, &record_len, &err_at)
                                          : http_response_record(msg, len, record, len, &record_len, &err_at);
    if (wire != HTTP_WIRE_OK) {
        sprintf(text, "WIRE %d %u", (int)wire, err_at);
        free(record);
        return;
    }
    int st = side == 'Q' ? http_request_v1_validate(record, record_len, &at)
                         : http_response_v1_validate(record, record_len, &at);
    if (st != COMIC_OK) {
        sprintf(text, "COMIC %d %zu", st, at);
    } else {
        text += sprintf(text, "OK ");
        for (uint32_t i = 0; i < record_len; i++) {
            text += sprintf(text, "%02x", record[i]);
        }
    }
    free(record);
}

/* La delimitación con `have` bytes, en memoria de ese tamaño exacto. */
static int frame_of(const uint8_t *msg, uint32_t have)
{
    uint8_t *exact = malloc(have ? have : 1);
    memcpy(exact, msg, have);
    int size = http_frame_size(exact, have);
    free(exact);
    return size;
}

/* ------------------------------------------------------------------ */
/* 1. El corpus                                                        */
/* ------------------------------------------------------------------ */

static unsigned corpus(FILE *f)
{
    static char row[4096], hex[2048], expected[1024], rest[1024], got[1024];
    uint8_t msg[1024];
    unsigned line = 0;
    while (fgets(row, sizeof row, f)) {
        char side;
        int size, used = 0;
        line++;
        row[strcspn(row, "\n")] = 0;
        if (sscanf(row, "%c %d %n", &side, &size, &used) != 2) continue;
        char *last = strrchr(row, ' ');
        snprintf(hex, sizeof hex, "%s", last + 1);
        snprintf(expected, sizeof expected, "%.*s", (int)(last - (row + used)), row + used);
        uint32_t len = (uint32_t)from_hex(hex, msg);
        int anyway = islower((unsigned char)side);      /* se juzga aunque no se delimite */

        CHECK(frame_of(msg, len) == size, line, "la delimitacion no es la del modelo");
        for (uint32_t have = 0; have < len; have++) {
            int partial = frame_of(msg, have);
            CHECK(partial <= (int)have, line, "la delimitacion dice mas de lo que hay");
            CHECK(size != (int)len || partial == 0, line, "un mensaje a medias no falta");
        }
        if (size == (int)len && len > 0) {
            memcpy(rest, msg, len);
            memset(rest + len, '*', 20);
            CHECK(http_frame_size((uint8_t *)rest, len + 20) == size, line, "lo que sigue cambia la delimitacion");
        }
        if ((size == (int)len || anyway) && len > 0) {
            uint8_t *exact = malloc(len);
            memcpy(exact, msg, len);
            judge((char)toupper((unsigned char)side), exact, len, got);
            free(exact);
            CHECK(!strcmp(got, expected), line,
                  "el veredicto, el motivo, el offset o el registro no son los del modelo");
            if (strcmp(got, expected)) printf("   esperado %s\n   salio    %s\n", expected, got);
        }
        if (failures > 20) break;
    }
    return line;
}

/* ------------------------------------------------------------------ */
/* 2. Los señuelos                                                     */
/* ------------------------------------------------------------------ */

static const uint8_t all_methods[] = { HTTP_OP_GET, HTTP_OP_HEAD, HTTP_OP_POST, HTTP_OP_PUT, HTTP_OP_DELETE, HTTP_OP_PATCH };

/* Una respuesta armada por el gate: entra, la acepta el contrato de salida y tiene la forma que
 * corresponde al método. Devuelve el código, o 0 si algo no vale. */
static unsigned answer_is_sound(const uint8_t *out, size_t n, uint8_t method, const char *what)
{
    uint8_t record[HTTP_RECORD_MAX];
    uint32_t record_len = 0, err_at = 0;
    size_t at = 0;
    CHECK(n > 0 && n <= PROTO_MSG_MAX, 0, what);
    if (n == 0 || n > PROTO_MSG_MAX) return 0;
    CHECK(http_frame_size(out, (uint32_t)n) == (int)n, 0, "un señuelo no se delimita entero");
    http_wire_status_t wire = http_response_record(out, (uint32_t)n, record, sizeof record, &record_len, &err_at);
    CHECK(wire == HTTP_WIRE_OK, 0, what);
    if (wire != HTTP_WIRE_OK) {
        printf("   %s: %s en %u\n", what, http_wire_reason(wire), err_at);
        return 0;
    }
    CHECK(http_response_v1_validate(record, record_len, &at) == COMIC_OK, 0,
          "el contrato de salida rechaza un señuelo");
    bool head = method == HTTP_OP_HEAD;
    CHECK(record[HTTP_REC_SIZED] == !head && (!head || record[HTTP_REC_BODY_LEN] == 0), 0,
          "la respuesta a un HEAD no lleva cuerpo ni Content-Length, y las demas llevan Content-Length");
    return (unsigned)(record[HTTP_REC_CODE] << 8 | record[HTTP_REC_CODE + 1]);
}

static unsigned decoy_code(uint8_t method, const char *target)
{
    uint8_t out[PROTO_MSG_MAX];
    http_decoy_request_t q = { .method = method, .target = (const uint8_t *)target,
                               .target_len = (uint32_t)strlen(target) };
    size_t n = http_decoy_answer(&http_decoy_table_slot5, &q, out, sizeof out);
    return answer_is_sound(out, n, method, target);
}

static void decoys(void)
{
    const http_decoy_table_t *t = &http_decoy_table_slot5;
    static const char *targets[] = { "/", "/login", "/login?next=%2Fadmin", "/admin", "/admin/", "/api/v1/status",
                                     "/api/v1/status?x=1", "/loginx", "/.env", "/wp-login.php" };
    uint8_t out[PROTO_MSG_MAX], small[40];
    for (unsigned m = 0; m < sizeof all_methods; m++) {
        for (unsigned i = 0; i < sizeof targets / sizeof targets[0]; i++) {
            CHECK(decoy_code(all_methods[m], targets[i]) != 0, 0, "una respuesta señuelo no vale");
        }
        http_decoy_request_t q = { .method = all_methods[m], .target = (const uint8_t *)"/", .target_len = 1 };
        size_t refused = http_refusal(&q, out, sizeof out);
        unsigned code = answer_is_sound(out, refused, all_methods[m], "la negativa de hardening");
        CHECK(code == (http_method_reads(all_methods[m]) ? 403u : 405u), 0,
              "la negativa: 405 a lo que escribe, 403 a lo que lee");
    }
    CHECK(decoy_code(HTTP_OP_GET, "/login") == 200 && decoy_code(HTTP_OP_POST, "/login") == 200, 0,
          "/login existe, para leer y para mandar credenciales");
    CHECK(decoy_code(HTTP_OP_GET, "/login?next=%2Fadmin") == 200, 0, "lo que sigue a un '?' no cambia la pagina");
    CHECK(decoy_code(HTTP_OP_GET, "/admin") == 401 && decoy_code(HTTP_OP_DELETE, "/admin") == 401, 0,
          "/admin pide credenciales");
    CHECK(decoy_code(HTTP_OP_GET, "/api/v1/status") == 200 && decoy_code(HTTP_OP_HEAD, "/api/v1/status") == 200, 0,
          "/api/v1/status contesta");
    CHECK(decoy_code(HTTP_OP_POST, "/api/v1/status") == 404, 0, "una pagina que solo se lee no existe para escribir");
    CHECK(decoy_code(HTTP_OP_GET, "/loginx") == 404 && decoy_code(HTTP_OP_GET, "/admin/") == 404
              && decoy_code(HTTP_OP_GET, "/") == 404, 0,
          "lo que no esta en la tabla no existe");

    http_decoy_request_t get_admin = { .method = HTTP_OP_GET, .target = (const uint8_t *)"/admin",
                                       .target_len = 6 };
    size_t n = http_decoy_answer(t, &get_admin, out, sizeof out);
    out[n < sizeof out ? n : sizeof out - 1] = 0;
    CHECK(strstr((char *)out, "\r\nWWW-Authenticate: Basic realm=\"admin\"\r\n")
              && strstr((char *)out, "\r\nServer: nginx\r\n"), 0,
          "/admin trae WWW-Authenticate y la cabecera Server de la tabla");
    CHECK(http_decoy_answer(t, &get_admin, small, sizeof small) == 0, 0, "si no entra, no se contesta a medias");
    bool closes = false;
    n = http_decoy_reject(t, COMIC_E_WHERE, &closes, out, sizeof out);
    out[n < sizeof out ? n : sizeof out - 1] = 0;
    CHECK(strstr((char *)out, "\r\nConnection: close\r\n") && strstr((char *)out, "\r\nServer: nginx\r\n") && closes, 0,
          "el 400 avisa que la conexion no sigue, y le dice al gate que la cierre");
    n = http_decoy_reject(t, COMIC_E_ENUM, &closes, out, sizeof out);
    out[n < sizeof out ? n : sizeof out - 1] = 0;
    CHECK(!strstr((char *)out, "Connection") && !closes, 0, "el 405 no, ni lo uno ni lo otro");
    n = http_decoy_too_large(t, out, sizeof out);
    CHECK(answer_is_sound(out, n, HTTP_OP_GET, "el señuelo a lo que no entra en un mensaje") == 431, 0,
          "a lo que no llega a ser un mensaje, 431, dentro del contrato de salida");
    out[n < sizeof out ? n : sizeof out - 1] = 0;
    CHECK(strstr((char *)out, "\r\nConnection: close\r\n") != NULL, 0, "y tambien avisa que la conexion no sigue");
    CHECK(http_decoy_too_large(t, small, sizeof small) == 0, 0, "si no entra, tampoco se contesta a medias");

    static const uint16_t statuses[] = { COMIC_E_ENUM,
                                         COMIC_E_WHERE,
                                         COMIC_E_TRAIL,
                                         PROTO_E_STAGE + HTTP_WIRE_E_SIZE,
                                         PROTO_E_STAGE + HTTP_WIRE_E_TE_AND_CL,
                                         PROTO_E_STAGE + HTTP_WIRE_E_LINE,
                                         PROTO_E_SESSION };
    static const unsigned codes[] = { 405, 400, 400, 400, 400, 400, 400 };
    for (unsigned i = 0; i < sizeof statuses / sizeof statuses[0]; i++) {
        n = http_decoy_reject(t, statuses[i], &closes, out, sizeof out);
        unsigned code = answer_is_sound(out, n, HTTP_OP_GET, "el señuelo a un pedido rechazado");
        CHECK(code == codes[i] && closes == (code == 400), statuses[i],
              "a cada rechazo, su codigo: 405 al metodo que no va, 400 a lo demas; y solo el 400 cierra");
    }
}

/* ------------------------------------------------------------------ */
/* 3. El descriptor                                                    */
/* ------------------------------------------------------------------ */

#define MSG(text) (const uint8_t *)(text), (uint32_t)(sizeof(text) - 1)

/* Los mensajes con los que se prueba la máquina de sesión. */
#define ASK_GET "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
#define ASK_HEAD "HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"
#define ASK_POST "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx"
#define ANSWER_SIZED "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"     /* con Content-Length */
#define ANSWER_BARE "HTTP/1.1 200 OK\r\nServer: x\r\n\r\n"                /* sin: la de un HEAD */

static bool step_request(session_t *s, const uint8_t *msg, uint32_t len)
{
    proto_request_t q;
    uint32_t err_at;
    return proto_http.request(msg, len, &q, &err_at) == 0 && session_step(proto_http.machine, s, &q.step);
}

static bool step_response(session_t *s, const uint8_t *msg, uint32_t len)
{
    proto_response_t r;
    uint32_t err_at;
    return proto_http.response(msg, len, &r, &err_at) == 0 && session_step(proto_http.machine, s, &r.step);
}

static void descriptor(void)
{
    static const struct { const char *method; uint8_t op; uint32_t att; } table[] = {
        { "GET", HTTP_OP_GET, SOT_ATT_READ },       { "HEAD", HTTP_OP_HEAD, SOT_ATT_READ },
        { "POST", HTTP_OP_POST, SOT_ATT_WRITE },    { "PUT", HTTP_OP_PUT, SOT_ATT_WRITE },
        { "DELETE", HTTP_OP_DELETE, SOT_ATT_WRITE }, { "PATCH", HTTP_OP_PATCH, SOT_ATT_WRITE },
    };
    char text[128];
    uint8_t out[PROTO_MSG_MAX];
    size_t n = 0;
    uint32_t err_at = 0;
    for (unsigned i = 0; i < sizeof table / sizeof table[0]; i++) {
        proto_request_t q = { 0 };
        int len = snprintf(text, sizeof text, "%s /api/v1/notes HTTP/1.1\r\nHost: a\r\n\r\n", table[i].method);
        CHECK(proto_http.frame((const uint8_t *)text, (uint32_t)len) == len, i, "el descriptor delimita un pedido");
        CHECK(proto_http.request((const uint8_t *)text, (uint32_t)len, &q, &err_at) == 0, i,
              "el descriptor acepta un pedido de cada metodo");
        CHECK(q.function == table[i].op && q.att_class == table[i].att && q.expects_response, i,
              "GET y HEAD leen; los otros cuatro escriben");
        CHECK(proto_http.peek_function((const uint8_t *)text, (uint32_t)len) == table[i].op, i,
              "el metodo de un mensaje sin validar");
        CHECK(!strcmp(http_method_name(table[i].op), table[i].method), i, "el nombre de cada metodo");
        CHECK(proto_http.refuse((const uint8_t *)text, (uint32_t)len, out, sizeof out, &n) == PROTO_ANSWER_MESSAGE
                  && answer_is_sound(out, n, table[i].op, "la negativa") != 0, i,
              "la negativa a cada metodo es una respuesta del contrato");
        CHECK(proto_http.decoy_attenuated(&http_decoy_table_slot5, (const uint8_t *)text, (uint32_t)len, out,
                                          sizeof out, &n) == PROTO_ANSWER_MESSAGE
                  && answer_is_sound(out, n, table[i].op, "el señuelo") == 404, i,
              "el señuelo a un destino que no esta: 404");
    }
    proto_request_t q;
    proto_response_t r;
    CHECK(proto_http.request(MSG("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n"
                                 "Transfer-Encoding: chunked\r\n\r\nok"), &q, &err_at)
              == PROTO_E_STAGE + HTTP_WIRE_E_TE_AND_CL && err_at == 45, 0,
          "el contrabando se rechaza en la etapa a mano, con su motivo y su offset");
    CHECK(proto_http.request(MSG("OPTIONS / HTTP/1.1\r\nHost: a\r\n\r\n"), &q, &err_at) == COMIC_E_ENUM && err_at == 0, 0,
          "un metodo que no es de los seis lo rechaza el contrato");
    CHECK(proto_http.refuse(MSG("OPTIONS / HTTP/1.1\r\nHost: a\r\n\r\n"), out, sizeof out, &n) == PROTO_ANSWER_NONE, 0,
          "a lo que el contrato rechaza no se le arma una negativa");
    CHECK(proto_http.peek_function(MSG("OPTIONS / HTTP/1.1\r\n")) == 0 && proto_http.peek_function(MSG("GET")) == 0
              && proto_http.peek_function(MSG("\x00\x01")) == 0, 0, "el metodo de algo que no es un pedido es 0");
    CHECK(proto_http.decoy_rejected(&http_decoy_table_slot5, MSG("x"), COMIC_E_ENUM, 0, out, sizeof out, &n)
                  == PROTO_ANSWER_MESSAGE
              && answer_is_sound(out, n, HTTP_OP_GET, "el señuelo a un rechazo") == 405, 0,
          "el señuelo a un metodo que no va");
    CHECK(proto_http.response(MSG("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), &r, &err_at) == 0
              && r.function == 2, 0,
          "el descriptor acepta una respuesta y anota la clase de su codigo");
    CHECK(proto_http.response(MSG("HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n"), &r, &err_at)
              == COMIC_E_WHERE, 0,
          "una respuesta informativa no sale");
    CHECK(proto_http.decoy_rejected(&http_decoy_table_slot5, MSG("x"), COMIC_E_WHERE, 0, out, sizeof out, &n) == PROTO_ANSWER_LAST
              && n > 0, 0, "el descriptor dice que el 400 es lo ultimo: el gate contesta y cierra");
    CHECK(proto_http.decoy_unframed && proto_http.decoy_unframed(&http_decoy_table_slot5, out, sizeof out, &n) == PROTO_ANSWER_LAST
              && n > 0 && !memcmp(out, "HTTP/1.1 431 ", 13), 0, "y que a lo que no se puede delimitar se le contesta 431 y se cierra");
    CHECK(proto_http.decoy_unframed(&http_decoy_table_slot5, out, 10, &n) == PROTO_ANSWER_NONE, 0, "si no entra, nada");
    CHECK(proto_http.answers_in_order, 0, "HTTP no numera: el gate no contesta nada por su cuenta con un pedido pendiente");
    CHECK(!strcmp(proto_http.name, "http") && !strcmp(proto_http.decoys_name(&http_decoy_table_slot5), "panel-web")
              && proto_http.machine && !memcmp(proto_http.request_hash, HTTP_REQUEST_V1_GRAMMAR_HASH, 32), 0,
          "el descriptor tiene nombre, tabla, maquina y la identidad del contrato");

    /* La máquina de sesión: de a un pedido, y respuesta de su forma. */
    session_t s = { 0 };
    CHECK(step_request(&s, MSG(ASK_GET)), 0, "un pedido pasa");
    CHECK(!step_request(&s, MSG(ASK_GET)), 0, "otro pedido, con el anterior sin contestar, no");
    s = (session_t){ 0 };
    CHECK(!step_response(&s, MSG(ANSWER_SIZED)), 0, "una respuesta que nadie pidio, no");
    s = (session_t){ 0 };
    CHECK(step_request(&s, MSG(ASK_GET)) && step_response(&s, MSG(ANSWER_SIZED)) && step_request(&s, MSG(ASK_POST))
              && step_response(&s, MSG("HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")), 0,
          "pedido, respuesta, pedido, respuesta");
    s = (session_t){ 0 };
    CHECK(step_request(&s, MSG(ASK_GET)) && !step_response(&s, MSG(ANSWER_BARE)), 0,
          "a un GET, una respuesta sin Content-Length no");
    s = (session_t){ 0 };
    CHECK(step_request(&s, MSG(ASK_HEAD)) && !step_response(&s, MSG(ANSWER_SIZED)), 0,
          "a un HEAD, una respuesta con Content-Length no");
    s = (session_t){ 0 };
    CHECK(step_request(&s, MSG(ASK_HEAD)) && step_response(&s, MSG(ANSWER_BARE)) && step_request(&s, MSG(ASK_GET)), 0,
          "a un HEAD, la respuesta sin cuerpo ni Content-Length, y se puede seguir");
}

/* Lo que la etapa deja ver de un pedido aceptado, con punteros dentro del mensaje. */
static void view(void)
{
    static const uint8_t msg[] = "POST /api/v1/notes?x=1 HTTP/1.1\r\nHost: planta\r\nX-A: b\r\n"
                                 "Content-Length: 4\r\n\r\nhola";
    http_request_view_t v;
    uint32_t err_at = 99;
    CHECK(http_request_view(msg, sizeof msg - 1, &v, &err_at) == HTTP_WIRE_OK && err_at == 0, 0,
          "la etapa acepta un pedido con cuerpo");
    CHECK(v.method == HTTP_OP_POST && v.target == msg + 5 && v.target_len == 17 && v.headers == 3, 0,
          "metodo, destino y cuantas cabeceras");
    CHECK(v.body_len == 4 && v.body_at == sizeof msg - 1 - 4 && !memcmp(msg + v.body_at, "hola", 4), 0,
          "donde esta el cuerpo y cuanto mide");
    CHECK(http_method_reads(HTTP_OP_GET) && http_method_reads(HTTP_OP_HEAD) && !http_method_reads(HTTP_OP_POST)
              && !http_method_reads(HTTP_OP_PUT) && !http_method_reads(HTTP_OP_DELETE)
              && !http_method_reads(HTTP_OP_PATCH) && !http_method_reads(HTTP_OP_UNKNOWN), 0,
          "solo GET y HEAD leen");
    for (int st = HTTP_WIRE_OK; st <= HTTP_WIRE_E_BODY; st++) {
        CHECK(strlen(http_wire_reason((http_wire_status_t)st)) > 3, st, "cada motivo tiene su frase");
    }
    CHECK(!strcmp(http_method_name(77), "?"), 0, "un metodo que no esta no tiene nombre");
}

int main(int argc, char **argv)
{
    FILE *f = argc > 1 ? fopen(argv[1], "r") : NULL;
    if (!f) {
        printf("uso: http_wire_test CORPUS\n");
        return 2;
    }
    unsigned lines = corpus(f);
    fclose(f);
    CHECK(lines > 5000, lines, "el corpus esta incompleto");
    unsigned after_corpus = checks;
    if (failures <= 20) {
        view();
        decoys();
        descriptor();
    }
    printf("http_wire_test: %u mensajes, %u comprobaciones (%u fuera del corpus), %u fallas\n", lines, checks,
           checks - after_corpus, failures);
    return failures ? 1 : 0;
}
