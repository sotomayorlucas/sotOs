/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para mercury/http/http_wire.c: la etapa de HTTP/1.1 escrita a mano (líneas,
 * cabeceras y largo del cuerpo). Es un lector de texto que recibe bytes del atacante, y es la
 * pieza que tiene que impedir el contrabando de pedidos: que la frontera y el servidor de atrás
 * no coincidan en dónde termina un mensaje.
 *
 *   HARNESS_WIRE      las cinco funciones (o una sola, con WIRE_*), sin mirar qué aceptan
 *   HARNESS_REQUEST   http_request_record: lo que acepta, mirado con un lector aparte
 *   HARNESS_RECORD    el registro de un pedido aceptado, y el reconocedor generado sobre él
 *   HARNESS_RESPONSE  http_response_record: lo mismo para lo que sale del slot
 *
 * El mensaje es una FORMA con huecos (SHAPE y MASK, más abajo): bytes fijos, bytes cualesquiera
 * y letras en cualquier mayúscula. run.py arma las formas: las de bytes todos cualesquiera, y
 * las de un pedido o una respuesta con sus cabeceras en todos los órdenes.
 *
 * Qué se comprueba:
 *   H1  ningún acceso fuera del mensaje, que mide lo justo, ni escritura en el registro más
 *       allá del tamaño que se le dice, y ninguna cuenta desborda. La delimitación devuelve -1, 0 o un tamaño que no pasa de lo que hay. Un
 *       rechazo no informa largo, y el lugar del error está dentro del mensaje.
 *   H2  si un pedido se acepta, un lector INDEPENDIENTE (el de este archivo, que no llama a
 *       nada de http_wire.c) encuentra que:
 *         a. ninguna cabecera se llama Transfer-Encoding, con las mayúsculas que sea;
 *         b. hay a lo sumo una Content-Length, y exactamente una Host;
 *         c. el cuerpo es lo que sigue a la línea vacía, mide lo que dice Content-Length (un
 *            número en su única escritura) y, sin esa cabecera, no hay cuerpo;
 *         d. http_frame_size corta ese mismo mensaje exactamente en su largo: delimitar y
 *            reconocer coinciden en todo lo aceptado;
 *         e. antes del cuerpo no hay ningún CR ni LF que no sea parte de un CR LF, y ninguna
 *            línea empieza con espacio o tabulador.
 *       Con eso, un lector tolerante (uno que corte en LF solos, o que mire la primera o la
 *       última de dos cabeceras de largo) ve el mismo final de mensaje que la frontera.
 *   H3  el registro de un pedido aceptado dice lo que el lector independiente leyó: método,
 *       destino byte a byte, cantidad de cabeceras y cuerpo byte a byte. Y si el reconocedor
 *       generado de http_request.comic lo acepta, los campos que entrega son esos.
 *   H4  una respuesta aceptada cumple a, c, d y e, con "hay cuerpo solo si hay Content-Length";
 *       su registro dice el código, la cantidad de cabeceras, si traía largo, y el cuerpo.
 *
 * Qué NO se comprueba: que el subconjunto alcance para cualquier servidor de atrás (eso es un
 * argumento, y está en http_wire.h), ni nada de proto_http.c salvo su tabla de sesión
 * (session_harness.c, HARNESS_HTTP).
 *
 * Cotas: están en run.py, caso por caso, y este encabezado dice la idea. Con TODOS los bytes
 * cualesquiera el resolvedor llega a mensajes muy cortos, donde no entra ni un pedido válido:
 * esos casos son de memoria (H1) y nada más. Lo que importa para el contrabando se comprueba
 * sobre formas: la línea inicial fija, y después hasta tres cabeceras elegidas entre Host,
 * Content-Length, Transfer-Encoding y una cualquiera, en todos los órdenes y repeticiones, con
 * el nombre en cualquier combinación de mayúsculas, con el valor y el cuerpo de bytes
 * cualesquiera (un CR o un LF sueltos incluidos). Ahí están todos los pares que un contrabando
 * necesita: dos largos, largo y Transfer-Encoding, y el cuerpo que no mide lo que dice.
 * Que valga para un mensaje de 292 bytes cualesquiera es un argumento, no un resultado: las
 * posiciones de las cabeceras en una forma son fijas, y el código las busca. El corpus de
 * tests/host/http_wire_test.c cubre los largos reales, como prueba.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "http_wire.h"
#if defined(HARNESS_RECORD)
#include "http_request.h"
#endif

uint32_t nondet_u32(void);

/* El mensaje lo describe run.py con dos textos del mismo largo. SHAPE es el mensaje; MASK dice,
 * byte por byte, cuánto de él es fijo:
 *     '.'  ese byte, tal cual
 *     '?'  un byte cualquiera
 *     '^'  esa letra, en mayúscula o en minúscula
 * Un mensaje de N bytes cualesquiera es una MASK de N signos de pregunta. */
#define TOTAL (sizeof(SHAPE) - 1)
_Static_assert(sizeof(SHAPE) == sizeof(MASK), "SHAPE y MASK miden lo mismo");
bool nondet_bool(void);

/* ------------------------------------------------------------------ */
/* El lector independiente                                             */
/* ------------------------------------------------------------------ */

#define NOWHERE 0xffffffffu

/* Dónde empieza el cuerpo: lo que sigue al primer CR LF CR LF. */
static uint32_t oracle_body_at(const uint8_t *m, uint32_t n)
{
    for (uint32_t i = 0; i + 3 < n; i++) {
        if (m[i] == 13 && m[i + 1] == 10 && m[i + 2] == 13 && m[i + 3] == 10) return i + 4;
    }
    return NOWHERE;
}

static uint8_t oracle_fold(uint8_t c)
{
    return c >= 65 && c <= 90 ? (uint8_t)(c + 32) : c;
}

/* Si m[at, at + len) es `name`, sin mirar mayúsculas. `name` va en minúsculas. */
static bool oracle_named(const uint8_t *m, uint32_t at, uint32_t len, const char *name, uint32_t name_len)
{
    if (len != name_len) return false;
    for (uint32_t i = 0; i < name_len; i++) {
        if (oracle_fold(m[at + i]) != (uint8_t)name[i]) return false;
    }
    return true;
}

/* Lo que el lector independiente saca de un mensaje cuyas cabeceras terminan en `head`. */
typedef struct oracle {
    bool sound;                 /* todo CR y todo LF antes del cuerpo son de un CR LF, y nada plegado */
    uint32_t first_end;         /* dónde termina la línea inicial */
    uint32_t headers;
    uint32_t transfer, lengths, hosts;
    bool length_plain;          /* la Content-Length es un número en su única escritura */
    uint32_t length;            /* y dice esto */
} oracle_t;

static void oracle_read(const uint8_t *m, uint32_t head, oracle_t *o)
{
    *o = (oracle_t){ .sound = true, .first_end = NOWHERE };
    for (uint32_t i = 0; i < head; i++) {
        if (m[i] == 13 && (i + 1 >= head || m[i + 1] != 10)) o->sound = false;
        if (m[i] == 10 && (i == 0 || m[i - 1] != 13)) o->sound = false;
    }
    /* Las líneas: cada una termina en el CR LF siguiente. La última, vacía, cierra las cabeceras. */
    uint32_t at = 0, line = 0;
    while (at + 2 <= head) {
        uint32_t end = at;
        while (end + 1 < head && !(m[end] == 13 && m[end + 1] == 10)) {
            end++;
        }
        if (line == 0) {
            o->first_end = end;
        } else if (end > at) {
            uint32_t colon = at;
            while (colon < end && m[colon] != ':') {
                colon++;
            }
            if (m[at] == ' ' || m[at] == 9) o->sound = false;
            o->headers++;
            if (oracle_named(m, at, colon - at, "transfer-encoding", 17)) o->transfer++;
            if (oracle_named(m, at, colon - at, "host", 4)) o->hosts++;
            if (oracle_named(m, at, colon - at, "content-length", 14)) {
                uint32_t from = colon < end ? colon + 1 : end, to = end, value = 0;
                while (from < to && (m[from] == ' ' || m[from] == 9)) {
                    from++;
                }
                while (to > from && (m[to - 1] == ' ' || m[to - 1] == 9)) {
                    to--;
                }
                o->lengths++;
                o->length_plain = to > from && to - from <= 3 && !(to - from > 1 && m[from] == '0');
                for (uint32_t i = from; i < to; i++) {
                    if (m[i] < '0' || m[i] > '9') o->length_plain = false;
                    value = value * 10 + (uint32_t)(m[i] - '0');
                }
                o->length = value;
            }
        }
        line++;
        at = end + 2;
    }
}

/* ------------------------------------------------------------------ */
/* Los arneses                                                         */
/* ------------------------------------------------------------------ */

static uint8_t msg[TOTAL > 0 ? TOTAL : 1];

static void any_message(void)
{
    uint8_t any[TOTAL > 0 ? TOTAL : 1];         /* sin inicializar: cualquier contenido */
    for (uint32_t i = 0; i < TOTAL; i++) {
        uint8_t c = (uint8_t)SHAPE[i];
        if (MASK[i] == '?') {
            c = any[i];
        } else if (MASK[i] == '^' && nondet_bool()) {
            c = (uint8_t)(c ^ 32);
        }
        msg[i] = c;
    }
}

/* El registro. Un pedido o una respuesta de TOTAL bytes no da nunca un registro de más de TOTAL + 4.
 * El buffer mide eso, `cap` es cualquier valor hasta ahí, y lo que queda después de `cap` es una
 * zona testigo: record_kept() comprueba que la función no la tocó. (Con un objeto de tamaño
 * cualquiera, pedido con malloc, el problema no le entra al resolvedor.) */
#define RECORD (TOTAL + 4)
static uint8_t record[RECORD], witness[RECORD];

static uint32_t any_record(void)
{
    uint8_t fill[RECORD];
    uint32_t cap = nondet_u32();
    __CPROVER_assume(cap <= RECORD);
    for (uint32_t i = 0; i < RECORD; i++) {
        record[i] = witness[i] = fill[i];
    }
    return cap;
}

static void record_kept(uint32_t cap)
{
    uint32_t k = nondet_u32();
    __CPROVER_assume(k >= cap && k < RECORD);
    __CPROVER_assert(record[k] == witness[k], "H1 nada se escribe en el registro mas alla de su tamano");
}

#if defined(HARNESS_WIRE)
/* Con WIRE_FRAME, WIRE_REQUEST o WIRE_RESPONSE, esa función sola: cada una llega a un largo distinto. */
#if !defined(WIRE_FRAME) && !defined(WIRE_REQUEST) && !defined(WIRE_RESPONSE)
#define WIRE_FRAME
#define WIRE_REQUEST
#define WIRE_RESPONSE
#endif
int main(void)
{
    any_message();
    uint32_t cap = any_record(), record_len = nondet_u32(), err_at = nondet_u32();
    http_wire_status_t st;
    (void)cap;
    (void)record_len;
    (void)st;
#ifdef WIRE_FRAME
    int size = http_frame_size(msg, TOTAL);
    __CPROVER_assert(size == -1 || size == 0 || (size > 0 && size <= (int)TOTAL), "H1 la delimitacion no pasa de lo que hay");
    (void)http_peek_method(msg, TOTAL);
#endif
#ifdef WIRE_REQUEST
    http_request_view_t view;
    st = http_request_view(msg, TOTAL, &view, &err_at);
    __CPROVER_assert(err_at <= TOTAL, "H1 el lugar del error esta en el mensaje");
    __CPROVER_assert(st != HTTP_WIRE_OK || (view.body_at <= TOTAL && view.body_len == TOTAL - view.body_at
                                            && view.target >= msg && view.target + view.target_len <= msg + TOTAL),
                     "H1 la vista de un pedido aceptado apunta adentro del mensaje");
    st = http_request_record(msg, TOTAL, record, cap, &record_len, &err_at);
    __CPROVER_assert(st == HTTP_WIRE_OK ? record_len >= 5 && record_len <= cap : record_len == 0,
                     "H1 el registro de un pedido entra en su buffer, y un rechazo no informa largo");
    __CPROVER_assert(err_at <= TOTAL, "H1 el lugar del error esta en el mensaje");
    record_kept(cap);
#endif
#ifdef WIRE_RESPONSE
    st = http_response_record(msg, TOTAL, record, cap, &record_len, &err_at);
    record_kept(cap);
    __CPROVER_assert(st == HTTP_WIRE_OK ? record_len >= HTTP_REC_BODY && record_len <= cap : record_len == 0,
                     "H1 el registro de una respuesta entra en su buffer, y un rechazo no informa largo");
    __CPROVER_assert(err_at <= TOTAL, "H1 el lugar del error esta en el mensaje");
#endif
    return 0;
}

#elif defined(HARNESS_REQUEST) || defined(HARNESS_RECORD)
int main(void)
{
    any_message();
    uint32_t cap = any_record(), record_len = 0, err_at = 0;
    if (http_request_record(msg, TOTAL, record, cap, &record_len, &err_at) != HTTP_WIRE_OK) return 0;

    uint32_t body = oracle_body_at(msg, TOTAL);
    __CPROVER_assert(body != NOWHERE, "H2 un pedido aceptado tiene su linea vacia");
    __CPROVER_assume(body != NOWHERE);
    oracle_t o;
    oracle_read(msg, body, &o);
#if defined(HARNESS_REQUEST)
    __CPROVER_assert(o.transfer == 0, "H2a un pedido aceptado no trae Transfer-Encoding");
    __CPROVER_assert(o.lengths <= 1, "H2b a lo sumo una Content-Length");
    __CPROVER_assert(o.hosts == 1, "H2b exactamente una Host");
    __CPROVER_assert(o.lengths == 0 || o.length_plain, "H2c Content-Length es un numero en su unica escritura");
    __CPROVER_assert(TOTAL - body == (o.lengths ? o.length : 0), "H2c el cuerpo mide lo que dice Content-Length, y sin ella no hay");
    __CPROVER_assert(http_frame_size(msg, TOTAL) == (int)TOTAL, "H2d delimitar y reconocer coinciden en lo aceptado");
    __CPROVER_assert(o.sound, "H2e antes del cuerpo no hay CR ni LF sueltos, ni lineas plegadas");
#else
    /* El registro: metodo | largo, destino | cabeceras | largo, cuerpo. */
    __CPROVER_assume(o.first_end != NOWHERE);
    uint32_t space = 0;
    while (space < o.first_end && msg[space] != ' ') {
        space++;
    }
    uint32_t target = space + 1, target_end = target;
    while (target_end < o.first_end && msg[target_end] != ' ') {
        target_end++;
    }
    uint32_t target_len = target_end - target, body_len = TOTAL - body;
    __CPROVER_assert(record_len == 4 + target_len + body_len, "H3 el registro mide lo que lleva");
    __CPROVER_assert(record[HTTP_REC_METHOD] == http_peek_method(msg, TOTAL), "H3 el metodo del registro es el de la primera palabra");
    __CPROVER_assert(record[HTTP_REC_TARGET_LEN] == target_len && target_len >= 1 && msg[target] == '/', "H3 el largo del destino");
    uint32_t i = nondet_u32(), j = nondet_u32();
    __CPROVER_assume(i < target_len && j < body_len);
    __CPROVER_assert(record[HTTP_REC_TARGET + i] == msg[target + i], "H3 el destino, byte a byte");
    __CPROVER_assert(record[HTTP_REC_TARGET + target_len] == o.headers, "H3 la cantidad de cabeceras");
    __CPROVER_assert(record[HTTP_REC_TARGET + target_len + 1] == body_len, "H3 el largo del cuerpo");
    __CPROVER_assert(record[HTTP_REC_TARGET + target_len + 2 + j] == msg[body + j], "H3 el cuerpo, byte a byte");

    comic_ev ev[HTTP_REQUEST_V1_EV_MAX];
    size_t nev = 0, at = 0;
    if (http_request_v1_parse(record, record_len, ev, HTTP_REQUEST_V1_EV_MAX, &nev, &at) == COMIC_OK) {
        __CPROVER_assert(nev <= HTTP_REQUEST_V1_EV_MAX, "H3 la cinta del reconocedor entra en su lugar");
        size_t k = nondet_u32();
        __CPROVER_assume(k < nev);
        __CPROVER_assert(ev[k].id != HTTP_REQUEST_V1_F_method || ev[k].val == record[HTTP_REC_METHOD], "H3 el reconocedor entrega ese metodo");
        __CPROVER_assert(ev[k].id != HTTP_REQUEST_V1_F_target || (ev[k].off == HTTP_REC_TARGET && ev[k].len == target_len),
                         "H3 y ese destino");
        __CPROVER_assert(ev[k].id != HTTP_REQUEST_V1_F_headers || ev[k].val == o.headers, "H3 y esa cantidad de cabeceras");
        __CPROVER_assert(ev[k].id != HTTP_REQUEST_V1_F_body_len || ev[k].val == body_len, "H3 y ese largo de cuerpo");
        __CPROVER_assert(o.headers >= 1 && o.headers <= 8 && target_len <= 96 && body_len <= 200, "H3 dentro de los topes del contrato");
    }
#endif
    return 0;
}

#elif defined(HARNESS_RESPONSE)
int main(void)
{
    any_message();
    uint32_t cap = any_record(), record_len = 0, err_at = 0;
    if (http_response_record(msg, TOTAL, record, cap, &record_len, &err_at) != HTTP_WIRE_OK) return 0;

    uint32_t body = oracle_body_at(msg, TOTAL);
    __CPROVER_assert(body != NOWHERE, "H4 una respuesta aceptada tiene su linea vacia");
    __CPROVER_assume(body != NOWHERE);
    oracle_t o;
    oracle_read(msg, body, &o);
    uint32_t body_len = TOTAL - body;
    __CPROVER_assert(o.transfer == 0, "H4a una respuesta aceptada no trae Transfer-Encoding");
    __CPROVER_assert(o.lengths <= 1, "H4 a lo sumo una Content-Length");
    __CPROVER_assert(o.lengths == 0 || o.length_plain, "H4c Content-Length es un numero en su unica escritura");
    __CPROVER_assert(body_len == (o.lengths ? o.length : 0), "H4c el cuerpo mide lo que dice Content-Length, y sin ella no hay");
    __CPROVER_assert(http_frame_size(msg, TOTAL) == (int)TOTAL, "H4d delimitar y reconocer coinciden en lo aceptado");
    __CPROVER_assert(o.sound, "H4e antes del cuerpo no hay CR ni LF sueltos, ni lineas plegadas");
    /* El registro: codigo (2 bytes) | cabeceras | trae largo | largo, cuerpo. */
    __CPROVER_assert(record_len == HTTP_REC_BODY + body_len, "H4 el registro mide lo que lleva");
    __CPROVER_assert(TOTAL >= 12 && record[HTTP_REC_CODE] * 256u + record[HTTP_REC_CODE + 1]
                                        == (msg[9] - '0') * 100u + (msg[10] - '0') * 10u + (uint32_t)(msg[11] - '0'),
                     "H4 el codigo del registro es el de la linea de estado");
    __CPROVER_assert(record[HTTP_REC_HEADERS] == o.headers, "H4 la cantidad de cabeceras");
    __CPROVER_assert(record[HTTP_REC_SIZED] == (o.lengths == 1), "H4 el registro dice si traia Content-Length");
    __CPROVER_assert(record[HTTP_REC_BODY_LEN] == body_len, "H4 el largo del cuerpo");
    uint32_t j = nondet_u32();
    __CPROVER_assume(j < body_len);
    __CPROVER_assert(record[HTTP_REC_BODY + j] == msg[body + j], "H4 el cuerpo, byte a byte");
    return 0;
}
#else
#error "elegir un arnes"
#endif
