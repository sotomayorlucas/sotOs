/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para la máquina de sesión de mercury_gate.
 *
 *   HARNESS_ENGINE   session_step (mercury/gate/session.c) con una tabla cualquiera
 *   HARNESS_SELECT   la tabla de DNP3 (mercury/gate/proto_dnp3.c), en toda secuencia de STEPS
 *                    mensajes: ningún OPERATE pasa sin su SELECT confirmado
 *   HARNESS_TURN     la tabla de RESP (mercury/gate/proto_resp.c), igual: toda respuesta que
 *                    sale es de la clase del único pedido pendiente
 *   HARNESS_HTTP     la tabla de HTTP (mercury/gate/proto_http.c), igual: de a un pedido, y la
 *                    respuesta que sale tiene la forma que le toca a ese pedido
 *
 * Qué se comprueba:
 *   S1  ningún acceso fuera de la tabla, de la sesión ni de la clave del evento, que mide lo
 *       justo; el estado queda siempre entre los de la máquina.
 *   S2  si ninguna regla corresponde, el mensaje se rechaza.
 *   S3  DNP3: si un OPERATE pasa, antes hubo un SELECT con la misma marca (la secuencia
 *       anterior) y la misma clave (direcciones y objetos), después la confirmación con la
 *       misma marca y clave, y entre el SELECT y él no hubo otro SELECT, otro OPERATE ni otro
 *       pedido. La recíproca también: con esa historia, pasa.
 *   S4  RESP: ningún pedido pasa con otro sin contestar, y ninguna respuesta de otra clase.
 *   S5  HTTP: ningún pedido pasa con otro sin contestar; una respuesta sin Content-Length sale
 *       solo si el pedido pendiente era un HEAD, y una con Content-Length solo si no lo era.
 *
 * Las tablas son las del sistema: se incluyen los .c que las definen. Lo que NO se comprueba
 * acá es que cada protocolo arme bien el evento de un mensaje (eso es tests/host/gate_test.c).
 * Cotas: claves de hasta KEY bytes en el motor (y las que no entran en la sesión); secuencias de
 * STEPS mensajes, con marcas y claves entre dos valores: alcanza, porque las reglas solo las
 * comparan por igualdad.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "session.h"

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
bool nondet_bool(void);

#if defined(HARNESS_ENGINE)
#define KEY 6u
#define RULES 3u
int main(void)
{
    session_rule_t rules[RULES];        /* cualquier tabla cuyos estados existan */
    session_machine_t m = { .rules = rules, .nrules = RULES, .nstates = 3 };
    session_t s;
    session_event_t e;
    bool any = false;
    for (unsigned i = 0; i < RULES; i++) {
        __CPROVER_assume(rules[i].state < m.nstates && rules[i].next < m.nstates && rules[i].action <= SESSION_REFUSE);
    }
    __CPROVER_assume(s.state < m.nstates && s.key_len <= KEY && (e.key_len <= KEY || e.key_len > SESSION_KEY_MAX));
    uint8_t *key = malloc(e.key_len);
    __CPROVER_assume(key != NULL);
    e.key = key;
    for (unsigned i = 0; i < RULES; i++) {
        any = any || (rules[i].state == s.state && (rules[i].event == SESSION_ANY || rules[i].event == e.event));
    }
    bool pass = session_step(&m, &s, &e);
    __CPROVER_assert(s.state < m.nstates && s.key_len <= SESSION_KEY_MAX, "S1 la sesion queda dentro de sus cotas");
    __CPROVER_assert(any || !pass, "S2 sin regla no pasa");
    __CPROVER_assert(e.key_len <= SESSION_KEY_MAX || !pass, "S2 una clave que no entra no pasa");
    return 0;
}

#elif defined(HARNESS_SELECT)
#include "proto_dnp3.c"
int main(void)
{
    session_t s = { 0 };
    uint8_t kinds[STEPS], tags[STEPS], keys[STEPS];
    for (unsigned k = 0; k < STEPS; k++) {
        kinds[k] = nondet_u8();
        tags[k] = nondet_bool();
        keys[k] = nondet_bool();
        __CPROVER_assume(kinds[k] <= EV_NEUTRAL);
        session_event_t e = { .event = kinds[k], .tag = tags[k], .key_len = 1, .key = &keys[k] };
        bool pass = session_step(&select_before_operate, &s, &e);
        __CPROVER_assert(s.state < NSTATES, "S1 el estado existe");

        /* La historia, leída sin la máquina: hacia atrás desde este mensaje. */
        bool confirmed = false, selected = false;
        for (unsigned back = k; back-- > 0;) {
            if (kinds[back] == EV_NEUTRAL) continue;
            if (kinds[back] == EV_REPLY) {
                confirmed = confirmed || (tags[back] == tags[k] && keys[back] == keys[k]);
                /* La primera respuesta con su marca es la que vale: si no era el eco, no quedó seleccionado. */
                if (tags[back] == tags[k] && keys[back] != keys[k]) confirmed = false;
                continue;
            }
            selected = kinds[back] == EV_SELECT && tags[back] == tags[k] && keys[back] == keys[k];
            break;
        }
        if (kinds[k] == EV_OPERATE) {
            __CPROVER_assert(!pass || (selected && confirmed), "S3 un OPERATE pasa solo despues de su SELECT confirmado");
            __CPROVER_assert(pass || !(selected && confirmed), "S3 y con esa historia, pasa");
        } else {
            __CPROVER_assert(pass, "S3 y ningun otro mensaje se rechaza por la sesion");
        }
    }
    return 0;
}

#elif defined(HARNESS_TURN)
#include "proto_resp.c"
int main(void)
{
    session_t s = { 0 };
    uint8_t pending = NSTATES;          /* la clase del pedido sin contestar; NSTATES: ninguno */
    for (unsigned k = 0; k < STEPS; k++) {
        session_event_t e = { .event = nondet_u8() };
        __CPROVER_assume(e.event <= GOT_ERROR);
        bool pass = session_step(&one_at_a_time, &s, &e);
        bool request = e.event <= ASK_VALUE;
        if (request) {
            __CPROVER_assert(pass == (pending == NSTATES), "S4 un pedido pasa si y solo si no hay otro pendiente");
        } else {
            __CPROVER_assert(pass == (pending != NSTATES && (e.event == GOT_ERROR || e.event - GOT_TEXT == pending)),
                             "S4 una respuesta sale si y solo si es de la clase del pendiente");
        }
        if (!pass) return 0;            /* el gate corta la conexión */
        pending = request ? e.event : NSTATES;
    }
    return 0;
}

#elif defined(HARNESS_HTTP)
#include "proto_http.c"
int main(void)
{
    session_t s = { 0 };
    bool pending = false, head = false;     /* hay un pedido sin contestar, y era un HEAD */
    for (unsigned k = 0; k < STEPS; k++) {
        session_event_t e = { .event = nondet_u8() };
        __CPROVER_assume(e.event <= GOT_BARE);
        bool pass = session_step(&one_at_a_time, &s, &e);
        bool request = e.event == ASK || e.event == ASK_HEAD;
        __CPROVER_assert(s.state < NSTATES, "S1 el estado existe");
        if (request) {
            __CPROVER_assert(pass == !pending, "S5 un pedido pasa si y solo si no hay otro pendiente");
        } else {
            __CPROVER_assert(pass == (pending && (e.event == GOT_BARE) == head),
                             "S5 una respuesta sale si y solo si tiene la forma que le toca al pedido pendiente");
        }
        if (!pass) return 0;                /* el gate corta la conexión */
        pending = request;
        head = e.event == ASK_HEAD;
    }
    return 0;
}
#else
#error "elegir un arnes"
#endif
