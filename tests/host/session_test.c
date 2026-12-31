/* SPDX-License-Identifier: MIT
 * Prueba de host de mercury/gate/session.c, el motor que interpreta la tabla de
 * reglas de un protocolo: qué regla se aplica, qué se recuerda y qué pasa
 * cuando no hay ninguna. Con una máquina de juguete, que no es la de ningún
 * protocolo; la de DNP3 se prueba con el gate entero (gate_test.c).
 */
#include <stdio.h>
#include <string.h>
#include "session.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

enum { START, HELD, NSTATES };
enum { PUT, TAKE, PEEK, NOISE };

static const session_rule_t rules[] = {
    { START, PUT,  0, HELD, SESSION_REMEMBER },
    { START, PEEK, 0, START, SESSION_PASS },
    { START, TAKE, 0, START, SESSION_REFUSE },
    { HELD,  TAKE, SESSION_IF_SAME_TAG | SESSION_IF_SAME_KEY, START, SESSION_PASS },
    { HELD,  TAKE, SESSION_IF_SAME_KEY, HELD, SESSION_REFUSE },
    { HELD,  PEEK, 0, HELD, SESSION_PASS },
    /* A propósito: nada dice qué hacer con NOISE, ni con un TAKE de otra clave. */
};
static const session_machine_t machine = { .name = "de juguete", .rules = rules, .nrules = sizeof rules / sizeof rules[0],
                                           .nstates = NSTATES, .err_at = 0 };

static bool step(session_t *s, uint8_t event, uint8_t tag, const void *key, uint16_t len)
{
    session_event_t e = { .event = event, .tag = tag, .key_len = len, .key = key };
    return session_step(&machine, s, &e);
}

int main(void)
{
    session_t s;
    memset(&s, 0, sizeof s);
    CHECK(!step(&s, TAKE, 1, "a", 1) && s.state == START, "sin haber guardado nada, no hay que sacar");
    CHECK(step(&s, PEEK, 0, NULL, 0) && s.state == START, "un evento que no es un paso no cambia el estado");
    CHECK(step(&s, PUT, 7, "clave", 5) && s.state == HELD && s.tag == 7 && s.key_len == 5 && !memcmp(s.key, "clave", 5),
          "recordar guarda la marca y la clave");
    CHECK(step(&s, PEEK, 9, "otra", 4) && s.tag == 7 && s.key_len == 5, "y nada mas que recordar las cambia");
    CHECK(!step(&s, TAKE, 8, "clave", 5) && s.state == HELD, "se aplica la primera regla cuyas condiciones se cumplen");
    CHECK(step(&s, TAKE, 7, "clave", 5) && s.state == START, "con la marca y la clave, pasa");

    step(&s, PUT, 7, "clave", 5);
    CHECK(!step(&s, TAKE, 7, "clavE", 5) && s.state == START, "sin regla que corresponda se rechaza y se vuelve al principio");
    step(&s, PUT, 7, "clave", 5);
    CHECK(!step(&s, TAKE, 7, "clave ", 6), "una clave mas larga con el mismo principio es otra clave");
    step(&s, PUT, 7, "clave", 5);
    CHECK(!step(&s, TAKE, 7, "clav", 4), "y una mas corta tambien");
    step(&s, PUT, 7, "clave", 5);
    CHECK(!step(&s, NOISE, 0, NULL, 0) && s.state == START, "un evento que la tabla no nombra corta");
    CHECK(step(&s, PUT, 1, "", 0) && step(&s, TAKE, 1, NULL, 0), "la clave vacia es una clave");

    /* La cota: la clave más larga entra entera, y una más larga no se recuerda por la mitad. */
    static uint8_t longest[SESSION_KEY_MAX + 1];
    memset(longest, 0x5a, sizeof longest);
    CHECK(step(&s, PUT, 1, longest, SESSION_KEY_MAX) && step(&s, TAKE, 1, longest, SESSION_KEY_MAX), "la clave mas larga entra");
    CHECK(!step(&s, PUT, 1, longest, SESSION_KEY_MAX + 1) && s.state == START, "una que no entra se rechaza");
    printf("session_test: %s\n", fails ? "FALLA" : "ok");
    return fails ? 1 : 0;
}
