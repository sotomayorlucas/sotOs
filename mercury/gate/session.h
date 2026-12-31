/* SPDX-License-Identifier: MIT
 * session · estado de sesión acotado, por conexión, como datos.
 *
 * Un contrato comic juzga UN mensaje. Hay protocolos donde un mensaje bien
 * formado solo vale después de otro: en DNP3, un OPERATE después de su SELECT.
 * Eso lo dice una máquina de estados finita que declara cada protocolo como
 * una TABLA de reglas (`session_machine_t`), y que interpreta este módulo: el
 * mismo para todos, sin saber de ninguno. gate.c le da a cada conexión su
 * `session_t` y lo avanza con cada mensaje que el contrato ya aceptó.
 *
 * Una regla dice: en el estado `state`, ante el evento `event`, si se cumplen
 * sus condiciones, pasar a `next` haciendo `action`. Se aplica la primera que
 * corresponde. Si no corresponde ninguna, el mensaje se rechaza: una tabla
 * incompleta corta, no deja pasar.
 *
 * Lo que se recuerda está acotado por construcción: el estado, una marca de un
 * byte y una clave de hasta SESSION_KEY_MAX bytes, que se compara entera (no
 * un resumen). No hay memoria dinámica ni nada que crezca con el tráfico.
 *
 * Qué no hay: tiempo. El gate no tiene reloj, así que ninguna regla puede
 * decir "dentro de tantos segundos". Un protocolo que ponga un plazo lo sigue
 * haciendo cumplir el legado.
 *
 * Sin estado global, sin Microkit, sin libc. Se prueba en el host
 * (tests/host/session_test.c).
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define SESSION_KEY_MAX 256u

/* Lo que recuerda una conexión. En cero es el estado inicial. */
typedef struct session {
    uint8_t state;
    uint8_t tag;                /* lo que el protocolo pidió recordar en un byte: una secuencia */
    uint16_t key_len;
    uint8_t key[SESSION_KEY_MAX];   /* y en bytes: los objetos seleccionados */
} session_t;

/* Lo que un mensaje es para la máquina. Lo arma el protocolo, desde la cinta del reconocedor. */
typedef struct session_event {
    uint8_t event;
    uint8_t tag;
    uint16_t key_len;
    const uint8_t *key;         /* dentro de un buffer de quien arma el evento */
} session_event_t;

#define SESSION_ANY 0xffu       /* en `event`: cualquiera */

enum {                          /* condiciones de una regla: se tienen que cumplir todas */
    SESSION_IF_SAME_TAG = 1,
    SESSION_IF_SAME_KEY = 2,
};
typedef enum {
    SESSION_PASS = 0,           /* el mensaje sigue */
    SESSION_REMEMBER = 1,       /* sigue, y se recuerdan su marca y su clave */
    SESSION_REFUSE = 2,         /* no le toca: se rechaza como fuera de contrato */
} session_action_t;

typedef struct session_rule {
    uint8_t state, event, conditions, next;
    session_action_t action;
} session_rule_t;

typedef struct session_machine {
    const char *name;           /* como lo ve el operador en `mercury status` */
    const session_rule_t *rules;
    uint8_t nrules, nstates;
    uint32_t err_at;            /* el offset que acompaña a un rechazo: dónde está lo que no correspondía */
} session_machine_t;

/* Avanza `s` con `e`. Devuelve si el mensaje puede seguir. Si no, el estado es el que diga la
 * regla que lo rechazó, o el inicial si no había ninguna. */
bool session_step(const session_machine_t *m, session_t *s, const session_event_t *e);
