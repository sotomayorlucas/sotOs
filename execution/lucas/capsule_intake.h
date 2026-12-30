/* SPDX-License-Identifier: MIT
 * capsule_intake · qué hace un slot con una cápsula que le llega.
 *
 * Lógica pura (sin Microkit ni estado propio) para poder probarla en el host:
 * tests/host/capsule_intake_test.c.
 *
 * La regla que esta función existe para sostener: LA SECUENCIA DE LAS CÁPSULAS
 * ES DEL ENLACE, NO DE LA CONEXIÓN. El gate numera todo lo que le manda al
 * slot, sea para la conexión que sea. Por eso una cápsula se abre SIEMPRE,
 * antes de mirar si la conexión a la que iba todavía existe: si una que llega
 * tarde (el invitado ya cerró, o el slot se reinició) se descartara sin
 * abrirla, el slot quedaría un número atrás del gate y rechazaría con E_SEQ
 * todas las siguientes, para siempre.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "capsule.h"

typedef enum {
    INTAKE_DELIVER,     /* verificada: *payload es lo que hay que entregarle al invitado */
    INTAKE_BAD,         /* no verifica: *capsule_error dice por qué; la secuencia no avanza */
    INTAKE_ORPHAN,      /* verificada, pero su conexión ya no existe: se descarta */
    INTAKE_NO_ROOM,     /* verificada, pero el invitado no lee y no hay lugar: se descarta */
} intake_t;

intake_t slot_capsule_intake(mc_capsule_ctx_t *rx, bool conn_exists, uint32_t inbox_room,
                             const uint8_t *capsule, uint32_t len,
                             const uint8_t **payload, size_t *payload_len, int *capsule_error);
