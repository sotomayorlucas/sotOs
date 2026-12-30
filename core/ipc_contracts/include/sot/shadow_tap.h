/* SPDX-License-Identifier: MIT
 * sot/shadow_tap.h · muestras del tap de Shadow Twin (mercury_gate -> mercury_shadow).
 *
 * Como el tap PRE_GUARD de MercuriOS v0.5: se muestrea TODO mensaje que llegó
 * al reconocedor, aceptado o no, con el veredicto que dio el gate. La muestra
 * sale de la copia privada que se validó, no de memoria que otro PD pueda
 * escribir. Si el anillo está lleno la muestra se pierde (se cuenta): el tap
 * nunca frena el camino de datos.
 */
#pragma once
#include <stdint.h>

enum { SOT_TAP_REQUEST = 1, SOT_TAP_RESPONSE = 2 };

typedef struct sot_tap_hdr {
    uint64_t seq;
    uint8_t dir;          /* SOT_TAP_* */
    uint8_t slot;
    uint16_t conn;
    uint16_t status;      /* veredicto de comic en el gate */
    uint16_t forwarded;   /* 1 si el mensaje siguió viaje */
    uint32_t err_at;
    uint32_t len;
} sot_tap_hdr_t;          /* seguido de `len` bytes */
