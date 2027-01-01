/* SPDX-License-Identifier: MIT
 * dnp3_decoy · lo que mercury_gate contesta en DNP3 cuando contesta él.
 *
 * Como decoy.h para Modbus: una función pura de una tabla por slot y del
 * pedido. Arma REGISTROS de respuesta (el formato de dnp3_link.h); quien llama
 * los pasa a trama, con sus CRC, con dnp3_enblock. Tres usos:
 *
 *  - dnp3_refusal: la negativa del perfil hardening a un pedido que la
 *    atenuación no deja pasar. Una respuesta vacía con IIN2.0 (función no
 *    soportada): es lo que dice una estación que no hace eso.
 *  - dnp3_decoy_answer: el señuelo, en deception, a ese mismo pedido. Lo que
 *    contestaría una estación que lo hizo: telemetría de la tabla a una
 *    lectura, el eco de los objetos a un control, una respuesta vacía a una
 *    escritura, un tiempo a un reinicio.
 *  - dnp3_decoy_reject_iin2: qué bits de IIN2 contestar, en deception, a un
 *    pedido que el contrato rechazó, según dónde y por qué.
 *  - dnp3_no_select_answer: el señuelo a un OPERATE sin su SELECT, que es lo que
 *    dice una estación: el eco de los controles con el estado "sin selección".
 *  - dnp3_link_status: la contestación a un sondeo del enlace.
 *
 * Qué garantiza: la respuesta repite la secuencia de aplicación del pedido,
 * invierte sus direcciones y declara los largos que tiene. El gate, además,
 * la pasa por el contrato de salida antes de mandarla.
 * Qué no: coherencia entre pedidos (quien opera un relé y relee su estado ve
 * el de la tabla) ni fidelidad a lo pedido más allá del grupo del primer
 * objeto de una lectura. No hay estado: es una tabla, no una sesión.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DNP3_DECOY_ANY_OFFSET 0xffffffffu

/* A un pedido que el contrato rechazó con `status` en `err_at` (offset del registro),
 * contestar una respuesta vacía con estos bits de IIN2. */
typedef struct dnp3_decoy_reject {
    uint16_t status;        /* COMIC_E_* */
    uint32_t err_at;        /* offset en el registro, o DNP3_DECOY_ANY_OFFSET */
    uint8_t iin2;
} dnp3_decoy_reject_t;

typedef struct dnp3_decoy_table {
    const char *name;               /* como la ve el operador en `mercury status` */
    uint8_t iin1;                   /* primer byte de indicaciones internas de toda respuesta */
    const uint8_t *binaries;        /* entradas binarias: un byte de banderas por punto (objeto 1 variación 2) */
    uint8_t nbinaries;
    const uint16_t *analogs;        /* entradas analógicas de 16 bits (objeto 30 variación 2), en línea */
    uint8_t nanalogs;
    uint16_t restart_delay_ms;      /* lo que tardaría en volver de un reinicio (objeto 52 variación 2) */
    const dnp3_decoy_reject_t *rejects;
    unsigned nrejects;
} dnp3_decoy_table_t;

/* Los campos de un pedido aceptado por el contrato, tomados de la cinta del reconocedor. */
typedef struct dnp3_decoy_request {
    uint16_t dst, src;
    uint8_t transport_seq;
    uint8_t app_seq;
    uint8_t function;
    const uint8_t *objects;         /* dentro del registro del pedido */
    uint8_t objects_len;
    bool link_status;               /* es un sondeo del enlace: de lo demás solo valen las direcciones */
} dnp3_decoy_request_t;

/* Todas devuelven la longitud del registro de respuesta armado en `out`, o 0 si no
 * hay nada que mandar: la función no lleva respuesta, o lo pedido no entra en una. */
size_t dnp3_refusal(const dnp3_decoy_request_t *q, uint8_t *out, size_t cap);
size_t dnp3_decoy_answer(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t *out, size_t cap);
/* Una respuesta vacía con `iin2`, para un pedido rechazado del que solo se confía en la cabecera. */
size_t dnp3_null_response(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t iin2, uint8_t *out, size_t cap);

size_t dnp3_no_select_answer(const dnp3_decoy_table_t *t, const dnp3_decoy_request_t *q, uint8_t *out, size_t cap);
size_t dnp3_link_status(const dnp3_decoy_request_t *q, uint8_t *out, size_t cap);

/* Los bits de IIN2 para un pedido rechazado, o 0 si la tabla no dice nada: entonces el
 * señuelo es callar, como una estación que descartó la trama. */
uint8_t dnp3_decoy_reject_iin2(const dnp3_decoy_table_t *t, uint16_t status, uint32_t err_at);

extern const dnp3_decoy_table_t dnp3_decoy_table_slot2;     /* decoy_tables.c */
