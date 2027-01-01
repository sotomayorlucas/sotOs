/* SPDX-License-Identifier: MIT
 * resp_decoy · lo que mercury_gate contesta en RESP cuando contesta él.
 *
 * Como decoy.h para Modbus y dnp3_decoy.h para DNP3: funciones puras de una
 * tabla por slot y del pedido. Arman la respuesta tal como va por el cable.
 *
 *  - resp_refusal: la negativa del perfil hardening a un comando que la
 *    atenuación no deja pasar. Es el error de un servidor con ese permiso
 *    quitado (NOPERM), con el nombre del comando.
 *  - resp_decoy_answer: el señuelo, en deception, a ese mismo comando: las
 *    claves de la tabla existen, las demás no, y toda escritura "se hizo".
 *  - resp_decoy_reject: el error que contestar a un pedido que el contrato
 *    rechazó, según por qué.
 *
 * Qué garantiza: cada señuelo es de la clase que corresponde al comando. El
 * gate, además, lo pasa por el contrato de salida antes de mandarlo.
 * Qué no: coherencia entre pedidos. Quien escribe una clave y la relee ve lo
 * que dice la tabla: es una tabla, no una sesión.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct resp_decoy_pair {
    const char *key, *value;
} resp_decoy_pair_t;

/* A un pedido rechazado con `status` (COMIC_E_*, o PROTO_E_STAGE y su código), este error. */
typedef struct resp_decoy_error {
    uint16_t status;
    const char *text;
} resp_decoy_error_t;

typedef struct resp_decoy_table {
    const char *name;               /* como la ve el operador en `mercury status` */
    const resp_decoy_pair_t *pairs;
    unsigned npairs;
    const resp_decoy_error_t *errors;
    unsigned nerrors;
} resp_decoy_table_t;

/* Un comando aceptado por el contrato: su número (mercury/resp/resp_wire.h) y su clave. */
typedef struct resp_decoy_request {
    uint8_t op;
    const uint8_t *key;             /* NULL si no lleva */
    uint8_t key_len;
} resp_decoy_request_t;

/* Devuelven los bytes escritos en `out`, o 0 si no entra o no hay nada que contestar. */
size_t resp_refusal(const resp_decoy_request_t *q, uint8_t *out, size_t cap);
size_t resp_decoy_answer(const resp_decoy_table_t *t, const resp_decoy_request_t *q, uint8_t *out, size_t cap);
size_t resp_decoy_reject(const resp_decoy_table_t *t, uint16_t status, uint8_t *out, size_t cap);

extern const resp_decoy_table_t resp_decoy_table_slot3;     /* decoy_tables.c */
