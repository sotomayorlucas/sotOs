/* SPDX-License-Identifier: MIT
 * http_decoy · lo que mercury_gate contesta en HTTP cuando contesta él.
 *
 * Como decoy.h para Modbus, dnp3_decoy.h para DNP3 y resp_decoy.h para RESP:
 * funciones puras de una tabla por slot y del pedido. Arman la respuesta tal
 * como va por el cable.
 *
 *  - http_refusal: la negativa del perfil hardening a un pedido que la
 *    atenuación no deja pasar. A un método que escribe, lo que contesta un
 *    servidor que no lo admite: 405, con la lista de los que sí (GET y HEAD).
 *    A uno que lee (el slot está cerrado del todo), 403.
 *  - http_decoy_answer: el señuelo, en deception, a ese mismo pedido. La tabla
 *    dice qué páginas "existen" y qué contesta cada una; cualquier otro destino
 *    no existe (404). El destino se compara sin lo que sigue a un '?'.
 *  - http_decoy_reject: qué contestar a un pedido que el contrato rechazó,
 *    según por qué: un 400, o un 405 si el método no era de los admitidos.
 *  - http_decoy_too_large: qué contestar a bytes que no llegaron a ser un
 *    mensaje (no entran en el límite, o las cabeceras no terminan): un 431.
 *
 * Qué garantiza: toda respuesta es un mensaje HTTP/1.1 del subconjunto de
 * mercury/http/http_wire.h, entra en una cápsula, y la de un HEAD no lleva
 * cuerpo ni Content-Length. El gate, además, la pasa por el contrato de salida
 * antes de mandarla.
 * Qué no: coherencia entre pedidos. Quien manda credenciales a /login recibe
 * siempre el mismo rechazo, y no hay sesión ni cookies: es una tabla. Cerrar la
 * conexión es cosa del gate: la tabla dice en qué respuestas corresponde
 * (`closes`, las que llevan `Connection: close`) y el gate lo hace. Lo que el
 * atacante mandó queda registrado por el gate, no acá.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Una página: qué se contesta a un destino, según si el método lee o escribe. */
typedef struct http_decoy_page {
    const char *target;         /* el destino exacto, sin consulta: "/login" */
    uint8_t writes;             /* 0: para GET y HEAD; 1: para POST, PUT, DELETE y PATCH */
    uint16_t code;
    const char *reason;
    const char *extra;          /* una cabecera más, entera y sin fin de línea, o NULL */
    const char *type;           /* el Content-Type del cuerpo */
    const char *body;
} http_decoy_page_t;

/* A un pedido rechazado con `status` (COMIC_E_*, o PROTO_E_STAGE y su código), este código. */
typedef struct http_decoy_error {
    uint16_t status;
    uint16_t code;
    const char *reason;
    const char *extra;          /* una cabecera más, entera y sin fin de línea, o NULL */
    uint8_t closes;             /* 1: después de esta respuesta el gate cierra la conexión (v1.3) */
} http_decoy_error_t;

typedef struct http_decoy_table {
    const char *name;               /* como la ve el operador en `mercury status` */
    const char *server;             /* lo que dice la cabecera Server */
    const http_decoy_page_t *pages;
    unsigned npages;
    http_decoy_page_t missing;      /* lo que se contesta a un destino que no está en `pages` */
    const http_decoy_error_t *errors;
    unsigned nerrors;
    http_decoy_error_t other_error; /* a un rechazo que no está en `errors` */
    http_decoy_error_t too_large;   /* a bytes que no se pudieron delimitar: no entran en un mensaje */
} http_decoy_table_t;

/* Un pedido aceptado por el contrato: su método (mercury/http/http_wire.h) y su destino. */
typedef struct http_decoy_request {
    uint8_t method;
    const uint8_t *target;
    uint32_t target_len;
} http_decoy_request_t;

/* Devuelven los bytes escritos en `out`, o 0 si no entra. */
size_t http_refusal(const http_decoy_request_t *q, uint8_t *out, size_t cap);
size_t http_decoy_answer(const http_decoy_table_t *t, const http_decoy_request_t *q, uint8_t *out,
                         size_t cap);
/* `*closes` queda en true si después de esa respuesta corresponde cerrar la conexión. */
size_t http_decoy_reject(const http_decoy_table_t *t, uint16_t status, bool *closes, uint8_t *out, size_t cap);
size_t http_decoy_too_large(const http_decoy_table_t *t, uint8_t *out, size_t cap);

extern const http_decoy_table_t http_decoy_table_slot5;     /* http_decoy_tables.c */
