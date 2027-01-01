/* SPDX-License-Identifier: MIT
 * resp_wire · la parte de RESP (el protocolo de Redis) que comic no puede expresar.
 *
 * Un pedido RESP es un arreglo de cadenas, con los largos en decimal y cada
 * parte terminada en CR LF:
 *
 *   *3\r\n $3\r\nSET\r\n $5\r\nclave\r\n $5\r\nvalor\r\n
 *
 * comic reconoce formatos binarios: no sabe leer un número en ASCII ni comparar
 * el nombre de un comando sin distinguir mayúsculas. Como con los CRC de DNP3
 * (mercury/dnp3/dnp3_link.h), esa parte, y SOLO esa, está escrita a mano acá,
 * como lógica pura:
 *
 *   resp_frame_size       dónde termina el mensaje que está al frente de un flujo
 *   resp_request_record   de un pedido al REGISTRO que reconoce resp_request.comic
 *   resp_reply_record     de una respuesta al que reconoce resp_reply.comic
 *
 * Los registros son
 *
 *   pedido      argc | op | largo, bytes | largo, bytes | ...    (los argumentos, sin el comando)
 *   respuesta   clase | según la clase: largo y bytes, o signo y magnitud, o nada
 *
 * `op` es el número que le da al comando la tabla de este archivo, o 0 si no
 * está. No decide nada: que un comando se admita, con cuántos argumentos y de
 * qué largo, lo dice el contrato.
 *
 * Qué garantiza un registro: que cada parte del mensaje tenía la forma exacta de
 * RESP2, con los números en su única escritura (sin signo, sin ceros a la
 * izquierda), que los largos son los reales y que no sobra ningún byte. Un
 * mensaje bien formado tiene un solo registro, y de un registro se puede
 * rehacer el mensaje salvo por las mayúsculas del comando.
 *
 * Delimitar es más permisivo que reconocer, a propósito: corta también arreglos
 * con elementos que no son cadenas, para que el rechazo quede registrado y
 * Shadow Twin pueda preguntar qué haría el legado con ellos. Lo que no se puede
 * delimitar (comandos en línea, arreglos anidados, largos negativos en un
 * pedido) corta la conexión.
 *
 * Sin estado global, sin Microkit, sin libc.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define RESP_MSG_MAX 292u       /* lo que entra en una cápsula (PROTO_MSG_MAX) */
#define RESP_ARGS_MAX 8u        /* elementos de un arreglo que se delimita; el contrato admite menos */
#define RESP_RECORD_MAX 292u    /* un registro nunca es más largo que su mensaje */

/* Los comandos que la etapa sabe nombrar. El número va en el registro. */
enum {
    RESP_OP_UNKNOWN = 0,
    RESP_OP_PING = 1, RESP_OP_GET = 2, RESP_OP_EXISTS = 3, RESP_OP_STRLEN = 4,
    RESP_OP_SET = 16, RESP_OP_DEL = 17, RESP_OP_INCR = 18,
};
/* Clases de respuesta. */
enum { RESP_TEXT = 1, RESP_ERROR = 2, RESP_INTEGER = 3, RESP_VALUE = 4, RESP_NIL = 5 };

/* Posiciones en el registro de un pedido. */
enum { RESP_REC_ARGC = 0, RESP_REC_OP = 1, RESP_REC_ARGS = 2 };

typedef enum {
    RESP_WIRE_OK = 0,
    RESP_WIRE_E_FORM = 1,       /* no tiene la forma de RESP2, o un número no está en su única escritura */
    RESP_WIRE_E_ELEMENT = 2,    /* un elemento del pedido no es una cadena con largo */
    RESP_WIRE_E_LENGTH = 3,     /* una parte no entra en el registro */
} resp_wire_status_t;

/* Longitud del mensaje completo al frente de `b`, 0 si falta, -1 si no se puede delimitar.
 * Vale para pedidos (empiezan con '*') y para respuestas. */
int resp_frame_size(const uint8_t *b, uint32_t n);

/* `msg` es un mensaje ya delimitado. Si falla, *err_at es el offset en el mensaje. */
resp_wire_status_t resp_request_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                       uint32_t *record_len, uint32_t *err_at);
resp_wire_status_t resp_reply_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                     uint32_t *record_len, uint32_t *err_at);

/* El nombre de un comando, en minúsculas y terminado en NUL, o "?" si no está en la tabla. */
const char *resp_command_name(uint8_t op);
