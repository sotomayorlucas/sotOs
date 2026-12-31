/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para mercury/resp/resp_wire.c (los largos en decimal y los fines de línea
 * de RESP, escritos a mano). Es un lector de texto que recibe bytes del atacante: lo que más
 * importa es que no lea ni escriba afuera con ninguna entrada.
 *
 *   HARNESS_FRAME     resp_frame_size
 *   HARNESS_REQUEST   resp_request_record, y que coincide con la delimitación
 *   HARNESS_REPLY     resp_reply_record
 *
 * Qué se comprueba, para TODO contenido de hasta LEN bytes (run.py recorre los largos):
 *   W1  ningún acceso fuera del mensaje ni del registro, que miden lo justo, y ninguna cuenta
 *       desborda.
 *   W2  la delimitación devuelve -1, 0 o un tamaño que no pasa de lo que hay.
 *   W3  si se arma un registro, entra donde dice que entra; si no, no informa largo.
 *   W4  un pedido con registro es un mensaje que la delimitación corta entero: las dos lecturas
 *       del mismo formato no se contradicen.
 *
 * Cota: mensajes de hasta 20 bytes. Alcanza para un arreglo de dos elementos con sus largos y
 * sus fines de línea, no para los más largos que admite el contrato (292): eso lo cubre, como
 * prueba y no como verificación, tests/host/resp_wire_test.c.
 */
#include <stdlib.h>
#include "resp_wire.h"

uint32_t nondet_u32(void);

int main(void)
{
    uint8_t msg[LEN];           /* sin inicializar: cualquier contenido */
    int size = resp_frame_size(msg, LEN);
    __CPROVER_assert(size == -1 || size == 0 || (size > 0 && size <= (int)LEN), "W2 la delimitacion no pasa de lo que hay");
#if defined(HARNESS_REQUEST) || defined(HARNESS_REPLY)
    uint32_t cap = nondet_u32(), record_len = nondet_u32(), err_at = nondet_u32();
    __CPROVER_assume(cap <= LEN + 10);
    uint8_t *record = malloc(cap);
    __CPROVER_assume(record != NULL);
#if defined(HARNESS_REQUEST)
    resp_wire_status_t st = resp_request_record(msg, LEN, record, cap, &record_len, &err_at);
    __CPROVER_assert(st != RESP_WIRE_OK || size == (int)LEN, "W4 lo que tiene registro es un mensaje entero");
    __CPROVER_assert(st != RESP_WIRE_OK || record_len >= RESP_REC_ARGS, "W3 un pedido trae cantidad y comando");
#else
    resp_wire_status_t st = resp_reply_record(msg, LEN, record, cap, &record_len, &err_at);
    __CPROVER_assert(st != RESP_WIRE_OK || msg[0] == '*' || size == (int)LEN, "W4 lo que tiene registro es un mensaje entero");
    __CPROVER_assert(st != RESP_WIRE_OK || msg[0] != '*', "W3 un arreglo no es una respuesta");
#endif
    __CPROVER_assert(st == RESP_WIRE_OK ? record_len >= 1 && record_len <= cap : record_len == 0,
                     "W3 el registro entra en su buffer, y un rechazo no informa largo");
    __CPROVER_assert(err_at <= LEN, "W3 el lugar del error esta en el mensaje");
#endif
    return 0;
}
