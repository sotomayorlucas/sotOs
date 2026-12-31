/* SPDX-License-Identifier: MIT
 * dnp3_app · qué es cada código de función de aplicación de DNP3, como datos.
 *
 * Una tabla y una búsqueda. La usan mercury_gate (para atenuar y para saber si
 * un pedido va a tener respuesta) y mercury_shadow (para no tomar por rechazo
 * el silencio del legado ante un pedido que no lleva respuesta). No decide si
 * un mensaje es válido: eso es del contrato.
 *
 * Clases (sot/ctl.h habla de "lectura" y "escritura" porque nació con Modbus):
 *   lectura   READ y CONFIRM. Es todo lo que pasa con el slot en solo lectura.
 *   control   todo lo demás: escribir, seleccionar, operar, congelar,
 *             reiniciar, reasignar clases, sincronizar la hora. Un código que
 *             no figura en la tabla es control.
 *
 * Sin estado: para la atenuación, SELECT y OPERATE se juzgan cada uno por su
 * cuenta (los dos son control). Que un OPERATE corresponda a un SELECT previo lo
 * exige la máquina de sesión de cada conexión (mercury/gate/proto_dnp3.c).
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Códigos de función (IEEE 1815-2012, tabla 4-2) que nombra el código. */
enum {
    DNP3_FC_CONFIRM = 0,
    DNP3_FC_READ = 1,
    DNP3_FC_WRITE = 2,
    DNP3_FC_SELECT = 3,
    DNP3_FC_OPERATE = 4,
    DNP3_FC_DIRECT_OPERATE = 5,
    DNP3_FC_DIRECT_OPERATE_NR = 6,
    DNP3_FC_IMMED_FREEZE = 7,
    DNP3_FC_IMMED_FREEZE_NR = 8,
    DNP3_FC_FREEZE_CLEAR = 9,
    DNP3_FC_FREEZE_CLEAR_NR = 10,
    DNP3_FC_FREEZE_AT_TIME = 11,
    DNP3_FC_FREEZE_AT_TIME_NR = 12,
    DNP3_FC_COLD_RESTART = 13,
    DNP3_FC_WARM_RESTART = 14,
    DNP3_FC_ASSIGN_CLASS = 22,
    DNP3_FC_DELAY_MEASURE = 23,
    DNP3_FC_RECORD_CURRENT_TIME = 24,
    DNP3_FC_RESPONSE = 129,
};

/* Bits de IIN2 con que una estación dice que no hizo lo pedido (IEEE 1815, 4.2.2.5). */
#define DNP3_IIN2_NO_FUNC_CODE_SUPPORT 0x01u
#define DNP3_IIN2_OBJECT_UNKNOWN 0x02u
#define DNP3_IIN2_PARAMETER_ERROR 0x04u
#define DNP3_IIN2_REFUSAL (DNP3_IIN2_NO_FUNC_CODE_SUPPORT | DNP3_IIN2_OBJECT_UNKNOWN | DNP3_IIN2_PARAMETER_ERROR)

typedef struct dnp3_function {
    uint8_t code;
    bool reads;             /* clase lectura; si no, control */
    bool has_response;      /* la estación contesta (las variantes "sin respuesta" y CONFIRM, no) */
} dnp3_function_t;

/* La fila de `code`. Para un código que no está, la de un control con respuesta. */
dnp3_function_t dnp3_function(uint8_t code);
