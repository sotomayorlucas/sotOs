/* SPDX-License-Identifier: MIT
 * Las tablas de señuelos de cada slot. Son datos: cambiar lo que "ve" quien
 * sondea un slot en deception es editar este archivo, no el gate.
 *
 * Cada slot tiene la suya y no se parecen: quien compara lo que contestan los
 * dos puertos no encuentra el mismo dispositivo dos veces. Los valores son
 * inventados; lo que importa es que sean estables y tengan forma de proceso
 * (una rampa, un par de consignas, unos estados).
 *
 * Los offsets de `rejects` son los del pedido Modbus/TCP: 2 el identificador de
 * protocolo, 4 la longitud, 7 la función, 10 la cantidad o el valor. Los
 * códigos de estado son los de comic (build/gen/modbus_tcp_request.h).
 */
#include "decoy.h"
#include "modbus_tcp_request.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* Excepciones Modbus (Application Protocol V1.1b3, sección 7). */
enum { EXC_ILLEGAL_FUNCTION = 1, EXC_ILLEGAL_DATA_ADDRESS = 2, EXC_ILLEGAL_DATA_VALUE = 3, EXC_DEVICE_FAILURE = 4 };

/* Lo que contestaría un dispositivo común: función que no conoce, 01; cantidad
 * o valor fuera de rango, 03. Para todo lo demás vale la excepción por defecto
 * de la tabla. */
static const decoy_reject_t common_rejects[] = {
    { COMIC_E_ENUM,  7,  EXC_ILLEGAL_FUNCTION },
    { COMIC_E_WHERE, 10, EXC_ILLEGAL_DATA_VALUE },
    { COMIC_E_ARITH, 10, EXC_ILLEGAL_DATA_ADDRESS },
};

/* slot 0: aparenta un controlador de bombeo. */
static const decoy_range_t slot0_ranges[] = {
    { DECOY_HOLDING,  0,   16, 1500, 25 },      /* consignas: 1500, 1525, ... */
    { DECOY_HOLDING,  100, 8,  0x0064, 0 },     /* ocho registros iguales a 100 */
    { DECOY_INPUT,    0,   32, 2048, 3 },       /* medidas: una rampa lenta */
    { DECOY_COILS,    0,   16, 0xA5C3, 0 },     /* marchas y paradas */
    { DECOY_DISCRETE, 0,   16, 0x0F0F, 0 },
};
const decoy_table_t decoy_table_slot0 = {
    .name = "bombeo", .ranges = slot0_ranges, .nranges = COUNT(slot0_ranges), .fill = 0,
    .rejects = common_rejects, .nrejects = COUNT(common_rejects), .default_exception = EXC_DEVICE_FAILURE,
};

/* slot 1: aparenta un medidor de energía. */
static const decoy_range_t slot1_ranges[] = {
    { DECOY_HOLDING,  0,   8,  2300, 1 },       /* tensiones */
    { DECOY_HOLDING,  200, 4,  50, 0 },         /* frecuencia */
    { DECOY_INPUT,    0,   64, 10, 7 },
    { DECOY_COILS,    0,   8,  0x0001, 0 },
};
const decoy_table_t decoy_table_slot1 = {
    .name = "medidor", .ranges = slot1_ranges, .nranges = COUNT(slot1_ranges), .fill = 0xFFFF,
    .rejects = common_rejects, .nrejects = COUNT(common_rejects), .default_exception = EXC_DEVICE_FAILURE,
};
