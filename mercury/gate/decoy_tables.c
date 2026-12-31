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
 *
 * El slot 2 habla DNP3 y su tabla es de otro tipo (dnp3_decoy.h): banderas de
 * entradas binarias, valores de entradas analógicas y qué bits de IIN2
 * contestar a un pedido rechazado. Sus offsets son los del REGISTRO DNP3
 * (mercury/dnp3/dnp3_link.h).
 *
 * El slot 3 habla RESP y la suya (resp_decoy.h) son claves con su valor, y qué
 * error contestar según por qué se rechazó un pedido.
 */
#include "decoy.h"
#include "dnp3_app.h"
#include "dnp3_decoy.h"
#include "dnp3_link.h"
#include "modbus_tcp_request.h"
#include "proto.h"
#include "resp_decoy.h"
#include "resp_wire.h"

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

/* slot 4: aparenta el nivel de un tanque en una terminal vieja. */
static const decoy_range_t slot4_ranges[] = {
    { DECOY_HOLDING,  0,   16, 640, 0 },        /* nivel y consignas, quietos */
    { DECOY_INPUT,    0,   16, 1012, 1 },
};
/* El slot 4 es un señuelo (layout.h): su tabla dice además cómo es el equipo. Una terminal de
 * nivel no tiene bobinas ni escrituras múltiples (lee registros y escribe de a uno) y su mapa es
 * fijo: lo que no implementa lo contesta con la excepción 01 y lo que no tiene, con la 02, como
 * manda la norma. Es un equipo de ejemplo: no se copió de uno real. */
const decoy_table_t decoy_table_slot4 = {
    .name = "tanque", .ranges = slot4_ranges, .nranges = COUNT(slot4_ranges), .fill = 0,
    .rejects = common_rejects, .nrejects = COUNT(common_rejects), .default_exception = EXC_DEVICE_FAILURE,
    .functions = (1u << 3) | (1u << 4) | (1u << 6), .strict_map = 1,
};

/* slot 2 (DNP3): aparenta la celda de un alimentador de una subestación. */
static const uint8_t slot2_binaries[] = {       /* 0x81: en línea y cerrado; 0x01: en línea y abierto */
    0x81, 0x01, 0x81, 0x81, 0x01, 0x01,
};
static const uint16_t slot2_analogs[] = {       /* tres tensiones, tres corrientes, una frecuencia */
    13200, 13180, 13215, 412, 398, 405, 5000,
};
/* Lo que contesta una estación cuidadosa (DNP Users Group AN2013-004b, 2.4.2): función que
 * no conoce, IIN2.0; función que pide objetos y no los trae, o que los trae sin llevarlos,
 * IIN2.2. Lo que el contrato rechaza antes de la función no tiene fila: ahí se calla. */
static const dnp3_decoy_reject_t slot2_rejects[] = {
    { COMIC_E_ENUM,  DNP3_REC_FUNCTION, DNP3_IIN2_NO_FUNC_CODE_SUPPORT },
    { COMIC_E_WHERE, DNP3_REC_FUNCTION, DNP3_IIN2_PARAMETER_ERROR },
};
const dnp3_decoy_table_t dnp3_decoy_table_slot2 = {
    .name = "subestacion", .iin1 = 0x00,
    .binaries = slot2_binaries, .nbinaries = COUNT(slot2_binaries),
    .analogs = slot2_analogs, .nanalogs = COUNT(slot2_analogs),
    .restart_delay_ms = 30000,
    .rejects = slot2_rejects, .nrejects = COUNT(slot2_rejects),
};

/* slot 3 (RESP): aparenta el caché de sesiones de una aplicación web. */
static const resp_decoy_pair_t slot3_pairs[] = {
    { "app:version", "4.18.2" }, { "app:env", "production" }, { "config:maintenance", "0" },
    { "session:count", "1287" }, { "queue:mail:pending", "3" },
};
static const resp_decoy_error_t slot3_errors[] = {
    { COMIC_E_ENUM, "ERR unknown command" },
    { COMIC_E_WHERE, "ERR wrong number of arguments" },
    { COMIC_E_TOOLONG, "ERR Protocol error: invalid bulk length" },
    { PROTO_E_STAGE + RESP_WIRE_E_FORM, "ERR Protocol error: invalid bulk length" },
    { PROTO_E_STAGE + RESP_WIRE_E_ELEMENT, "ERR Protocol error: expected '$'" },
    { PROTO_E_STAGE + RESP_WIRE_E_LENGTH, "ERR Protocol error: invalid bulk length" },
};
const resp_decoy_table_t resp_decoy_table_slot3 = {
    .name = "cache-web",
    .pairs = slot3_pairs, .npairs = COUNT(slot3_pairs),
    .errors = slot3_errors, .nerrors = COUNT(slot3_errors),
};
