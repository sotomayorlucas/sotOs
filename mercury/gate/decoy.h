/* SPDX-License-Identifier: MIT
 * decoy · señuelos del perfil deception, como datos.
 *
 * En deception el gate no revela que un pedido quedó fuera de política:
 * contesta él, sin que nada llegue al slot. Este módulo arma esas respuestas a
 * partir de una tabla por slot. No tiene estado: la respuesta es una función
 * de la tabla y del pedido, así que dos lecturas de la misma dirección dan
 * siempre lo mismo.
 *
 * Dos clases de pedido fuera de política:
 *  - Bien formado pero no permitido por la atenuación del slot. Sus campos
 *    salen de la cinta del reconocedor (decoy_request_t). Una lectura se
 *    contesta con valores de la tabla; una escritura, con el eco que daría un
 *    dispositivo que la hizo.
 *  - Rechazado por el contrato. No hay campos en los que confiar: se contesta
 *    una excepción Modbus cuyo código elige la tabla según dónde y por qué
 *    rechazó el contrato.
 *
 * Desde v1.2 una tabla puede decir además cómo es el equipo que aparenta: qué
 * funciones implementa y si su mapa de direcciones es fijo. Con eso un pedido
 * bien formado puede recibir la excepción que daría ese equipo, y no un eco. Las
 * tablas de los slots de producción no lo usan.
 *
 * Qué garantiza: toda respuesta de decoy_answer es un mensaje Modbus/TCP
 * completo que repite el transaction id, la unidad y la función del pedido,
 * con las longitudes que corresponden a lo pedido. El gate, además, la pasa
 * por su contrato de salida antes de mandarla.
 * Qué no: coherencia entre pedidos. Quien escribe un registro y lo vuelve a
 * leer ve el valor de la tabla, no el que escribió: recordarlo sería estado de
 * sesión, que no se escribe a mano en el gate (OPEN_PROBLEMS P-13).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef enum { DECOY_COILS = 1, DECOY_DISCRETE = 2, DECOY_HOLDING = 3, DECOY_INPUT = 4 } decoy_space_t;

/* Un tramo de direcciones con contenido. Registros: valor(a) = base + (a - first) * step.
 * Bits: el bit (a - first) mod 16 de `base`. */
typedef struct decoy_range {
    uint8_t space;          /* decoy_space_t: coincide con el código de función de lectura */
    uint16_t first;
    uint16_t count;
    uint16_t base;
    uint16_t step;
} decoy_range_t;

#define DECOY_ANY_OFFSET 0xffffffffu

/* Qué excepción contestar a un pedido que el contrato rechazó con `status` en `err_at`. */
typedef struct decoy_reject {
    uint16_t status;        /* COMIC_E_* */
    uint32_t err_at;        /* offset del rechazo, o DECOY_ANY_OFFSET */
    uint8_t exception;      /* código de excepción Modbus */
} decoy_reject_t;

typedef struct decoy_table {
    const char *name;                   /* como la ve el operador en `mercury status` */
    const decoy_range_t *ranges;
    unsigned nranges;
    uint16_t fill;                      /* valor de un registro fuera de todo tramo (los bits, 0) */
    const decoy_reject_t *rejects;
    unsigned nrejects;
    uint8_t default_exception;          /* si ninguna fila de `rejects` coincide */
    /* Fidelidad al equipo que se aparenta (v1.2). En cero, que es como están las tablas de los
     * slots de producción, no cambian nada: toda función se contesta y todo registro existe. */
    uint32_t functions;                 /* las que ese equipo implementa, un bit por código; 0 = todas */
    uint8_t strict_map;                 /* leer fuera de todo tramo es la excepción 02, no `fill` */
} decoy_table_t;

/* Los campos de un pedido bien formado, tomados de la cinta del reconocedor. */
typedef struct decoy_request {
    uint16_t tid;
    uint8_t unit;
    uint8_t fc;
    uint16_t addr;
    uint16_t quantity_or_value;         /* cantidad (01-04, 15, 16) o valor (05, 06) */
} decoy_request_t;

#define DECOY_ADU_MAX 260u

/* Arma en `out` la respuesta señuelo a `q`. Devuelve su longitud, o 0 si la
 * función o la cantidad no son de las que este módulo sabe contestar. */
size_t decoy_answer(const decoy_table_t *t, const decoy_request_t *q, uint8_t *out, size_t cap);

/* Si el equipo que la tabla aparenta contestaría ese pedido bien formado con una excepción,
 * cuál: 01 si no implementa la función, 02 si no tiene esas direcciones. 0 si lo atendería. */
uint8_t decoy_device_exception(const decoy_table_t *t, const decoy_request_t *q);

/* El código de excepción para un pedido rechazado por el contrato. */
uint8_t decoy_exception_for(const decoy_table_t *t, uint16_t status, uint32_t err_at);

/* Las tablas de cada slot (decoy_tables.c). */
extern const decoy_table_t decoy_table_slot0, decoy_table_slot1, decoy_table_slot4;
