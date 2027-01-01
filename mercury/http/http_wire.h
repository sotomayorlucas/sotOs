/* SPDX-License-Identifier: MIT
 * http_wire · la parte de HTTP/1.1 que comic no puede expresar.
 *
 * Un pedido HTTP es texto: una línea inicial, cabeceras `Nombre: valor`, una
 * línea vacía y, si la cabecera Content-Length lo dice, un cuerpo:
 *
 *   POST /api/v1/notes HTTP/1.1\r\n
 *   Host: planta\r\n
 *   Content-Length: 4\r\n
 *   \r\n
 *   hola
 *
 * comic reconoce formatos binarios: no sabe partir líneas ni leer un número en
 * ASCII. Como con los CRC de DNP3 (mercury/dnp3/dnp3_link.h) y los largos de
 * RESP (mercury/resp/resp_wire.h), esa parte, y SOLO esa, está escrita a mano
 * acá, como lógica pura:
 *
 *   http_frame_size        dónde termina el mensaje que está al frente de un flujo
 *   http_request_record    de un pedido al REGISTRO que reconoce http_request.comic
 *   http_response_record   de una respuesta al que reconoce http_response.comic
 *
 * Los registros son
 *
 *   pedido      método | largo, destino | cabeceras | largo, cuerpo
 *   respuesta   código (2 bytes) | cabeceras | trae largo | largo, cuerpo
 *
 * `método` es el número que le da la tabla de este archivo, o 0 si no está. No
 * decide nada: qué métodos se admiten, con qué destino y con qué cuerpo, lo dice
 * el contrato. `cabeceras` es cuántas hay.
 *
 * QUÉ SUBCONJUNTO ES. Más estricto que cualquier servidor, a propósito: donde
 * dos programas podrían leer distinto un mismo mensaje, el mensaje no pasa. Eso
 * es lo que le cierra la puerta al contrabando de pedidos (request smuggling),
 * que consiste en que la frontera y el servidor de atrás no coincidan en dónde
 * termina un pedido.
 *
 *   - Un mensaje entero (línea inicial, cabeceras y cuerpo) mide a lo sumo
 *     HTTP_MSG_MAX bytes, que es lo que entra en una cápsula. Es el límite duro
 *     de este protocolo en la frontera: lo que no entra, no pasa.
 *   - Toda línea termina en CR LF. Un CR o un LF sueltos no son fin de línea.
 *   - La línea inicial de un pedido es `MÉTODO SP destino SP HTTP/1.1`, con un
 *     solo espacio entre partes. El destino está en forma de origen: empieza
 *     con '/' y no tiene espacios, controles ni bytes fuera de ASCII.
 *   - Una cabecera es `Nombre: valor`. El nombre es un token, pegado a los dos
 *     puntos. El valor no tiene controles. No hay líneas plegadas (una que
 *     empieza con espacio o tabulador).
 *   - Host va una vez, y no vacía.
 *   - Cualquier Transfer-Encoding se rechaza: no hay cuerpos por partes. Con
 *     Content-Length además, se rechaza con su propio motivo.
 *   - Content-Length va a lo sumo una vez y es un número en su única escritura
 *     (sin signo, sin espacios adentro, sin ceros a la izquierda). El cuerpo mide
 *     exactamente eso; sin Content-Length no hay cuerpo.
 *   - Una respuesta es `HTTP/1.1 DDD razón` y las mismas cabeceras. Puede no
 *     traer Content-Length, y entonces no trae cuerpo: el registro dice si lo
 *     trae. Cuándo corresponde que no lo traiga (solo al contestar un HEAD) no
 *     se puede decidir mirando la respuesta sola: lo decide la máquina de
 *     sesión de mercury/gate/proto_http.c.
 *
 * Qué garantiza un registro: que el mensaje tenía exactamente esa forma, que el
 * largo del cuerpo es el real y que no sobra ningún byte. Qué no: las cabeceras
 * que no son Host, Content-Length ni Transfer-Encoding no están en el registro.
 * Se comprobó su forma y se contaron, y nada más: el contrato no las ve.
 *
 * Delimitar es más permisivo que reconocer, a propósito: corta también mensajes
 * que después se rechazan, para que el rechazo quede registrado y Shadow Twin
 * pueda preguntar qué haría el legado con ellos. Lo que no se puede delimitar
 * (cabeceras que no terminan dentro del límite, o un mensaje más largo que el
 * límite) corta la conexión.
 *
 * Sin estado global, sin Microkit, sin libc.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define HTTP_MSG_MAX 292u       /* lo que entra en una cápsula (PROTO_MSG_MAX) */
#define HTTP_NAME_MAX 32u       /* el nombre de una cabecera */
#define HTTP_VALUE_MAX 128u     /* su valor, sin los espacios de los bordes */
#define HTTP_RECORD_MAX 300u    /* un registro nunca mide más: 4 fijos, y destino y cuerpo salen del mensaje */

/* Los métodos que la etapa sabe nombrar. El número va en el registro. */
enum {
    HTTP_OP_UNKNOWN = 0,
    HTTP_OP_GET = 1, HTTP_OP_HEAD = 2,
    HTTP_OP_POST = 16, HTTP_OP_PUT = 17, HTTP_OP_DELETE = 18, HTTP_OP_PATCH = 19,
};

/* Posiciones en el registro de un pedido y en el de una respuesta. */
enum { HTTP_REC_METHOD = 0, HTTP_REC_TARGET_LEN = 1, HTTP_REC_TARGET = 2 };
enum {
    HTTP_REC_CODE = 0, HTTP_REC_HEADERS = 2, HTTP_REC_SIZED = 3, HTTP_REC_BODY_LEN = 4, HTTP_REC_BODY = 5,
};

/* Por qué se rechazó un mensaje. El offset que lo acompaña es el del byte, o el del comienzo de
 * la línea, donde está lo que no corresponde. */
typedef enum {
    HTTP_WIRE_OK = 0,
    HTTP_WIRE_E_SIZE = 1,       /* el mensaje no entra en HTTP_MSG_MAX */
    HTTP_WIRE_E_END = 2,        /* las cabeceras no terminan en una línea vacía */
    HTTP_WIRE_E_LINE = 3,       /* la línea inicial de un pedido no es `MÉTODO SP destino SP versión` */
    HTTP_WIRE_E_TARGET = 4,     /* el destino no empieza con '/', o tiene un byte que no va */
    HTTP_WIRE_E_VERSION = 5,    /* la versión no es exactamente HTTP/1.1 */
    HTTP_WIRE_E_STATUS = 6,     /* la línea inicial de una respuesta no es `HTTP/1.1 DDD razón` */
    HTTP_WIRE_E_FOLD = 7,       /* una línea plegada: empieza con espacio o tabulador */
    HTTP_WIRE_E_HEADER = 8,     /* una cabecera sin dos puntos, con nombre que no es token o con un control */
    HTTP_WIRE_E_LIMIT = 9,      /* un nombre o un valor más largos que su límite */
    HTTP_WIRE_E_HOST = 10,      /* falta Host, está repetida o está vacía */
    HTTP_WIRE_E_TRANSFER = 11,  /* hay Transfer-Encoding */
    HTTP_WIRE_E_TE_AND_CL = 12, /* Transfer-Encoding y Content-Length: dos maneras de decir dónde termina */
    HTTP_WIRE_E_LENGTH = 13,    /* Content-Length repetido, o no es un número en su única escritura */
    HTTP_WIRE_E_BODY = 14,      /* el cuerpo no mide lo que dice Content-Length, o lo hay sin esa cabecera */
} http_wire_status_t;

/* Lo que la etapa vio en un pedido aceptado, con el destino y el cuerpo dentro del mensaje. */
typedef struct http_request_view {
    uint8_t method;             /* HTTP_OP_*: 0 si el método no está en la tabla */
    const uint8_t *target;
    uint32_t target_len;
    uint32_t headers;           /* cuántas cabeceras trae */
    uint32_t body_at, body_len; /* dónde empieza el cuerpo en el mensaje, y cuánto mide */
} http_request_view_t;

/* Longitud del mensaje completo al frente de `b`, 0 si falta, -1 si no se puede delimitar.
 * Vale para pedidos y para respuestas. Usa Content-Length sin validarlo: solo corta. */
int http_frame_size(const uint8_t *b, uint32_t n);

/* `msg` es un mensaje ya delimitado. Si falla, *err_at es el offset en el mensaje. */
http_wire_status_t http_request_view(const uint8_t *msg, uint32_t len, http_request_view_t *view,
                                     uint32_t *err_at);
http_wire_status_t http_request_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                       uint32_t *record_len, uint32_t *err_at);
http_wire_status_t http_response_record(const uint8_t *msg, uint32_t len, uint8_t *record, uint32_t cap,
                                        uint32_t *record_len, uint32_t *err_at);

/* El método de un mensaje SIN validar: lo que dice su primera palabra, o 0. Solo para la bitácora. */
uint8_t http_peek_method(const uint8_t *msg, uint32_t len);
/* Si el método solo lee (GET, HEAD) o si escribe (POST, PUT, DELETE, PATCH). Para la atenuación. */
bool http_method_reads(uint8_t method);
/* El nombre de un método, terminado en NUL, o "?" si no está en la tabla. */
const char *http_method_name(uint8_t method);
/* El motivo de un rechazo, en una frase. */
const char *http_wire_reason(http_wire_status_t status);
