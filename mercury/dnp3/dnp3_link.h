/* SPDX-License-Identifier: MIT
 * dnp3_link · la capa de enlace de DNP3 que comic no puede expresar.
 *
 * Una trama DNP3 (IEEE 1815-2012, 9.2.4) es una cabecera de 8 bytes con su
 * CRC-16 y, después, los datos de usuario en bloques de hasta 16 bytes, cada
 * uno seguido del suyo:
 *
 *   05 64 LEN CTRL DST DST SRC SRC CRC CRC | 16 bytes CRC CRC | ... | resto CRC CRC
 *
 * LEN cuenta CTRL, DST, SRC y los datos de usuario; los CRC no.
 *
 * El lenguaje `comic` no tiene cómo decir "estos dos bytes son el CRC de los
 * anteriores" ni cómo recorrer bloques cuyo número sale de una cuenta sobre
 * LEN. En vez de agrandar el lenguaje (docs/ROADMAP.md, principio 2), esa
 * parte, y SOLO esa, está escrita a mano acá, como lógica pura:
 *
 *   dnp3_frame_size   dónde termina la trama que está al frente de un flujo
 *   dnp3_deblock      comprueba cada CRC, los quita y arma el REGISTRO que
 *                     reconocen los contratos dnp3_request / dnp3_response
 *   dnp3_enblock      el camino inverso: de un registro a la trama del cable
 *
 * El registro es
 *
 *   objects_len | 05 64 LEN CTRL DST DST SRC SRC | datos de usuario
 *
 * `objects_len` es un byte que esta etapa antepone: cuántos bytes quedan
 * después de la parte fija de los datos de usuario (transporte, control de
 * aplicación y función; en una respuesta, además, los dos bytes de IIN). Hace
 * falta porque comic solo acepta como largo un campo ya leído. NO es de
 * confianza: el contrato lo cruza con LEN y con el tamaño real, así que si
 * esta etapa lo calculara mal el registro se rechaza.
 *
 * Qué garantiza `dnp3_deblock` cuando devuelve DNP3_LINK_OK: los dos primeros
 * bytes NO se miraron (la sincronía la exige el contrato), el tamaño de la
 * trama es exactamente el que corresponde a su LEN, y la cabecera y cada
 * bloque tienen el CRC-16/DNP correcto. Nada más: control, direcciones,
 * transporte y aplicación son del contrato generado.
 * Qué no hace: reensamblar varias tramas, ni llevar estado entre llamadas.
 *
 * Sin estado global, sin Microkit, sin libc: sirve igual en mercury_gate, en
 * mercury_shadow y en las pruebas de host (tests/host/dnp3_link_test.c).
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define DNP3_LINK_HEADER 8u     /* 05 64 LEN CTRL DST SRC, sin su CRC */
#define DNP3_LINK_LEN_MIN 5u    /* LEN de una trama sin datos de usuario */
#define DNP3_BLOCK 16u          /* bytes de datos por bloque */
#define DNP3_CRC 2u
#define DNP3_USER_MAX 250u      /* LEN = 255 */
#define DNP3_FRAME_MAX 292u     /* 10 + 250 + 16 bloques * 2 */
#define DNP3_RECORD_MAX 259u    /* 1 + 8 + 250 */

/* Lo que ocupa, en los datos de usuario, la parte fija que precede a los objetos. */
#define DNP3_REQUEST_FIXED 3u   /* transporte, control de aplicación, función */
#define DNP3_RESPONSE_FIXED 5u  /* lo mismo y los dos bytes de IIN */

/* Control de las dos tramas sin datos de usuario que reconocen los contratos (v0.8). */
#define DNP3_CTRL_REQUEST_LINK_STATUS 0xC9u     /* del maestro: ¿vive el enlace? */
#define DNP3_CTRL_LINK_STATUS 0x0Bu             /* de la estación: vive */

/* Posiciones dentro del registro. Solo para quien ARMA uno (señuelos, pruebas):
 * quien lee un registro aceptado usa la cinta del reconocedor. */
enum {
    DNP3_REC_OBJECTS_LEN = 0,
    DNP3_REC_SYNC = 1,
    DNP3_REC_LEN = 3,
    DNP3_REC_CTRL = 4,
    DNP3_REC_DST = 5,
    DNP3_REC_SRC = 7,
    DNP3_REC_TRANSPORT = 9,
    DNP3_REC_APP_CTRL = 10,
    DNP3_REC_FUNCTION = 11,
    DNP3_REC_REQUEST_OBJECTS = 12,
    DNP3_REC_IIN1 = 12,
    DNP3_REC_IIN2 = 13,
    DNP3_REC_RESPONSE_OBJECTS = 14,
};

typedef enum {
    DNP3_LINK_OK = 0,
    DNP3_LINK_E_SIZE = 1,        /* la trama no mide lo que dice su LEN, o LEN < 5 */
    DNP3_LINK_E_HEADER_CRC = 2,  /* el CRC de la cabecera no coincide */
    DNP3_LINK_E_BLOCK_CRC = 3,   /* el CRC de un bloque de datos no coincide */
    DNP3_LINK_E_CAP = 4,         /* el registro no entra en el buffer del llamador */
} dnp3_link_status_t;

/* CRC-16/DNP de `len` bytes (IEEE 1815, anexo E): polinomio 0x3D65, reflejado,
 * valor inicial 0, complementado al final. En la trama va el byte bajo primero. */
uint16_t dnp3_crc16(const uint8_t *data, size_t len);

/* Bytes que ocupa en el cable una trama con `user_len` bytes de datos de usuario. */
uint32_t dnp3_wire_size(uint32_t user_len);

/* Delimitación. Devuelve la longitud de la trama completa que está al frente
 * de `b`, 0 si todavía falta, o -1 si lo que hay no puede ser el principio de
 * una trama (LEN menor que 5). Usa un campo sin validar: solo corta. */
int dnp3_frame_size(const uint8_t *b, uint32_t n);

/* Comprueba los CRC de `frame` (una trama ya delimitada) y arma el registro.
 * `fixed` es DNP3_REQUEST_FIXED o DNP3_RESPONSE_FIXED. Si falla, *err_at es el
 * offset EN LA TRAMA del CRC que no coincide (o del LEN). */
dnp3_link_status_t dnp3_deblock(const uint8_t *frame, uint32_t len, uint32_t fixed, uint8_t *record, uint32_t cap,
                                uint32_t *record_len, uint32_t *err_at);

/* De un registro a la trama del cable, con sus CRC. Devuelve su longitud, o 0
 * si el registro es más corto que una cabecera, más largo que el máximo o la
 * trama no entra en `cap`. No valida el contenido: eso es del contrato. */
uint32_t dnp3_enblock(const uint8_t *record, uint32_t record_len, uint8_t *frame, uint32_t cap);
