/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para mercury/dnp3/dnp3_link.c (la etapa de enlace escrita a mano).
 *
 * Qué se comprueba, para TODA entrada dentro de las cotas de abajo:
 *   D1  ninguna de las tres funciones lee ni escribe fuera de los buffers que recibe, ni
 *       desborda una cuenta (las opciones de CBMC de tests/cbmc/run.py). Los buffers son
 *       objetos del tamaño exacto que se declara: un byte de más es una falla.
 *   D2  dnp3_frame_size: devuelve -1, 0 o un tamaño entre 10 y DNP3_FRAME_MAX que no pasa de
 *       los bytes que hay.
 *   D3  dnp3_deblock: si acepta, el registro mide 1 + 8 + (LEN - 5) y lleva la cabecera de la
 *       trama; si rechaza, no informa largo.
 *   D4  dnp3_enblock: arma una trama que mide lo que dice dnp3_wire_size, o no arma ninguna.
 *   D5  ida y vuelta: de una trama que dnp3_deblock acepta, dnp3_enblock arma la misma trama,
 *       byte por byte (los CRC incluidos). Dice que las dos funciones son inversas, no que
 *       el CRC sea el de la norma: eso lo comprueba tests/host/dnp3_link_test.c con valores
 *       publicados.
 *
 * Cómo se reparte. Con el largo simbólico, el problema no entra en la memoria de una máquina
 * de escritorio. Se lo parte en casos que entre todos cubren todas las entradas:
 *   HARNESS_FRAME_SIZE   dnp3_frame_size, con cualquier largo y contenido
 *   HARNESS_REFUSE       dnp3_deblock y dnp3_enblock con un tamaño que no corresponde o que no
 *                        entra: tienen que negarse antes de tocar un bloque
 *   HARNESS_USER_LEN     los dos caminos completos con USER_LEN bytes de datos de usuario.
 *                        run.py lo corre para CADA valor de 0 a DNP3_USER_MAX
 * En el último los buffers de salida miden lo justo: `cap` solo se compara, así que uno más
 * grande recorre las mismas instrucciones con más lugar.
 *
 * Es verificación acotada del fuente C con el modelo de CBMC, no una prueba formal: no dice
 * nada del binario ni del compilador.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include "dnp3_link.h"

#define FRAME_BOUND (DNP3_FRAME_MAX + 4u)       /* más que el máximo, para cubrir lo que sobra */
#define RECORD_BOUND (DNP3_RECORD_MAX + 4u)

uint32_t nondet_u32(void);

/* Un buffer de exactamente `len` bytes con contenido cualquiera. */
static uint8_t *any_bytes(uint32_t len)
{
    uint8_t *p = malloc(len);
    __CPROVER_assume(p != NULL);
    return p;
}

#if defined(HARNESS_FRAME_SIZE)
int main(void)
{
    uint32_t n = nondet_u32();
    __CPROVER_assume(n <= FRAME_BOUND);
    const uint8_t *b = any_bytes(n);
    int size = dnp3_frame_size(b, n);
    __CPROVER_assert(size == -1 || size == 0 || (size >= 10 && (uint32_t)size <= DNP3_FRAME_MAX && (uint32_t)size <= n),
                     "D2 dnp3_frame_size devuelve -1, 0 o un tamano de trama que no pasa de lo que hay");
    return 0;
}

#elif defined(HARNESS_REFUSE)
/* La parte del recorrido que decide si se sigue. Los lazos no se desenrollan (--unwind 1 con
 * aserciones de desenrollado): si alguno se alcanzara con estas entradas, sería una falla. */
int main(void)
{
    uint32_t len = nondet_u32(), cap = nondet_u32(), record_len = nondet_u32(), err_at = nondet_u32();
    __CPROVER_assume(len <= FRAME_BOUND && cap <= RECORD_BOUND);
    const uint8_t *frame = any_bytes(len);
    uint8_t *record = any_bytes(cap);
    bool too_short = len < DNP3_LINK_HEADER + DNP3_CRC || frame[2] < DNP3_LINK_LEN_MIN;
    uint32_t user_len = too_short ? 0 : (uint32_t)frame[2] - DNP3_LINK_LEN_MIN;
    bool wrong_size = too_short || len != dnp3_wire_size(user_len);
    __CPROVER_assume(wrong_size || 1 + DNP3_LINK_HEADER + user_len > cap);
    dnp3_link_status_t st = dnp3_deblock(frame, len, nondet_u32(), record, cap, &record_len, &err_at);
    __CPROVER_assert(st == (wrong_size ? DNP3_LINK_E_SIZE : DNP3_LINK_E_CAP) && record_len == 0,
                     "D3 un tamano que no corresponde o que no entra se rechaza sin informar largo");

    uint32_t in_len = nondet_u32(), out_cap = nondet_u32();
    __CPROVER_assume(in_len <= RECORD_BOUND && out_cap <= FRAME_BOUND);
    bool bad_record = in_len < 1 + DNP3_LINK_HEADER || in_len > DNP3_RECORD_MAX;
    __CPROVER_assume(bad_record || dnp3_wire_size(in_len - 1 - DNP3_LINK_HEADER) > out_cap);
    __CPROVER_assert(dnp3_enblock(any_bytes(in_len), in_len, any_bytes(out_cap), out_cap) == 0,
                     "D4 de un registro que no puede ser una trama, o que no entra, no se arma nada");
    return 0;
}

#elif defined(HARNESS_USER_LEN)
_Static_assert(USER_LEN <= DNP3_USER_MAX, "LEN no puede contar mas");
/* Los tamaños, calculados aparte de dnp3_wire_size (que es lo que se comprueba). */
#define WIRE_LEN (10 + USER_LEN + (USER_LEN + 15) / 16 * 2)
#define REC_LEN (9 + USER_LEN)
int main(void)
{
    /* Arreglos locales sin inicializar: para CBMC, cualquier contenido, y tamaño exacto. */
    uint8_t any_record[REC_LEN], any_frame[WIRE_LEN], armed[WIRE_LEN], record[REC_LEN], again[WIRE_LEN];
    __CPROVER_assert(dnp3_wire_size(USER_LEN) == WIRE_LEN && WIRE_LEN <= DNP3_FRAME_MAX && REC_LEN <= DNP3_RECORD_MAX,
                     "D2 el tamano en el cable de estos datos es el de la norma y entra en una trama");

    /* D4: cualquier registro de este largo, a una trama de exactamente ese tamaño. */
    __CPROVER_assert(dnp3_enblock(any_record, REC_LEN, armed, WIRE_LEN) == WIRE_LEN,
                     "D4 la trama armada mide lo que dice dnp3_wire_size");

    /* D3: cualquier trama cuyo LEN dice este largo. */
    any_frame[2] = USER_LEN + DNP3_LINK_LEN_MIN;
    uint32_t record_len = nondet_u32(), err_at = nondet_u32();
    dnp3_link_status_t st = dnp3_deblock(any_frame, WIRE_LEN, nondet_u32(), record, REC_LEN, &record_len, &err_at);
    if (st != DNP3_LINK_OK) {
        __CPROVER_assert(record_len == 0 && err_at < WIRE_LEN, "D3 un rechazo no informa largo, y senala un byte de la trama");
        return 0;
    }
    uint32_t h = nondet_u32();
    __CPROVER_assume(h < DNP3_LINK_HEADER);
    __CPROVER_assert(record_len == REC_LEN && err_at == 0 && record[1 + h] == any_frame[h],
                     "D3 el registro mide lo que dice LEN y lleva la cabecera de la trama");

    /* D5: la vuelta. Va con REC_LEN, que se acaba de comprobar que es record_len: así el largo
     * es una constante también para CBMC. */
    __CPROVER_assert(dnp3_enblock(record, REC_LEN, again, WIRE_LEN) == WIRE_LEN, "D5 la vuelta mide lo mismo");
    uint32_t k = nondet_u32();
    __CPROVER_assume(k < WIRE_LEN);
    __CPROVER_assert(again[k] == any_frame[k], "D5 enblock(deblock(trama)) == trama, byte por byte");
    return 0;
}

#else
#error "elegir un arnes: -DHARNESS_FRAME_SIZE, -DHARNESS_REFUSE o -DHARNESS_USER_LEN -DUSER_LEN=n"
#endif
