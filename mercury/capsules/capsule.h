/* SPDX-License-Identifier: MIT
 * capsule · cápsulas verificables de Mercury.
 *
 * Una cápsula es un MCP1_Envelope (mercury/langsec/grammars/mcp1_envelope.comic,
 * heredado de MercuriOS) que envuelve UN mensaje ya aceptado por un contrato,
 * firmado con Ed25519 por quien lo aceptó. Dice: "este payload pasó el contrato
 * `grammar_hash`, en la posición `nonce_seq` del enlace de `src_node_id` a
 * `dst_node_id`".
 *
 * Qué cubre la firma: los primeros 160 bytes del sobre, es decir, todo el
 * encabezado salvo la firma misma. Ahí están origen, destino, hash del
 * contrato, secuencia y hash del payload. Cambiar cualquiera de ellos, o el
 * payload, invalida la cápsula; una cápsula firmada para un destino no sirve
 * en otro, y una repetida no pasa por la secuencia.
 *
 * Quién tiene qué clave: cada enlace (emisor -> receptor) tiene su par. La
 * semilla privada está solo en la imagen del emisor; el receptor tiene la
 * pública. Las genera tools/mkkeys en el build (ver ahí de dónde salen).
 *
 * El receptor no confía en el canal: abre la cápsula con el reconocedor que
 * comic genera para MCP1 y exige firma, destino, origen, contrato, secuencia y
 * hash del payload, en ese orden.
 *
 * LÍMITES, a la vista:
 *  - Sin un directorio de claves local, mkkeys deriva semillas de un texto
 *    público. Sirven para desarrollo y CI y no protegen nada: el sistema lo
 *    anuncia al arrancar.
 *  - No hay rotación en ejecución: cambiar una clave es reconstruir la imagen.
 *  - La semilla vive en la memoria privada del PD emisor y en la imagen de
 *    arranque, sin protección adicional (OPEN_PROBLEMS P-05, lo que queda).
 *  - `created_at` no es tiempo de pared (no hay RTC en el TCB): es un contador
 *    del emisor.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

#define MC_CAPSULE_HDR 224u
#define MC_CAPSULE_SIGNED 160u          /* bytes del encabezado que cubre la firma */
/* El mensaje más largo que lleva una cápsula: uno del protocolo de un slot. Hasta v0.3 eran
 * 260 bytes (un ADU Modbus/TCP); desde v0.4, 292, que es una trama DNP3 con LEN = 255. Es una
 * cota de esta implementación, no del formato MCP1, que no cambió. */
#define MC_CAPSULE_MAX_PAYLOAD 292u
#define MC_CAPSULE_MAX (MC_CAPSULE_HDR + MC_CAPSULE_MAX_PAYLOAD)

enum {
    MC_CAP_OK = 0,
    MC_CAP_E_PARSE = 1,      /* no es un MCP1_Envelope bien formado */
    MC_CAP_E_DST = 2,        /* destino u origen equivocados */
    MC_CAP_E_GRAMMAR = 3,
    MC_CAP_E_SEQ = 4,
    MC_CAP_E_HASH = 5,
    MC_CAP_E_AUTH = 6,       /* la firma no verifica */
    MC_CAP_E_SIZE = 7,
};

/* Un extremo de un enlace. El emisor llena `sign_seed` y `link_public`; el
 * receptor, solo `link_public`. */
typedef struct mc_capsule_ctx {
    uint8_t self_id[32];         /* identidad de este extremo */
    uint8_t peer_id[32];
    uint8_t grammar_hash[32];
    uint64_t seq;                /* emisor: próximo a usar; receptor: próximo esperado */
    const uint8_t *sign_seed;    /* semilla Ed25519 del enlace; NULL en un receptor */
    const uint8_t *link_public;  /* clave pública del enlace */
} mc_capsule_ctx_t;

/* Identidad de nodo = SHA-256 del nombre ("sotos/pd/mercury_gate", "sotos/slot/0"...). */
void mc_node_id(const char *name, uint8_t out[32]);

/* Emisor (capsule_seal.c). Devuelve la longitud de la cápsula, o 0 si no entra
 * o si el contexto no tiene con qué firmar. */
size_t mc_capsule_seal(mc_capsule_ctx_t *tx, uint64_t created_at, const uint8_t *payload, size_t len,
                       uint8_t *out, size_t cap);

/* Receptor (capsule_open.c). MC_CAP_OK deja *payload apuntando dentro de `in`
 * y avanza la secuencia. No necesita ninguna clave privada. */
int mc_capsule_open(mc_capsule_ctx_t *rx, const uint8_t *in, size_t inlen, const uint8_t **payload, size_t *len);
