/* SPDX-License-Identifier: MIT
 * capsule · cápsulas verificables de Mercury.
 *
 * Una cápsula es un MCP1_Envelope (mercury/langsec/grammars/mcp1_envelope.comic,
 * heredado de MercuriOS) que envuelve UN mensaje ya aceptado por un contrato.
 * Dice: "este payload pasó el contrato `grammar_hash`, en la posición
 * `nonce_seq` del flujo hacia `dst_node_id`, y lo emitió `src_node_id`".
 *
 * El receptor (el servidor de ABI del slot) no confía en el canal: verifica la
 * cápsula con el reconocedor que comic genera para MCP1 y además exige
 * destino, contrato, secuencia, hash del payload y autenticador.
 *
 * LÍMITES DE v0.1, a la vista:
 *  - `envelope_sig` (64 bytes; MCP1 lo pensó para una firma) lleva un
 *    HMAC-SHA-256 en sus primeros 32 bytes y 32 ceros. No es una firma: quien
 *    puede verificar puede emitir.
 *  - La clave es una constante de build (capsule_key.h), igual en todos los
 *    arranques. Sirve para detectar corrupción y confusión de canal; NO
 *    protege contra quien lea la imagen. TODO(clementina): Ed25519 y
 *    aprovisionamiento de claves por slot (OPEN_PROBLEMS P-05).
 *  - `created_at` no es tiempo de pared (no hay RTC en el TCB): es el contador
 *    de eventos del gate.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

#define MC_CAPSULE_HDR 224u
#define MC_CAPSULE_MAX_PAYLOAD 260u
#define MC_CAPSULE_MAX (MC_CAPSULE_HDR + MC_CAPSULE_MAX_PAYLOAD)

enum {
    MC_CAP_OK = 0,
    MC_CAP_E_PARSE = 1,      /* no es un MCP1_Envelope bien formado */
    MC_CAP_E_DST = 2,
    MC_CAP_E_GRAMMAR = 3,
    MC_CAP_E_SEQ = 4,
    MC_CAP_E_HASH = 5,
    MC_CAP_E_AUTH = 6,
    MC_CAP_E_SIZE = 7,
};

typedef struct mc_capsule_ctx {
    uint8_t self_id[32];     /* identidad de este extremo */
    uint8_t peer_id[32];
    uint8_t grammar_hash[32];
    uint64_t seq;            /* emisor: próximo a usar; receptor: próximo esperado */
} mc_capsule_ctx_t;

/* Identidad de nodo = SHA-256 del nombre ("sotos/pd/mercury_gate", "sotos/slot/0"...). */
void mc_node_id(const char *name, uint8_t out[32]);

/* Emisor. Devuelve la longitud de la cápsula escrita en `out`, o 0 si no entra. */
size_t mc_capsule_seal(mc_capsule_ctx_t *tx, uint64_t created_at, const uint8_t *payload, size_t len,
                       uint8_t *out, size_t cap);

/* Receptor. MC_CAP_OK deja *payload apuntando dentro de `in` y avanza la secuencia. */
int mc_capsule_open(mc_capsule_ctx_t *rx, const uint8_t *in, size_t inlen, const uint8_t **payload, size_t *len);
