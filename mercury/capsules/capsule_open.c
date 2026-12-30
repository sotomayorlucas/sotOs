/* SPDX-License-Identifier: MIT
 * Apertura de cápsulas. No incluye ni necesita ninguna clave privada: es lo
 * que enlazan los receptores (los slots). */
#include <string.h>
#include "capsule.h"
#include "sha256.h"
#include "ed25519.h"
#include "mcp1_envelope.h"     /* reconocedor generado por comic-rs desde la gramática */

static const comic_ev *field(const comic_ev *tape, size_t n, uint16_t id)
{
    for (size_t i = 0; i < n; i++) {
        if (tape[i].id == id) return &tape[i];
    }
    return NULL;
}

int mc_capsule_open(mc_capsule_ctx_t *rx, const uint8_t *in, size_t inlen, const uint8_t **payload, size_t *len)
{
    comic_ev tape[MERKUR_ATINA_MCP1_V1_EV_MAX];
    size_t n = 0, err_at = 0;

    /* 1. Forma: tiene que ser un MCP1_Envelope según el contrato. */
    if (inlen > MC_CAPSULE_MAX) return MC_CAP_E_SIZE;
    if (merkur_atina_mcp1_v1_parse(in, inlen, tape, MERKUR_ATINA_MCP1_V1_EV_MAX, &n, &err_at) != COMIC_OK) {
        return MC_CAP_E_PARSE;
    }
    const comic_ev *src = field(tape, n, MERKUR_ATINA_MCP1_V1_F_src_node_id);
    const comic_ev *dst = field(tape, n, MERKUR_ATINA_MCP1_V1_F_dst_node_id);
    const comic_ev *grammar = field(tape, n, MERKUR_ATINA_MCP1_V1_F_grammar_hash);
    const comic_ev *payload_hash = field(tape, n, MERKUR_ATINA_MCP1_V1_F_payload_hash);
    const comic_ev *signature = field(tape, n, MERKUR_ATINA_MCP1_V1_F_envelope_sig);
    const comic_ev *seq = field(tape, n, MERKUR_ATINA_MCP1_V1_F_nonce_seq);
    const comic_ev *body = field(tape, n, MERKUR_ATINA_MCP1_V1_F_payload);
    if (!src || !dst || !grammar || !payload_hash || !signature || !seq || !body) return MC_CAP_E_PARSE;

    /* 2. Firma: nada de lo demás se mira si no lo emitió el dueño del enlace. */
    if (!mc_ed25519_verify(rx->link_public, in, signature->off, in + signature->off)) return MC_CAP_E_AUTH;

    /* 3. Que sea para este extremo, de quien se espera, bajo el contrato esperado. */
    if (mc_ct_diff(in + dst->off, rx->self_id, 32)) return MC_CAP_E_DST;
    if (mc_ct_diff(in + src->off, rx->peer_id, 32)) return MC_CAP_E_DST;
    if (mc_ct_diff(in + grammar->off, rx->grammar_hash, 32)) return MC_CAP_E_GRAMMAR;

    /* 4. Que no sea una repetición ni un salto. */
    if (seq->val != rx->seq) return MC_CAP_E_SEQ;

    /* 5. Que el payload sea el que se firmó. */
    uint8_t digest[32];
    mc_sha256(in + body->off, body->len, digest);
    if (mc_ct_diff(digest, in + payload_hash->off, 32)) return MC_CAP_E_HASH;

    rx->seq++;
    *payload = in + body->off;
    *len = body->len;
    return MC_CAP_OK;
}
