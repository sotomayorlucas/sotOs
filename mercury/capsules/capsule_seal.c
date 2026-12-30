/* SPDX-License-Identifier: MIT
 * Emisión de cápsulas. Es la única unidad de compilación que firma: solo la
 * enlazan los PDs que emiten (mercury_gate, mercury_shadow). */
#include <string.h>
#include "capsule.h"
#include "capsule_layout.h"
#include "sha256.h"
#include "ed25519.h"

static void put_le(uint8_t *p, uint64_t v, int bytes)
{
    for (int i = 0; i < bytes; i++) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

size_t mc_capsule_seal(mc_capsule_ctx_t *tx, uint64_t created_at, const uint8_t *payload, size_t len,
                       uint8_t *out, size_t cap)
{
    if (!tx->sign_seed || !tx->link_public) return 0;
    if (len > MC_CAPSULE_MAX_PAYLOAD || cap < MC_CAPSULE_HDR + len) return 0;

    memset(out, 0, MC_CAPSULE_HDR);
    memcpy(out + MC_OFF_MAGIC, "MCP1", 4);
    out[MC_OFF_VERSION] = 1;
    out[MC_OFF_HOPS] = 1;
    put_le(out + MC_OFF_CREATED, created_at, 8);
    put_le(out + MC_OFF_TTL, 1, 4);
    put_le(out + MC_OFF_PAYLOAD_LEN, len, 4);
    put_le(out + MC_OFF_SEQ, tx->seq, 8);
    memcpy(out + MC_OFF_SRC, tx->self_id, 32);
    memcpy(out + MC_OFF_DST, tx->peer_id, 32);
    memcpy(out + MC_OFF_GRAMMAR, tx->grammar_hash, 32);
    mc_sha256(payload, len, out + MC_OFF_PAYLOAD_HASH);

    mc_ed25519_sign(tx->sign_seed, tx->link_public, out, MC_CAPSULE_SIGNED, out + MC_OFF_SIGNATURE);
    memcpy(out + MC_CAPSULE_HDR, payload, len);
    tx->seq++;
    return MC_CAPSULE_HDR + len;
}
