/* SPDX-License-Identifier: MIT */
#include <string.h>
#include "capsule.h"
#include "sha256.h"
#include "capsule_key.h"
#include "mcp1_envelope.h"     /* generado por comic-rs desde la gramática */

/* Offsets del encabezado MCP1 (los fija la gramática; el receptor no los usa
 * para decidir nada: usa la cinta de eventos del reconocedor). */
enum { O_MAGIC = 0, O_VER = 4, O_FLAGS = 5, O_HOPS = 6, O_RSVD = 7, O_CREATED = 8, O_TTL = 16, O_PLEN = 20,
       O_SEQ = 24, O_SRC = 32, O_DST = 64, O_GRAMMAR = 96, O_PHASH = 128, O_SIG = 160 };

static void le(uint8_t *p, uint64_t v, int n)
{
    for (int i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * i));
}

void mc_node_id(const char *name, uint8_t out[32])
{
    mc_sha256(name, strlen(name), out);
}

size_t mc_capsule_seal(mc_capsule_ctx_t *tx, uint64_t created_at, const uint8_t *payload, size_t len,
                       uint8_t *out, size_t cap)
{
    if (len > MC_CAPSULE_MAX_PAYLOAD || cap < MC_CAPSULE_HDR + len) return 0;
    memset(out, 0, MC_CAPSULE_HDR);
    out[0] = 'M'; out[1] = 'C'; out[2] = 'P'; out[3] = '1';
    out[O_VER] = 1; out[O_FLAGS] = 0; out[O_HOPS] = 1; out[O_RSVD] = 0;
    le(out + O_CREATED, created_at, 8);
    le(out + O_TTL, 1, 4);
    le(out + O_PLEN, len, 4);
    le(out + O_SEQ, tx->seq, 8);
    memcpy(out + O_SRC, tx->self_id, 32);
    memcpy(out + O_DST, tx->peer_id, 32);
    memcpy(out + O_GRAMMAR, tx->grammar_hash, 32);
    mc_sha256(payload, len, out + O_PHASH);
    mc_hmac_sha256(MC_CAPSULE_KEY, sizeof MC_CAPSULE_KEY, out, O_SIG, out + O_SIG);
    memcpy(out + MC_CAPSULE_HDR, payload, len);
    tx->seq++;
    return MC_CAPSULE_HDR + len;
}

static const comic_ev *find(const comic_ev *ev, size_t n, uint16_t id)
{
    for (size_t i = 0; i < n; i++) if (ev[i].id == id) return &ev[i];
    return 0;
}

int mc_capsule_open(mc_capsule_ctx_t *rx, const uint8_t *in, size_t inlen, const uint8_t **payload, size_t *len)
{
    comic_ev ev[MERKUR_ATINA_MCP1_V1_EV_MAX];
    size_t n = 0, err_at = 0;
    if (inlen > MC_CAPSULE_MAX) return MC_CAP_E_SIZE;
    if (merkur_atina_mcp1_v1_parse(in, inlen, ev, MERKUR_ATINA_MCP1_V1_EV_MAX, &n, &err_at) != COMIC_OK)
        return MC_CAP_E_PARSE;
    const comic_ev *dst = find(ev, n, MERKUR_ATINA_MCP1_V1_F_dst_node_id);
    const comic_ev *src = find(ev, n, MERKUR_ATINA_MCP1_V1_F_src_node_id);
    const comic_ev *gh = find(ev, n, MERKUR_ATINA_MCP1_V1_F_grammar_hash);
    const comic_ev *ph = find(ev, n, MERKUR_ATINA_MCP1_V1_F_payload_hash);
    const comic_ev *sig = find(ev, n, MERKUR_ATINA_MCP1_V1_F_envelope_sig);
    const comic_ev *seq = find(ev, n, MERKUR_ATINA_MCP1_V1_F_nonce_seq);
    const comic_ev *pl = find(ev, n, MERKUR_ATINA_MCP1_V1_F_payload);
    if (!dst || !src || !gh || !ph || !sig || !seq || !pl) return MC_CAP_E_PARSE;
    /* Primero el autenticador: nada de lo demás se mira si no es de quien dice ser. */
    uint8_t mac[32];
    mc_hmac_sha256(MC_CAPSULE_KEY, sizeof MC_CAPSULE_KEY, in, sig->off, mac);
    if (mc_ct_diff(mac, in + sig->off, 32)) return MC_CAP_E_AUTH;
    for (int i = 32; i < 64; i++) if (in[sig->off + i]) return MC_CAP_E_AUTH;
    if (mc_ct_diff(in + dst->off, rx->self_id, 32) || mc_ct_diff(in + src->off, rx->peer_id, 32)) return MC_CAP_E_DST;
    if (mc_ct_diff(in + gh->off, rx->grammar_hash, 32)) return MC_CAP_E_GRAMMAR;
    if (seq->val != rx->seq) return MC_CAP_E_SEQ;
    uint8_t h[32];
    mc_sha256(in + pl->off, pl->len, h);
    if (mc_ct_diff(h, in + ph->off, 32)) return MC_CAP_E_HASH;
    rx->seq++;
    *payload = in + pl->off;
    *len = pl->len;
    return MC_CAP_OK;
}
