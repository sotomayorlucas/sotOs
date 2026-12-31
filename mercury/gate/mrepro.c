/* SPDX-License-Identifier: MIT */
#include "mrepro.h"
#include <string.h>

void mrepro_remember(mrepro_cache_t *cache, uint64_t tap_seq, uint8_t slot, uint16_t conn, uint16_t contract_status,
                     uint32_t contract_err_at, const uint8_t *input, uint32_t len)
{
    if (len > SOT_MREPRO_INPUT_MAX) return;
    mrepro_sample_t *s = &cache->samples[cache->next++ % MREPRO_REMEMBERED];
    s->tap_seq = tap_seq;
    s->slot = slot;
    s->used = 1;
    s->conn = conn;
    s->contract_status = contract_status;
    s->contract_err_at = contract_err_at;
    s->len = len;
    memcpy(s->input, input, len);
}

static const mrepro_sample_t *mrepro_find(const mrepro_cache_t *cache, uint64_t tap_seq)
{
    for (unsigned i = 0; i < MREPRO_REMEMBERED; i++) {
        if (cache->samples[i].used && cache->samples[i].tap_seq == tap_seq) return &cache->samples[i];
    }
    return NULL;
}

int mrepro_slot_of(const mrepro_cache_t *cache, uint64_t tap_seq)
{
    const mrepro_sample_t *s = mrepro_find(cache, tap_seq);
    return s ? s->slot : -1;
}

size_t mrepro_build(const mrepro_cache_t *cache, const sot_verdict_t *v, const uint8_t *reply,
                    const uint8_t grammar_hash[32], uint8_t *out, size_t cap)
{
    const mrepro_sample_t *s = mrepro_find(cache, v->tap_seq);
    if (!s || v->reply_len > SOT_MREPRO_REPLY_MAX) return 0;
    size_t total = sizeof(sot_mrepro_t) + s->len + v->reply_len;
    if (total > cap) return 0;
    sot_mrepro_t m;
    memset(&m, 0, sizeof m);
    m.magic = SOT_MREPRO_MAGIC;
    m.slot = s->slot;
    m.differential = v->differential;
    m.conn = s->conn;
    m.tap_seq = s->tap_seq;
    m.contract_status = s->contract_status;
    m.twin_status = v->twin_status;
    m.contract_err_at = s->contract_err_at;
    m.input_len = s->len;
    m.reply_len = v->reply_len;
    memcpy(m.grammar_hash, grammar_hash, 32);
    memcpy(out, &m, sizeof m);
    memcpy(out + sizeof m, s->input, s->len);
    memcpy(out + sizeof m + s->len, reply, v->reply_len);
    return total;
}
