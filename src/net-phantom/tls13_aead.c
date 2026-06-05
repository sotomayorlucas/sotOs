/* tls13_aead.c — AES-128-GCM TLS 1.3 record seal/open (RFC 8446 §5.2)
 * Uses BearSSL br_aes_ct64_ctr + br_gcm (portable, constant-time). */
#include <string.h>
#include "tls13_aead.h"
#include "tls13_wire.h"
#include <bearssl_aead.h>
#include <bearssl_block.h>
#include <bearssl_hash.h>

/* Build the 12-byte GCM nonce per RFC 8446 §5.3:
 * nonce = static_iv XOR (00..00 || be64(seq))             */
static void mk_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce[12])
{
    uint8_t s[12] = {0};
    for (int i = 0; i < 8; i++)
        s[11 - i] = (uint8_t)(seq >> (8 * i));
    for (int i = 0; i < 12; i++)
        nonce[i] = iv[i] ^ s[i];
}

size_t tls13_record_seal(const uint8_t key[16], const uint8_t iv[12], uint64_t seq,
                         uint8_t inner_type, const uint8_t *pt, size_t pt_len,
                         uint8_t *out, size_t out_cap)
{
    /* Overflow-safe capacity guard: need at least 5 (header) + pt_len + 1 (inner_type) + 16 (GCM tag) */
    if (out_cap < 22 || pt_len > out_cap - 22) return 0;

    /* inner_plaintext = content || inner_type_byte  (ε1: zero padding) */
    size_t inner_len = pt_len + 1;
    size_t ct_len    = inner_len + 16;   /* +16-byte GCM tag */
    size_t rec_len   = 5 + ct_len;
    if (rec_len > out_cap) return 0;     /* redundant but kept for clarity */

    /* 5-byte TLSCiphertext header */
    uint8_t *hdr = out;
    hdr[0] = 0x17; hdr[1] = 0x03; hdr[2] = 0x03;
    tls13_wr16(hdr + 3, (uint16_t)ct_len);

    /* Copy plaintext into output buffer then append inner_type byte */
    uint8_t *buf = out + 5;
    memcpy(buf, pt, pt_len);
    buf[pt_len] = inner_type;

    /* Encrypt in place: GCM with AAD = 5-byte record header */
    uint8_t nonce[12];
    mk_nonce(iv, seq, nonce);

    br_aes_ct64_ctr_keys bc;
    br_aes_ct64_ctr_init(&bc, key, 16);

    br_gcm_context gc;
    br_gcm_init(&gc, &bc.vtable, br_ghash_ctmul64);
    br_gcm_reset(&gc, nonce, 12);
    br_gcm_aad_inject(&gc, hdr, 5);
    br_gcm_flip(&gc);
    br_gcm_run(&gc, 1 /* encrypt */, buf, inner_len);
    br_gcm_get_tag(&gc, buf + inner_len);   /* append 16-byte tag */

    return rec_len;
}

int tls13_record_open(const uint8_t key[16], const uint8_t iv[12], uint64_t seq,
                      const uint8_t *rec, size_t rec_len,
                      uint8_t *pt, size_t pt_cap, size_t *pt_len, uint8_t *inner_type)
{
    /* Minimum: 5-byte header + 16-byte tag */
    if (rec_len < 5 + 16) return -1;

    /* Validate header fields and ciphertext length */
    if (rec[0] != 0x17 || rec[1] != 0x03 || rec[2] != 0x03) return -1;
    size_t ct_len    = tls13_rd16(rec + 3);
    if (5 + ct_len != rec_len) return -1;
    if (ct_len < 16) return -1;
    size_t inner_len = ct_len - 16;
    if (inner_len > pt_cap) return -1;

    /* Copy ciphertext into output buffer (we decrypt in place) */
    memcpy(pt, rec + 5, inner_len);

    uint8_t nonce[12];
    mk_nonce(iv, seq, nonce);

    br_aes_ct64_ctr_keys bc;
    br_aes_ct64_ctr_init(&bc, key, 16);

    br_gcm_context gc;
    br_gcm_init(&gc, &bc.vtable, br_ghash_ctmul64);
    br_gcm_reset(&gc, nonce, 12);
    br_gcm_aad_inject(&gc, rec, 5);          /* AAD = the 5-byte header from wire */
    br_gcm_flip(&gc);
    br_gcm_run(&gc, 0 /* decrypt */, pt, inner_len);

    /* Constant-time tag check against the tag bytes in the original record */
    if (!br_gcm_check_tag(&gc, rec + 5 + inner_len)) { memset(pt, 0, inner_len); return -1; }

    /* Strip trailing zero padding; last non-zero byte is the content type */
    size_t n = inner_len;
    while (n > 0 && pt[n - 1] == 0) n--;
    if (n == 0) return -1;   /* no content type byte found */

    *inner_type = pt[n - 1];
    *pt_len     = n - 1;
    return 0;
}
