/* tls13_sign.c — TLS 1.3 server CertificateVerify signing (ε1, Task 5).
 *
 * RFC 8446 §4.4.3: with an RSA cert the CertificateVerify MUST be signed with
 * rsa_pss_rsae_sha256 (sig alg 0x0804). BearSSL has no PSS sign, so we hand-roll
 * EMSA-PSS-ENCODE + MGF1 (RFC 8017 §9.1.1) over the transcript hash, then call
 * the raw RSA private op (br_rsa_i31_private).
 *
 * Verified against an INDEPENDENT verifier (Python cryptography PSS) — see
 * src/test/tls13_host/verify_sign.py.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <bearssl.h>
#include <net-phantom/tls_cert.h>
#include "tls13_sign.h"

/* RSA-2048: modBits=2048, emBits=modBits-1=2047, emLen=ceil(2047/8)=256. */
#define HLEN   32          /* SHA-256 output */
#define SLEN   32          /* PSS salt length */
#define EMLEN  256         /* ceil(2047/8) */

/* MGF1 (RFC 8017 §B.2.1) with SHA-256. */
static void mgf1_sha256(const uint8_t *seed, size_t seed_len,
                        uint8_t *mask, size_t mask_len)
{
    uint32_t counter = 0;
    size_t off = 0;
    while (off < mask_len) {
        br_sha256_context c;
        uint8_t cnt[4];
        uint8_t digest[HLEN];
        cnt[0] = (uint8_t)(counter >> 24);
        cnt[1] = (uint8_t)(counter >> 16);
        cnt[2] = (uint8_t)(counter >> 8);
        cnt[3] = (uint8_t)(counter);
        br_sha256_init(&c);
        br_sha256_update(&c, seed, seed_len);
        br_sha256_update(&c, cnt, 4);
        br_sha256_out(&c, digest);

        size_t n = mask_len - off;
        if (n > HLEN) n = HLEN;
        memcpy(mask + off, digest, n);
        off += n;
        counter++;
    }
}

size_t tls13_sign_certverify(const uint8_t th[32], uint8_t *sig, size_t sig_cap,
                             void (*rng_fill)(uint8_t*, size_t))
{
    if (sig == NULL || sig_cap < EMLEN || rng_fill == NULL || th == NULL)
        return 0;

    /* --- 1. Build the signed content (RFC 8446 §4.4.3). --- */
    /* 64 * 0x20 || "TLS 1.3, server CertificateVerify" (33B) || 0x00 || th[32] */
    static const char LABEL[] = "TLS 1.3, server CertificateVerify"; /* 33, no NUL */
    uint8_t content[64 + 33 + 1 + 32];
    memset(content, 0x20, 64);
    memcpy(content + 64, LABEL, 33);
    content[64 + 33] = 0x00;
    memcpy(content + 64 + 33 + 1, th, 32);

    /* --- 2. EMSA-PSS-ENCODE (RFC 8017 §9.1.1). --- */
    /* mHash = SHA256(content) */
    uint8_t mHash[HLEN];
    {
        br_sha256_context c;
        br_sha256_init(&c);
        br_sha256_update(&c, content, sizeof(content));
        br_sha256_out(&c, mHash);
    }

    /* salt = 32 random bytes */
    uint8_t salt[SLEN];
    rng_fill(salt, SLEN);

    /* M' = (0x00 * 8) || mHash || salt ; H = SHA256(M') */
    uint8_t H[HLEN];
    {
        br_sha256_context c;
        uint8_t zeros8[8] = {0};
        br_sha256_init(&c);
        br_sha256_update(&c, zeros8, 8);
        br_sha256_update(&c, mHash, HLEN);
        br_sha256_update(&c, salt, SLEN);
        br_sha256_out(&c, H);
    }

    /* DB = PS(190 * 0x00) || 0x01 || salt  (length = emLen-hLen-1 = 223) */
    const size_t db_len = EMLEN - HLEN - 1;           /* 223 */
    const size_t ps_len = EMLEN - SLEN - HLEN - 2;    /* 190 */
    uint8_t EM[EMLEN];
    uint8_t *DB = EM;                                  /* build maskedDB in place */
    memset(DB, 0x00, ps_len);
    DB[ps_len] = 0x01;
    memcpy(DB + ps_len + 1, salt, SLEN);

    /* dbMask = MGF1(H, db_len); maskedDB = DB XOR dbMask */
    uint8_t dbMask[EMLEN]; /* >= db_len */
    mgf1_sha256(H, HLEN, dbMask, db_len);
    for (size_t i = 0; i < db_len; i++)
        DB[i] ^= dbMask[i];

    /* clear the leftmost 8*emLen-emBits = 1 bit of maskedDB[0] */
    DB[0] &= 0x7F;

    /* EM = maskedDB || H || 0xbc */
    memcpy(EM + db_len, H, HLEN);
    EM[EMLEN - 1] = 0xbc;

    /* --- 3. Raw RSA private op (in place): EM -> signature. --- */
    if (br_rsa_i31_private(EM, &SERVER_KEY) != 1)
        return 0;

    memcpy(sig, EM, EMLEN);
    return EMLEN;
}
