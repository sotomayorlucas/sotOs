/* tls13.c — ε1 ClientHello parse + TLS 1.3 dispatch peek (Task 6) +
              handshake-message serializers (Task 7). */
#include <net-phantom/tls13.h>
#include <net-phantom/tls_cert.h>
#include "tls13_wire.h"
#include "tls13_sign.h"
#include <bearssl.h>
#include <string.h>

/* ── internal helpers ────────────────────────────────────────────────────── */

/* Bounds-safe 1-byte read. */
static inline int safe_u8(const uint8_t *buf, uint32_t buflen,
                           uint32_t off, uint8_t *out)
{
    if (off >= buflen) return -1;
    *out = buf[off];
    return 0;
}

/* Bounds-safe 2-byte big-endian read. */
static inline int safe_u16(const uint8_t *buf, uint32_t buflen,
                            uint32_t off, uint16_t *out)
{
    if ((uint64_t)off + 2 > buflen) return -1;
    *out = tls13_rd16(buf + off);
    return 0;
}

/* Bounds-safe 3-byte big-endian read. */
static inline int safe_u24(const uint8_t *buf, uint32_t buflen,
                            uint32_t off, uint32_t *out)
{
    if ((uint64_t)off + 3 > buflen) return -1;
    *out = tls13_rd24(buf + off);
    return 0;
}

/* Advance offset by `n`; return -1 if that would exceed buflen. */
static inline int safe_advance(uint32_t *off, uint32_t n, uint32_t buflen)
{
    if ((uint64_t)*off + n > buflen) return -1;
    *off += n;
    return 0;
}

/* ── extension walkers ───────────────────────────────────────────────────── */

/*
 * Parse the extensions block of a ClientHello that starts at `ext_start`
 * within `rec` and spans `ext_total` bytes.  Fills `out` fields for each
 * extension we care about.  Returns 0 on success, -1 on any OOB read.
 */
static int walk_extensions(const uint8_t *rec, uint32_t reclen,
                            uint32_t ext_start, uint16_t ext_total,
                            tls13_clienthello_t *out)
{
    /* Guard: the whole extensions block must fit. */
    if ((uint64_t)ext_start + ext_total > reclen) return -1;

    uint32_t off = ext_start;
    uint32_t ext_end = ext_start + ext_total;

    while (off + 4 <= ext_end) {
        uint16_t etype, elen;
        if (safe_u16(rec, reclen, off, &etype) < 0) return -1;
        off += 2;
        if (safe_u16(rec, reclen, off, &elen)  < 0) return -1;
        off += 2;

        /* ext body must fit within the extensions block */
        if ((uint64_t)off + elen > ext_end) return -1;

        uint32_t body_off = off;   /* start of this extension's body */
        uint32_t body_end = off + elen;

        switch (etype) {

        /* ── supported_versions (0x002b) ──────────────────────────────── */
        case 0x002b: {
            if (body_off >= body_end) break;  /* empty body, skip */
            uint8_t list_len;
            if (safe_u8(rec, reclen, body_off, &list_len) < 0) return -1;
            uint32_t loff = body_off + 1;
            if ((uint64_t)loff + list_len > body_end) return -1;
            for (uint32_t i = 0; i + 2 <= (uint32_t)list_len; i += 2) {
                uint16_t ver;
                if (safe_u16(rec, reclen, loff + i, &ver) < 0) return -1;
                if (ver == 0x0304) {
                    out->ok = 1;  /* TLS 1.3 offered */
                }
            }
            break;
        }

        /* ── supported_groups (0x000a) ─────────────────────────────────── */
        case 0x000a: {
            if ((uint64_t)body_off + 2 > body_end) break;
            uint16_t grp_len;
            if (safe_u16(rec, reclen, body_off, &grp_len) < 0) return -1;
            uint32_t goff = body_off + 2;
            if ((uint64_t)goff + grp_len > body_end) return -1;
            for (uint32_t i = 0; i + 2 <= (uint32_t)grp_len; i += 2) {
                uint16_t grp;
                if (safe_u16(rec, reclen, goff + i, &grp) < 0) return -1;
                if (grp == TLS13_GROUP_X25519) {
                    out->x25519_in_groups = 1;
                }
            }
            break;
        }

        /* ── key_share (0x0033) ─────────────────────────────────────────── */
        case 0x0033: {
            if ((uint64_t)body_off + 2 > body_end) break;
            uint16_t shares_len;
            if (safe_u16(rec, reclen, body_off, &shares_len) < 0) return -1;
            uint32_t soff = body_off + 2;
            if ((uint64_t)soff + shares_len > body_end) return -1;
            uint32_t send = soff + shares_len;
            while (soff + 4 <= send) {
                uint16_t grp, klen;
                if (safe_u16(rec, reclen, soff, &grp) < 0) return -1;
                soff += 2;
                if (safe_u16(rec, reclen, soff, &klen) < 0) return -1;
                soff += 2;
                if ((uint64_t)soff + klen > send) return -1;
                if (grp == TLS13_GROUP_X25519 && klen == 32 &&
                    !out->has_x25519_share) {
                    memcpy(out->client_x25519, rec + soff, 32);
                    out->has_x25519_share = 1;
                }
                soff += klen;
            }
            break;
        }

        /* ── signature_algorithms (0x000d) ─────────────────────────────── */
        case 0x000d: {
            if ((uint64_t)body_off + 2 > body_end) break;
            uint16_t sa_len;
            if (safe_u16(rec, reclen, body_off, &sa_len) < 0) return -1;
            uint32_t saoff = body_off + 2;
            if ((uint64_t)saoff + sa_len > body_end) return -1;
            for (uint32_t i = 0; i + 2 <= (uint32_t)sa_len; i += 2) {
                uint16_t sa;
                if (safe_u16(rec, reclen, saoff + i, &sa) < 0) return -1;
                if (sa == 0x0804) {
                    out->sigalg_0804 = 1;
                }
            }
            break;
        }

        default:
            break;
        }

        off = body_end;
    }

    return 0;
}

/* ── public API ──────────────────────────────────────────────────────────── */

/*
 * tls13_parse_clienthello
 *
 * Parses a full TLS record (rec, reclen) that is expected to be a
 * ClientHello.  Fills *out; returns 0 on a structurally valid ClientHello
 * (even if optional fields are absent), -1 on malformed/OOB/not-a-CH.
 *
 * Record layout (RFC 8446 §5.1 + §4.1.2):
 *   rec[0]     = content_type  (0x16 = handshake)
 *   rec[1..2]  = legacy_record_version
 *   rec[3..4]  = fragment length (u16)
 *   rec[5]     = HandshakeType (0x01 = client_hello)
 *   rec[6..8]  = handshake body length (u24)
 *   rec[9..10] = legacy_version (0x0303)
 *   rec[11..42]= random (32 bytes)
 *   rec[43]    = session_id length (u8)
 *   ...        = session_id bytes
 *   (u16) cipher_suites length
 *   cipher_suite list
 *   (u8) compression methods length
 *   compression methods
 *   (u16) extensions length
 *   extension list
 */
int tls13_parse_clienthello(const uint8_t *rec, uint32_t reclen,
                             tls13_clienthello_t *out)
{
    if (!rec || !out) return -1;
    memset(out, 0, sizeof(*out));

    /* ── TLS record header (5 bytes) ─────────────────────────────────── */
    if (reclen < 5) return -1;
    if (rec[0] != 0x16) return -1;           /* must be handshake */

    uint16_t frag_len;
    if (safe_u16(rec, reclen, 3, &frag_len) < 0) return -1;
    /* The fragment must fit inside the buffer we were given. */
    if ((uint32_t)frag_len + 5u > reclen) return -1;

    /* Clamp our view to exactly what the record header claims. */
    uint32_t rend = 5u + frag_len;           /* exclusive end of record */

    /* ── Handshake header (4 bytes: type + u24 length) ───────────────── */
    if (rend < 5u + 4u) return -1;
    if (rec[5] != 0x01) return -1;           /* must be ClientHello */

    uint32_t hs_len;
    if (safe_u24(rec, rend, 6, &hs_len) < 0) return -1;
    if ((uint64_t)9u + hs_len > rend) return -1;

    uint32_t hs_end = 9u + hs_len;           /* exclusive end of HS body */
    uint32_t off    = 9u;

    /* ── ClientHello body ────────────────────────────────────────────── */

    /* legacy_version (2 bytes) */
    if (safe_advance(&off, 2, hs_end) < 0) return -1;

    /* random (32 bytes) */
    if (safe_advance(&off, 32, hs_end) < 0) return -1;

    /* session_id: u8 length + bytes */
    uint8_t sid_len;
    if (safe_u8(rec, hs_end, off, &sid_len) < 0) return -1;
    off += 1;
    if (sid_len > 32) return -1;             /* RFC max is 32 */
    if (safe_advance(&off, sid_len, hs_end) < 0) return -1;
    out->session_id_len = sid_len;
    if (sid_len > 0)
        memcpy(out->session_id, rec + (off - sid_len), sid_len);

    /* cipher_suites: u16 length + u16 list */
    uint16_t cs_len;
    if (safe_u16(rec, hs_end, off, &cs_len) < 0) return -1;
    off += 2;
    if ((uint64_t)off + cs_len > hs_end) return -1;
    /* Scan for TLS_AES_128_GCM_SHA256 (0x1301) */
    for (uint32_t i = 0; i + 2 <= (uint32_t)cs_len; i += 2) {
        uint16_t suite;
        if (safe_u16(rec, hs_end, off + i, &suite) < 0) return -1;
        if (suite == TLS13_AES_128_GCM_SHA256) {
            out->suite_1301 = 1;
        }
    }
    off += cs_len;

    /* compression methods: u8 length + bytes */
    uint8_t comp_len;
    if (safe_u8(rec, hs_end, off, &comp_len) < 0) return -1;
    off += 1;
    if (safe_advance(&off, comp_len, hs_end) < 0) return -1;

    /* extensions: u16 total length + extension list */
    if ((uint64_t)off + 2u > hs_end) return -1;
    uint16_t ext_total;
    if (safe_u16(rec, hs_end, off, &ext_total) < 0) return -1;
    off += 2;
    if ((uint64_t)off + ext_total > hs_end) return -1;

    /* Walk every extension, collecting what we need. */
    if (walk_extensions(rec, hs_end, off, ext_total, out) < 0) return -1;

    return 0;
}

/*
 * tls13_clienthello_offers_13
 *
 * Quick-peek variant: returns 1 if the record is a ClientHello that offers
 * TLS 1.3 via the supported_versions extension, 0 if it's a valid
 * ClientHello that does not offer TLS 1.3, -1 if it's malformed or not a
 * ClientHello.
 */
int tls13_clienthello_offers_13(const uint8_t *rec, uint32_t reclen)
{
    tls13_clienthello_t ch;
    if (reclen < 5)           return -1;
    if (rec[0] != 0x16)       return -1;
    if (reclen < 9 || rec[5] != 0x01) return -1;  /* fast path: not a CH */

    int r = tls13_parse_clienthello(rec, reclen, &ch);
    if (r < 0) return -1;
    return ch.ok ? 1 : 0;
}

/* ── Task 7: handshake-message serializers ───────────────────────────────
 *
 * All serializers follow the same pattern:
 *   • Write into a local staging buffer to compute exact body length.
 *   • bounds-check cap before any write to *out.
 *   • Return total bytes written, or 0 on overflow.
 *
 * Body layout: u8(hs_type) || u24(body_len) || body
 * The caller manages TLS record framing; we produce raw handshake messages.
 * ──────────────────────────────────────────────────────────────────────── */

/* Overflow guard: return 0 if total bytes needed exceed cap. */
#define CHK_CAP(total, cap)  do { if ((total) > (cap)) return 0; } while(0)

/* ── EncryptedExtensions ─────────────────────────────────────────────── */
size_t tls13_make_ee(uint8_t *out, size_t cap)
{
    CHK_CAP(6, cap);
    uint8_t *p = out;
    p += tls13_wr8 (p, 0x08);          /* HandshakeType = encrypted_extensions */
    p += tls13_wr24(p, 2);             /* body length = 2 */
    p += tls13_wr16(p, 0x0000);        /* empty extensions list */
    return (size_t)(p - out);
}

/* ── ServerHello ─────────────────────────────────────────────────────── */
size_t tls13_make_serverhello(uint8_t *out, size_t cap,
                              const uint8_t srv_pub[32],
                              const uint8_t *session_id, uint8_t sid_len,
                              void (*rng_fill)(uint8_t *, size_t))
{
    /* Body:
     *  2  legacy_version = 0x0303
     * 32  random
     *  1  session_id_len
     * sid_len  session_id echo
     *  2  cipher_suite = 0x1301
     *  1  legacy_compression = 0x00
     *  2  extensions_len
     *  6  supported_versions ext: 002b 0002 0304
     * 40  key_share ext:          0033 0024 001d 0020 <32 bytes pub>
     */
    size_t body_len = 2 + 32 + 1 + sid_len + 2 + 1 + 2 + 6 + 40;
    size_t total    = 4 + body_len;
    CHK_CAP(total, cap);

    uint8_t *p = out;

    /* Handshake header */
    p += tls13_wr8 (p, 0x02);             /* server_hello */
    p += tls13_wr24(p, (uint32_t)body_len);

    /* legacy_version */
    p += tls13_wr16(p, 0x0303);

    /* random (32 bytes from rng_fill) */
    rng_fill(p, 32);
    p += 32;

    /* session_id echo */
    p += tls13_wr8(p, sid_len);
    if (sid_len > 0) {
        memcpy(p, session_id, sid_len);
        p += sid_len;
    }

    /* cipher_suite */
    p += tls13_wr16(p, 0x1301);

    /* legacy_compression */
    p += tls13_wr8(p, 0x00);

    /* extensions_len = 6 + 40 = 46 */
    p += tls13_wr16(p, 46);

    /* supported_versions: type=0x002b, len=2, selected=0x0304 */
    p += tls13_wr16(p, 0x002b);
    p += tls13_wr16(p, 0x0002);
    p += tls13_wr16(p, 0x0304);

    /* key_share: type=0x0033, ext_body_len=36, group=0x001d, key_len=32, key */
    p += tls13_wr16(p, 0x0033);
    p += tls13_wr16(p, 36);          /* ext body = group(2)+klen(2)+key(32) */
    p += tls13_wr16(p, 0x001d);     /* X25519 */
    p += tls13_wr16(p, 32);         /* key length */
    memcpy(p, srv_pub, 32);
    p += 32;

    return (size_t)(p - out);
}

/* ── Certificate ─────────────────────────────────────────────────────── */
size_t tls13_make_cert(uint8_t *out, size_t cap)
{
    size_t der_len      = CHAIN[0].data_len;
    /* cert_list entry: u24(cert_data_len) + cert_data + u16(extensions=0) */
    size_t cert_entry   = 3 + der_len + 2;
    /* body: u8(ctx_len=0) + u24(cert_list_len) + cert_entry */
    size_t body_len     = 1 + 3 + cert_entry;
    size_t total        = 4 + body_len;
    CHK_CAP(total, cap);

    uint8_t *p = out;

    p += tls13_wr8 (p, 0x0b);                       /* Certificate */
    p += tls13_wr24(p, (uint32_t)body_len);

    p += tls13_wr8 (p, 0x00);                        /* empty request context */
    p += tls13_wr24(p, (uint32_t)cert_entry);        /* cert_list length */
    p += tls13_wr24(p, (uint32_t)der_len);           /* cert_data length */
    memcpy(p, CHAIN[0].data, der_len);
    p += der_len;
    p += tls13_wr16(p, 0x0000);                      /* extensions (empty) */

    return (size_t)(p - out);
}

/* ── CertificateVerify ───────────────────────────────────────────────── */
size_t tls13_make_certverify(uint8_t *out, size_t cap,
                             const uint8_t th[32],
                             void (*rng_fill)(uint8_t *, size_t))
{
    /* body: u16(sigalg=0x0804) + u16(sig_len=256) + 256 sig bytes = 260 */
    size_t total = 4 + 260;
    CHK_CAP(total, cap);

    uint8_t *p = out;
    p += tls13_wr8 (p, 0x0f);      /* CertificateVerify */
    p += tls13_wr24(p, 260);

    p += tls13_wr16(p, 0x0804);    /* rsa_pss_rsae_sha256 */
    p += tls13_wr16(p, 256);       /* signature length */

    size_t sig_n = tls13_sign_certverify(th, p, 256, rng_fill);
    if (sig_n != 256) return 0;
    p += 256;

    return (size_t)(p - out);
}

/* ── Finished ────────────────────────────────────────────────────────── */
size_t tls13_make_finished(uint8_t *out, size_t cap,
                           const uint8_t finished_key[32],
                           const uint8_t th[32])
{
    /* body: 32-byte HMAC-SHA256(finished_key, transcript_hash) */
    size_t total = 4 + 32;
    CHK_CAP(total, cap);

    uint8_t *p = out;
    p += tls13_wr8 (p, 0x14);      /* Finished */
    p += tls13_wr24(p, 32);

    /* HMAC-SHA256 using BearSSL br_hmac */
    br_hmac_key_context kc;
    br_hmac_context     hc;
    br_hmac_key_init(&kc, &br_sha256_vtable, finished_key, 32);
    br_hmac_init(&hc, &kc, 32);
    br_hmac_update(&hc, th, 32);
    br_hmac_out(&hc, p);
    p += 32;

    return (size_t)(p - out);
}
