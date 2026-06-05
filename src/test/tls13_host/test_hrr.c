/* test_hrr.c — HelloRetryRequest when the client sent no SERVABLE key_share.
 *
 * ε2 honors the client's SENT share (select_group), so HRR now triggers only
 * when the client sent NO usable share for a curve we serve.  Hand-crafts a
 * TLS 1.3 ClientHello that:
 *   - offers suite 0x1301 (TLS_AES_128_GCM_SHA256),
 *   - lists X25519 (0x001d) in supported_groups (a servable group),
 *   - sends a key_share for x448 (0x001e) ONLY — a group we do NOT serve — so
 *     there is no usable share to honor.
 *
 * This mimics `openssl s_client -curves x448:X25519`: it advertises X25519 in
 * supported_groups but key_shares a group the server doesn't support.  The
 * server must reply with a HelloRetryRequest asking for X25519 (server pref).
 *
 * Asserts:
 *   - tls13_inbound_feed returns 0,
 *   - the first emitted record is a cleartext handshake (0x16) whose body is a
 *     ServerHello (0x02) carrying the HRR special random (RFC 8446 §4.1.3),
 *   - the HRR key_share names X25519 (0x001d) with NO key (ext body len 2),
 *   - s.hrr_sent is set and the state is still ST_START (awaiting CH2).
 *
 * Full HRR→CH2→finish interop is proven against openssl in Task 11. */
#include <net-phantom/tls13.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

/* The RFC 8446 §4.1.3 HelloRetryRequest special random. */
static const uint8_t HRR_RANDOM[32] = {
    0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
    0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C
};

#define ASSERT(cond, msg) do {                                          \
    if (!(cond)) {                                                      \
        fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);      \
        return 1;                                                        \
    }                                                                   \
    fprintf(stdout, "  ok : %s\n", (msg));                              \
} while(0)

/* Little wire-builder helpers (host test only). */
static uint8_t  CH[1024];
static uint32_t chn;
static void w8 (uint8_t v)  { CH[chn++] = v; }
static void w16(uint16_t v) { CH[chn++] = (uint8_t)(v >> 8); CH[chn++] = (uint8_t)v; }
static void w24(uint32_t v) { CH[chn++] = (uint8_t)(v>>16); CH[chn++]=(uint8_t)(v>>8); CH[chn++]=(uint8_t)v; }
static void wn (const uint8_t *p, uint32_t n) { memcpy(CH + chn, p, n); chn += n; }

/* Build the hand-crafted ClientHello into CH[]; returns total record length. */
static uint32_t build_ch(void)
{
    chn = 0;

    /* Record header: 0x16 0x0301 <u16 frag_len> — patched at the end. */
    w8(0x16); w16(0x0301);
    uint32_t rec_len_at = chn; w16(0);          /* placeholder */

    /* Handshake header: 0x01 <u24 body_len> — patched at the end. */
    uint32_t hs_start = chn;
    w8(0x01);
    uint32_t hs_len_at = chn; w24(0);            /* placeholder */
    uint32_t body_start = chn;

    /* legacy_version */
    w16(0x0303);
    /* random (32 bytes, arbitrary) */
    for (int i = 0; i < 32; i++) w8((uint8_t)(0xA0 + i));
    /* session_id: 32 bytes (typical for a middlebox-compat CH) */
    w8(32);
    for (int i = 0; i < 32; i++) w8((uint8_t)(0x10 + i));
    /* cipher_suites: just TLS_AES_128_GCM_SHA256 (0x1301) */
    w16(2); w16(0x1301);
    /* compression methods: 1 byte, null */
    w8(1); w8(0x00);

    /* extensions */
    uint32_t ext_len_at = chn; w16(0);           /* placeholder */
    uint32_t ext_start = chn;

    /* supported_versions (0x002b): list of 1 → 0x0304 */
    w16(0x002b); w16(3); w8(2); w16(0x0304);

    /* supported_groups (0x000a): X25519 (0x001d) AND x448 (0x001e).
     * X25519 is servable → HRR can ask for it; x448 is the share we send. */
    w16(0x000a); w16(6); w16(4); w16(0x001d); w16(0x001e);

    /* signature_algorithms (0x000d): rsa_pss_rsae_sha256 (0x0804) */
    w16(0x000d); w16(4); w16(2); w16(0x0804);

    /* key_share (0x0033): a single x448 share (56-byte point) — a group we do
     * NOT serve.  select_group() finds no usable share → HRR for X25519. */
    {
        uint8_t x448[56];
        for (int i = 0; i < 56; i++) x448[i] = (uint8_t)(0x40 + i);
        /* ext_body = client_shares_len(2) + [group(2)+klen(2)+key(56)] */
        uint16_t entry = 2 + 2 + 56;             /* one KeyShareEntry          */
        uint16_t ext_body = 2 + entry;
        w16(0x0033); w16(ext_body);
        w16(entry);                              /* client_shares vector len   */
        w16(0x001e);                             /* x448 (unserved group)      */
        w16(56);                                 /* key length                 */
        wn(x448, 56);
    }

    /* Patch extension length. */
    uint16_t extlen = (uint16_t)(chn - ext_start);
    CH[ext_len_at]     = (uint8_t)(extlen >> 8);
    CH[ext_len_at + 1] = (uint8_t)extlen;

    /* Patch handshake body length (u24). */
    uint32_t bodylen = chn - body_start;
    CH[hs_len_at]     = (uint8_t)(bodylen >> 16);
    CH[hs_len_at + 1] = (uint8_t)(bodylen >> 8);
    CH[hs_len_at + 2] = (uint8_t)bodylen;

    /* Patch record fragment length (u16): everything after the 5-byte header. */
    uint16_t fraglen = (uint16_t)(chn - hs_start);
    CH[rec_len_at]     = (uint8_t)(fraglen >> 8);
    CH[rec_len_at + 1] = (uint8_t)fraglen;

    return chn;
}

int main(void)
{
    fprintf(stdout, "=== test_hrr: HelloRetryRequest on missing X25519 share ===\n");

    uint32_t chlen = build_ch();
    fprintf(stdout, "  crafted ClientHello = %u bytes\n", chlen);

    /* Sanity: the parser sees X25519 in groups but no X25519 key_share. */
    tls13_clienthello_t parsed;
    ASSERT(tls13_parse_clienthello(CH, chlen, &parsed) == 0, "crafted CH parses");
    ASSERT(parsed.ok, "CH offers TLS 1.3");
    ASSERT(parsed.suite_1301, "CH offers suite 0x1301");
    ASSERT(parsed.x25519_in_groups, "CH lists X25519 in supported_groups");
    ASSERT(!parsed.has_x25519_share, "CH has NO X25519 key_share");

    tls13_sess_t s;
    memset(&s, 0, sizeof s);
    s.st = TLS13_ST_START;

    uint8_t out[16384];
    uint32_t outlen = 0;
    int r = tls13_inbound_feed(&s, CH, chlen, out, sizeof out, &outlen, NULL);

    ASSERT(r == 0, "tls13_inbound_feed returns 0 (HRR path)");
    ASSERT(outlen > 0, "server emitted a flight");
    ASSERT(s.hrr_sent == 1, "s.hrr_sent set");
    ASSERT(s.st == TLS13_ST_START, "state still ST_START (awaiting CH2)");

    /* First record: cleartext handshake. */
    ASSERT(out[0] == 0x16, "first record is cleartext handshake (0x16)");
    ASSERT(out[1] == 0x03 && out[2] == 0x03, "HRR record version 0x0303");
    uint16_t frag = (uint16_t)((out[3] << 8) | out[4]);
    ASSERT(5u + frag <= outlen, "HRR fragment fits");

    /* Body = handshake message: 0x02 (server_hello) || u24 len || body. */
    const uint8_t *hs = out + 5;
    ASSERT(hs[0] == 0x02, "HRR handshake type 0x02 (server_hello)");

    /* random is at hs[4..5] (skip 1 type + 3 len) + 2 legacy_version. */
    const uint8_t *random = hs + 4 + 2;
    ASSERT(memcmp(random, HRR_RANDOM, 32) == 0, "HRR random == special value");

    /* The key_share ext in HRR must name X25519 (0x001d) with NO key.
     * Scan the fragment for the byte pattern 00 33 00 02 00 1d. */
    int found_hrr_ks = 0;
    for (uint16_t i = 0; i + 6 <= frag; i++) {
        if (hs[i]==0x00 && hs[i+1]==0x33 && hs[i+2]==0x00 && hs[i+3]==0x02 &&
            hs[i+4]==0x00 && hs[i+5]==0x1d) { found_hrr_ks = 1; break; }
    }
    ASSERT(found_hrr_ks, "HRR key_share names X25519 (0033 0002 001d, no key)");

    /* A cleartext change_cipher_spec should follow the HRR. */
    int found_ccs = 0;
    uint32_t off = 0;
    while (off + 5 <= outlen) {
        uint16_t rl = (uint16_t)((out[off+3] << 8) | out[off+4]);
        if (out[off] == 0x14 && rl == 1) { found_ccs = 1; break; }
        off += 5u + rl;
    }
    ASSERT(found_ccs, "change_cipher_spec follows the HRR");

    /* No application/handshake keys yet — HRR precedes the key schedule. */
    int hs_zero = 1;
    for (int i = 0; i < 16; i++) if (s.s_hs_key[i]) { hs_zero = 0; break; }
    ASSERT(hs_zero, "no handshake key derived yet (HRR is pre-key-schedule)");

    /* Feeding a second CH that STILL lacks an X25519 share must fail (no loop). */
    {
        tls13_sess_t s2 = s;        /* copy: hrr_sent==1, ST_START */
        uint8_t out2[16384]; uint32_t outlen2 = 0;
        int r2 = tls13_inbound_feed(&s2, CH, chlen, out2, sizeof out2, &outlen2, NULL);
        ASSERT(r2 == -1, "second CH without X25519 share is rejected (no loop)");
    }

    fprintf(stdout, "=== PASS ===\n");
    return 0;
}
