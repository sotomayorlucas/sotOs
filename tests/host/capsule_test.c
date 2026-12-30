/* SPDX-License-Identifier: MIT
 * Prueba de host de mercury/capsules.
 *
 *  - SHA-256, HMAC, SHA-512 y Ed25519 contra vectores publicados (FIPS, RFC 4231,
 *    RFC 8032).
 *  - Ida y vuelta de una cápsula firmada.
 *  - Un caso negativo por cada cosa que una cápsula tiene que impedir. Cada uno
 *    parte de una cápsula válida y cambia UNA cosa; si el receptor la aceptara,
 *    la prueba falla. Un control sin mutación comprueba que el arnés mismo no
 *    rechaza todo.
 */
#include <stdio.h>
#include <string.h>
#include "sha256.h"
#include "ed25519.h"
#include "capsule.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

static void hex(const uint8_t *b, int n, char *o)
{
    for (int i = 0; i < n; i++) {
        sprintf(o + 2 * i, "%02x", b[i]);
    }
}

static void unhex(const char *h, uint8_t *o)
{
    for (size_t i = 0; h[2 * i]; i++) {
        sscanf(h + 2 * i, "%2hhx", &o[i]);
    }
}

/* ------------------------------------------------------------------ */
/* Primitivas                                                          */
/* ------------------------------------------------------------------ */

static void test_hashes(void)
{
    uint8_t d[64];
    char h[129];
    mc_sha256("abc", 3, d);
    hex(d, 32, h);
    CHECK(!strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256(abc)");
    mc_sha256("", 0, d);
    hex(d, 32, h);
    CHECK(!strcmp(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256(vacio)");
    mc_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, d);
    hex(d, 32, h);
    CHECK(!strcmp(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "sha256(dos bloques)");

    uint8_t key[20];
    memset(key, 0x0b, 20);
    mc_hmac_sha256(key, 20, "Hi There", 8, d);
    hex(d, 32, h);
    CHECK(!strcmp(h, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"), "hmac RFC4231 caso 1");

    mc_sha512_t s;
    mc_sha512_init(&s);
    mc_sha512_update(&s, "abc", 3);
    mc_sha512_final(&s, d);
    hex(d, 64, h);
    CHECK(!strcmp(h, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"), "sha512(abc)");
    /* 111 y 112 bytes: los dos lados del borde donde el relleno pasa a otro bloque. */
    static const char *edge[2] = {
        "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2",
        "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca",
    };
    uint8_t a[112];
    memset(a, 'a', sizeof a);
    for (int i = 0; i < 2; i++) {
        mc_sha512_init(&s);
        mc_sha512_update(&s, a, 111 + (size_t)i);
        mc_sha512_final(&s, d);
        hex(d, 64, h);
        CHECK(!strcmp(h, edge[i]), i ? "sha512(112 'a')" : "sha512(111 'a')");
    }
}

/* RFC 8032, sección 7.1, vectores 1 a 3. */
static void test_ed25519(void)
{
    static const struct { const char *seed, *pk, *msg, *sig; } v[] = {
        { "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
          "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
          "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b" },
        { "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
          "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
          "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" },
        { "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
          "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
          "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a" },
    };
    for (int i = 0; i < 3; i++) {
        uint8_t seed[32], want_pk[32], want_sig[64], msg[8], pk[32], sig[64];
        unhex(v[i].seed, seed);
        unhex(v[i].pk, want_pk);
        unhex(v[i].sig, want_sig);
        unhex(v[i].msg, msg);
        size_t len = strlen(v[i].msg) / 2;
        mc_ed25519_public_key(seed, pk);
        mc_ed25519_sign(seed, pk, msg, len, sig);
        CHECK(!memcmp(pk, want_pk, 32), "RFC 8032: clave publica");
        CHECK(!memcmp(sig, want_sig, 64), "RFC 8032: firma");
        CHECK(mc_ed25519_verify(want_pk, msg, len, want_sig), "RFC 8032: la firma publicada verifica");
        sig[3] ^= 1;
        CHECK(!mc_ed25519_verify(pk, msg, len, sig), "firma con R alterado se rechaza");
        sig[3] ^= 1;
        sig[35] ^= 1;
        CHECK(!mc_ed25519_verify(pk, msg, len, sig), "firma con S alterado se rechaza");
        sig[35] ^= 1;
        pk[1] ^= 1;
        CHECK(!mc_ed25519_verify(pk, msg, len, sig), "otra clave publica se rechaza");
    }
    /* S + L también satisface la ecuación: un verificador que no exige S < L la aceptaría. */
    static const uint8_t L[32] = { 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                                   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };
    uint8_t seed[32], pk[32], sig[64];
    unhex(v[0].seed, seed);
    mc_ed25519_public_key(seed, pk);
    mc_ed25519_sign(seed, pk, "", 0, sig);
    unsigned carry = 0;
    for (int i = 0; i < 32; i++) {
        unsigned sum = sig[32 + i] + L[i] + carry;
        sig[32 + i] = (uint8_t)sum;
        carry = sum >> 8;
    }
    CHECK(!mc_ed25519_verify(pk, "", 0, sig), "firma maleada (S + L) se rechaza");
}

/* ------------------------------------------------------------------ */
/* Cápsulas                                                            */
/* ------------------------------------------------------------------ */

static uint8_t seed_a[32], pk_a[32];    /* enlace gate -> slot 0 */
static uint8_t seed_b[32], pk_b[32];    /* otro enlace, para confusión de canal */

static mc_capsule_ctx_t endpoint(const char *self, const char *peer, const uint8_t *grammar,
                                 const uint8_t *seed, const uint8_t *pk)
{
    mc_capsule_ctx_t c;
    memset(&c, 0, sizeof c);
    mc_node_id(self, c.self_id);
    mc_node_id(peer, c.peer_id);
    memcpy(c.grammar_hash, grammar, 32);
    c.sign_seed = seed;
    c.link_public = pk;
    return c;
}

static void test_capsules(void)
{
    uint8_t grammar[32], other_grammar[32];
    memset(grammar, 0xA5, 32);
    memset(other_grammar, 0x5A, 32);
    memset(seed_a, 0x11, 32);
    memset(seed_b, 0x22, 32);
    mc_ed25519_public_key(seed_a, pk_a);
    mc_ed25519_public_key(seed_b, pk_b);

    const uint8_t msg[] = { 0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2 };
    uint8_t capsule[MC_CAPSULE_MAX], bad[MC_CAPSULE_MAX + 4];
    const uint8_t *payload;
    size_t payload_len;

    mc_capsule_ctx_t tx = endpoint("sotos/pd/mercury_gate", "sotos/slot/0", grammar, seed_a, pk_a);
    mc_capsule_ctx_t rx = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", grammar, NULL, pk_a);
    size_t n = mc_capsule_seal(&tx, 7, msg, sizeof msg, capsule, sizeof capsule);
    CHECK(n == MC_CAPSULE_HDR + sizeof msg, "seal: longitud");
    CHECK(mc_capsule_open(&rx, capsule, n, &payload, &payload_len) == MC_CAP_OK && payload_len == sizeof msg
          && !memcmp(payload, msg, payload_len), "firma valida aceptada (ida y vuelta)");
    CHECK(mc_capsule_open(&rx, capsule, n, &payload, &payload_len) == MC_CAP_E_SEQ, "repeticion rechazada (E_SEQ)");

    mc_capsule_ctx_t no_key = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", grammar, NULL, pk_a);
    CHECK(mc_capsule_seal(&no_key, 1, msg, sizeof msg, bad, sizeof bad) == 0, "un receptor no puede sellar: no tiene semilla");

/* Sella una cápsula nueva para el slot 0, aplica `mutation` y exige `expect` al abrirla. */
#define NEG(mutation, expect, name) do { \
        mc_capsule_ctx_t t2 = endpoint("sotos/pd/mercury_gate", "sotos/slot/0", grammar, seed_a, pk_a); \
        mc_capsule_ctx_t r2 = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", grammar, NULL, pk_a); \
        size_t m = mc_capsule_seal(&t2, 1, msg, sizeof msg, bad, sizeof bad); \
        mutation; \
        int rc = mc_capsule_open(&r2, bad, m, &payload, &payload_len); \
        if (rc != (expect)) { printf("FALLA: %s: dio %d, se esperaba %d\n", name, rc, (expect)); fails++; } \
    } while (0)

    /* bit flip en el payload o en cualquier parte del encabezado firmado */
    NEG(bad[MC_CAPSULE_HDR + 3] ^= 1, MC_CAP_E_HASH, "payload alterado");
    NEG(bad[9] ^= 1, MC_CAP_E_AUTH, "created_at alterado");
    NEG(bad[24] ^= 1, MC_CAP_E_AUTH, "secuencia alterada");
    NEG(bad[40] ^= 1, MC_CAP_E_AUTH, "origen alterado");
    NEG(bad[70] ^= 1, MC_CAP_E_AUTH, "destino alterado");
    NEG(bad[100] ^= 1, MC_CAP_E_AUTH, "hash de contrato alterado");
    NEG(bad[130] ^= 1, MC_CAP_E_AUTH, "hash de payload alterado");
    NEG(bad[170] ^= 1, MC_CAP_E_AUTH, "firma alterada (R)");
    NEG(bad[200] ^= 1, MC_CAP_E_AUTH, "firma alterada (S)");
    /* forma */
    NEG(bad[0] = 'X', MC_CAP_E_PARSE, "magic alterado");
    NEG(m -= 1, MC_CAP_E_PARSE, "truncada");
    NEG(bad[m] = 0; m += 1, MC_CAP_E_PARSE, "un byte de mas");
    /* una cápsula firmada para el slot 0 no sirve en otro lado */
    NEG(r2 = endpoint("sotos/slot/1", "sotos/pd/mercury_gate", grammar, NULL, pk_a), MC_CAP_E_DST, "otro destino");
    NEG(r2 = endpoint("sotos/slot/0", "sotos/pd/otro", grammar, NULL, pk_a), MC_CAP_E_DST, "otro origen");
    NEG(r2 = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", other_grammar, NULL, pk_a), MC_CAP_E_GRAMMAR, "otro contrato");
    NEG(r2.seq = 5, MC_CAP_E_SEQ, "otra secuencia");
    /* confusión de enlace: firmada con la clave de otro enlace, o verificada con otra pública */
    NEG(r2 = endpoint("sotos/slot/0", "sotos/pd/mercury_gate", grammar, NULL, pk_b), MC_CAP_E_AUTH, "clave publica de otro enlace");
    NEG(t2 = endpoint("sotos/pd/mercury_gate", "sotos/slot/0", grammar, seed_b, pk_b);
        m = mc_capsule_seal(&t2, 1, msg, sizeof msg, bad, sizeof bad), MC_CAP_E_AUTH, "firmada con la semilla de otro enlace");
    /* quien tiene solo la clave pública no puede fabricar una cápsula: una firma en cero no verifica */
    NEG(memset(bad + 160, 0, 64), MC_CAP_E_AUTH, "firma en cero");
    /* control del arnés */
    NEG((void)0, MC_CAP_OK, "control sin mutacion");
}

int main(void)
{
    test_hashes();
    test_ed25519();
    test_capsules();
    printf(fails ? "capsule_test: %d fallas\n"
                 : "capsule_test: ok (hashes, Ed25519 RFC 8032 + maleabilidad, capsulas: 19 negativos y 1 control)\n", fails);
    return fails != 0;
}
