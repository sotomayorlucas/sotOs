/* SPDX-License-Identifier: MIT
 * Prueba de host de mercury/capsules: SHA-256 y HMAC contra vectores publicados,
 * ida y vuelta de una cápsula, y un caso negativo por cada código de rechazo.
 * Cada negativo parte de una cápsula válida y cambia UNA cosa: si el receptor
 * la aceptara, la prueba falla (un control que nunca falla no prueba nada).
 */
#include <stdio.h>
#include <string.h>
#include "sha256.h"
#include "capsule.h"
#include "capsule_key.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s\n", msg); fails++; } } while (0)

static void hex(const uint8_t *b, int n, char *o)
{
    for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]);
}

static mc_capsule_ctx_t mk(const char *self, const char *peer, const uint8_t *gh)
{
    mc_capsule_ctx_t c;
    memset(&c, 0, sizeof c);
    mc_node_id(self, c.self_id);
    mc_node_id(peer, c.peer_id);
    memcpy(c.grammar_hash, gh, 32);
    return c;
}

int main(void)
{
    uint8_t d[32]; char h[65];
    mc_sha256("abc", 3, d); hex(d, 32, h);
    CHECK(!strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256(abc)");
    mc_sha256("", 0, d); hex(d, 32, h);
    CHECK(!strcmp(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256(vacio)");
    mc_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, d); hex(d, 32, h);
    CHECK(!strcmp(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "sha256(56 bytes, dos bloques)");
    static uint8_t big[100000];
    memset(big, 'a', sizeof big);
    mc_sha256_t s; mc_sha256_init(&s);
    for (int i = 0; i < 10; i++) mc_sha256_update(&s, big, sizeof big);
    mc_sha256_final(&s, d); hex(d, 32, h);
    CHECK(!strcmp(h, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "sha256(un millon de 'a')");
    /* RFC 4231, casos 1 y 2 */
    uint8_t k1[20]; memset(k1, 0x0b, 20);
    mc_hmac_sha256(k1, 20, "Hi There", 8, d); hex(d, 32, h);
    CHECK(!strcmp(h, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"), "hmac RFC4231 caso 1");
    mc_hmac_sha256((const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, d); hex(d, 32, h);
    CHECK(!strcmp(h, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), "hmac RFC4231 caso 2");

    uint8_t gh[32]; memset(gh, 0xA5, 32);
    uint8_t gh2[32]; memset(gh2, 0x5A, 32);
    const uint8_t msg[] = { 0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2 };
    uint8_t cap[MC_CAPSULE_MAX], bad[MC_CAPSULE_MAX];
    const uint8_t *p; size_t pl;

    mc_capsule_ctx_t tx = mk("sotos/pd/mercury_gate", "sotos/slot/0", gh);
    mc_capsule_ctx_t rx = mk("sotos/slot/0", "sotos/pd/mercury_gate", gh);
    size_t n = mc_capsule_seal(&tx, 7, msg, sizeof msg, cap, sizeof cap);
    CHECK(n == MC_CAPSULE_HDR + sizeof msg, "seal: longitud");
    CHECK(mc_capsule_open(&rx, cap, n, &p, &pl) == MC_CAP_OK && pl == sizeof msg && !memcmp(p, msg, pl), "ida y vuelta");
    CHECK(mc_capsule_open(&rx, cap, n, &p, &pl) == MC_CAP_E_SEQ, "repeticion debe dar E_SEQ");

    /* negativos: rx2 fresco para cada uno */
#define NEG(mut, expect, name) do { \
        mc_capsule_ctx_t t2 = mk("sotos/pd/mercury_gate", "sotos/slot/0", gh); \
        mc_capsule_ctx_t r2 = mk("sotos/slot/0", "sotos/pd/mercury_gate", gh); \
        size_t m = mc_capsule_seal(&t2, 1, msg, sizeof msg, bad, sizeof bad); \
        mut; \
        int rc = mc_capsule_open(&r2, bad, m, &p, &pl); \
        if (rc != (expect)) { printf("FALLA: %s: dio %d, se esperaba %d\n", name, rc, (expect)); fails++; } \
    } while (0)
    NEG(bad[MC_CAPSULE_HDR + 3] ^= 1, MC_CAP_E_HASH, "payload alterado");
    NEG(bad[24] ^= 1, MC_CAP_E_AUTH, "nonce_seq alterado");
    NEG(bad[100] ^= 1, MC_CAP_E_AUTH, "grammar_hash alterado");
    NEG(bad[170] ^= 1, MC_CAP_E_AUTH, "autenticador alterado");
    NEG(bad[200] = 1, MC_CAP_E_AUTH, "relleno del autenticador no nulo");
    NEG(bad[0] = 'X', MC_CAP_E_PARSE, "magic alterado");
    NEG(m -= 1, MC_CAP_E_PARSE, "truncada");
    NEG(bad[m] = 0; m += 1, MC_CAP_E_PARSE, "byte de mas");
    NEG(r2 = mk("sotos/slot/1", "sotos/pd/mercury_gate", gh), MC_CAP_E_DST, "destino equivocado");
    NEG(r2 = mk("sotos/slot/0", "sotos/pd/otro", gh), MC_CAP_E_DST, "origen equivocado");
    NEG(r2 = mk("sotos/slot/0", "sotos/pd/mercury_gate", gh2), MC_CAP_E_GRAMMAR, "contrato equivocado");
    NEG(r2.seq = 5, MC_CAP_E_SEQ, "secuencia equivocada");
    /* control positivo del propio arnés: sin mutación tiene que pasar */
    NEG((void)0, MC_CAP_OK, "control sin mutacion");

    printf(fails ? "capsule_test: %d fallas\n" : "capsule_test: ok (7 vectores, ida y vuelta, 12 negativos, 1 control)\n", fails);
    return fails != 0;
}
