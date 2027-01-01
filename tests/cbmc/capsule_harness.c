/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para las cápsulas MCP1: mercury/capsules/capsule_open.c, con el reconocedor
 * que comic genera para la gramática, y capsule_seal.c.
 *
 *   HARNESS_OPEN   mc_capsule_open con bytes cualesquiera, de cualquier largo hasta la cota
 *   HARNESS_SEAL   lo que mc_capsule_seal arma, mc_capsule_open lo acepta y devuelve igual
 *
 * La criptografía NO se verifica: Ed25519 y SHA-256 se reemplazan por modelos que comprueban
 * que se los llama sobre memoria válida y devuelven cualquier resultado. Así lo que se afirma
 * vale para todo resultado posible de la firma y del hash, y lo que NO se afirma es que esas
 * dos funciones estén bien: de eso hay vectores publicados en tests/host/capsule_test.c.
 *
 * Qué se comprueba:
 *   M1  ninguna lectura fuera de la cápsula, que es un objeto de su tamaño exacto.
 *   M2  si acepta: el payload es exactamente lo que sigue al encabezado; la firma se verificó
 *       sobre los 160 bytes que tiene que cubrir, con la clave del enlace; el hash se calculó
 *       sobre ese payload y coincide; destino, origen y contrato son los esperados; el número
 *       de secuencia es el que tocaba; y la secuencia avanza en uno.
 *   M3  si rechaza: ni la secuencia ni las salidas cambian. Una cápsula mala no desincroniza
 *       el enlace.
 *   M4  si la firma no verifica, el motivo es ese, sin importar qué diga lo demás.
 *
 * Cota: cápsulas de hasta MC_CAPSULE_MAX + 8 bytes. Las más largas se rechazan por tamaño.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
/* De sha256.c se usa la comparación en tiempo constante, que es la de verdad; su mc_sha256
 * queda con otro nombre y en su lugar va el modelo de abajo. */
#define mc_sha256 mc_sha256_not_modelled
#include "sha256.c"
#undef mc_sha256
#include "capsule.h"
#include "capsule_layout.h"

size_t nondet_size(void);
int nondet_int(void);
uint64_t nondet_u64(void);
uint32_t nondet_u32(void);

/* Lo que los modelos anotan de cada llamada, para compararlo después. */
static struct { bool called; int result; const uint8_t *key, *msg, *sig; size_t len; } verified;
static struct { bool called; const uint8_t *data; size_t len; uint8_t digest[32]; } hashed;
static bool hash_repeats;       /* el segundo hash es de los mismos bytes: tiene que dar lo mismo */

int mc_ed25519_verify(const uint8_t pk[32], const void *msg, size_t len, const uint8_t sig[64])
{
    __CPROVER_assert(__CPROVER_r_ok(pk, 32) && __CPROVER_r_ok(msg, len) && __CPROVER_r_ok(sig, 64), "M1 la firma se busca adentro");
    verified.called = true;
    verified.result = nondet_int();
    verified.key = pk;
    verified.msg = msg;
    verified.sig = sig;
    verified.len = len;
    return verified.result;
}

void mc_sha256(const void *data, size_t len, uint8_t out[32])
{
    __CPROVER_assert(__CPROVER_r_ok(data, len) && __CPROVER_w_ok(out, 32), "M1 el hash se calcula sobre bytes de la capsula");
    uint8_t digest[32];
    if (!hash_repeats) {
        memcpy(hashed.digest, digest, 32);      /* sin inicializar: cualquier valor */
    }
    memcpy(out, hashed.digest, 32);
    hashed.called = true;
    hashed.data = data;
    hashed.len = len;
}

void mc_ed25519_sign(const uint8_t seed[32], const uint8_t pk[32], const void *msg, size_t len, uint8_t sig[64])
{
    __CPROVER_assert(__CPROVER_r_ok(seed, 32) && __CPROVER_r_ok(pk, 32) && __CPROVER_r_ok(msg, len) && __CPROVER_w_ok(sig, 64),
                     "M1 lo que se firma y donde va la firma existen");
    uint8_t any[64];
    memcpy(sig, any, 64);
}

#if defined(HARNESS_OPEN)
int main(void)
{
    mc_capsule_ctx_t rx;                        /* cualquier identidad, contrato y secuencia */
    uint8_t key[32];
    rx.link_public = key;
    size_t inlen = nondet_size();
    __CPROVER_assume(inlen <= MC_CAPSULE_MAX + 8);
    const uint8_t *in = malloc(inlen);
    __CPROVER_assume(in != NULL);
    uint64_t seq = rx.seq;
    const uint8_t *payload = NULL;
    size_t len = 12345, k = nondet_size();
    __CPROVER_assume(k < 32);

    int rc = mc_capsule_open(&rx, in, inlen, &payload, &len);
    if (rc != MC_CAP_OK) {
        __CPROVER_assert(rx.seq == seq && payload == NULL && len == 12345, "M3 un rechazo no cambia nada");
        __CPROVER_assert(verified.called || rc == MC_CAP_E_PARSE || rc == MC_CAP_E_SIZE, "M4 sin forma no se mira la firma");
        __CPROVER_assert(!verified.called || verified.result != 0 || rc == MC_CAP_E_AUTH, "M4 una firma mala es el motivo");
        __CPROVER_assert(inlen <= MC_CAPSULE_MAX || rc == MC_CAP_E_SIZE, "M4 una capsula demasiado larga se rechaza por eso");
        return 0;
    }
    uint64_t got = 0;
    for (unsigned i = 0; i < 8; i++) {
        got |= (uint64_t)in[MC_OFF_SEQ + i] << (8 * i);
    }
    __CPROVER_assert(inlen >= MC_CAPSULE_HDR && payload == in + MC_CAPSULE_HDR && len == inlen - MC_CAPSULE_HDR
                         && len <= MC_CAPSULE_MAX_PAYLOAD, "M2 el payload es lo que sigue al encabezado, entero");
    __CPROVER_assert(verified.called && verified.result != 0 && verified.key == key && verified.msg == in
                         && verified.len == MC_CAPSULE_SIGNED && verified.sig == in + MC_OFF_SIGNATURE,
                     "M2 se verifico la firma de este enlace sobre todo lo que tiene que cubrir");
    __CPROVER_assert(hashed.called && hashed.data == payload && hashed.len == len
                         && hashed.digest[k] == in[MC_OFF_PAYLOAD_HASH + k], "M2 el hash firmado es el de este payload");
    __CPROVER_assert(in[MC_OFF_DST + k] == rx.self_id[k] && in[MC_OFF_SRC + k] == rx.peer_id[k]
                         && in[MC_OFF_GRAMMAR + k] == rx.grammar_hash[k], "M2 es para este extremo, de su par y con su contrato");
    __CPROVER_assert(got == seq && rx.seq == seq + 1, "M2 es la que tocaba, y la proxima es la siguiente");
    return 0;
}

#elif defined(HARNESS_SEAL)
int main(void)
{
    mc_capsule_ctx_t tx, rx;
    uint8_t seed[32], key[32], sent[MC_CAPSULE_MAX_PAYLOAD], capsule[MC_CAPSULE_MAX];
    tx.sign_seed = seed;
    tx.link_public = key;
    rx.link_public = key;
    memcpy(rx.self_id, tx.peer_id, 32);
    memcpy(rx.peer_id, tx.self_id, 32);
    memcpy(rx.grammar_hash, tx.grammar_hash, 32);
    rx.seq = tx.seq;
    uint64_t seq = tx.seq;
    const size_t len = LEN;                     /* run.py recorre los largos */
    size_t cap = nondet_size(), k = nondet_size();
    __CPROVER_assume(cap <= sizeof capsule);

    size_t n = mc_capsule_seal(&tx, nondet_u64(), sent, len, capsule, cap);
    bool fits = len <= MC_CAPSULE_MAX_PAYLOAD && cap >= MC_CAPSULE_HDR + len;
    __CPROVER_assert(n == (fits ? MC_CAPSULE_HDR + len : 0) && tx.seq == seq + (fits ? 1u : 0u),
                     "M2 sella lo que entra, y solo eso gasta un numero de secuencia");
    if (!fits) return 0;
    hash_repeats = true;
    const uint8_t *payload;
    size_t got;
    int rc = mc_capsule_open(&rx, capsule, n, &payload, &got);
    __CPROVER_assert(rc == (verified.result ? MC_CAP_OK : MC_CAP_E_AUTH), "M2 lo sellado se abre, salvo que la firma no verifique");
    if (rc == MC_CAP_OK && k < len) {
        __CPROVER_assert(got == len && payload[k] == sent[k] && rx.seq == tx.seq, "M2 y trae lo que se mando");
    }
    return 0;
}

#else
#error "elegir un arnes: -DHARNESS_OPEN o -DHARNESS_SEAL"
#endif
