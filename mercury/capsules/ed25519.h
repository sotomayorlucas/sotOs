/* SPDX-License-Identifier: MIT
 * Ed25519 (RFC 8032) y SHA-512 (FIPS 180-4), para las cápsulas de Mercury.
 *
 * C11 freestanding, sin asignación dinámica, sin tablas dependientes de
 * secretos y sin ramas ni índices que dependan de bits de la clave privada:
 * la multiplicación escalar es una escalera con intercambio condicional por
 * máscara. El diseño (elementos del campo como 16 limbs de 16 bits en int64,
 * reducción perezosa) es el de TweetNaCl (dominio público, Bernstein et al.);
 * el código se reescribió para leerse.
 *
 * Límites: no se auditó contra canales laterales más allá de lo anterior, no
 * hay verificación por lotes y la firma es determinista (RFC 8032), así que
 * NO usa ni necesita una fuente de entropía.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct mc_sha512 {
    uint64_t h[8];
    uint8_t buf[128];
    uint64_t len;
    uint32_t n;
} mc_sha512_t;

void mc_sha512_init(mc_sha512_t *s);
void mc_sha512_update(mc_sha512_t *s, const void *data, size_t len);
void mc_sha512_final(mc_sha512_t *s, uint8_t out[64]);

#define MC_ED25519_SEED 32
#define MC_ED25519_PUBLIC 32
#define MC_ED25519_SIGNATURE 64

/* Deriva la clave pública de una semilla de 32 bytes. */
void mc_ed25519_public_key(const uint8_t seed[32], uint8_t pk[32]);

/* Firma `msg`. Necesita la semilla y la clave pública que le corresponde. */
void mc_ed25519_sign(const uint8_t seed[32], const uint8_t pk[32], const void *msg, size_t len, uint8_t sig[64]);

/* 1 si la firma es válida para (pk, msg); 0 si no. */
int mc_ed25519_verify(const uint8_t pk[32], const void *msg, size_t len, const uint8_t sig[64]);
