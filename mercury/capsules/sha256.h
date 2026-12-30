/* SPDX-License-Identifier: MIT
 * SHA-256 (FIPS 180-4) y HMAC-SHA-256 (RFC 2104). Escritos para Clementina.
 * El SHA-256 del sotOs anterior (tag archive/pre-clementina: src/sotos/sha256.c) venía de las herramientas de seL4
 * bajo GPL-2.0-only y no se trae al userland MIT. El de MercuriOS está en Rust
 * (mercury/langsec/cvm/sha256.rs) y es el que usa comic-vm.
 * tests/host/capsule_test.c los contrasta con vectores publicados.
 * Las cápsulas se firman con Ed25519 (ed25519.h); HMAC queda como utilidad.
 */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; uint32_t n; } mc_sha256_t;

void mc_sha256_init(mc_sha256_t *s);
void mc_sha256_update(mc_sha256_t *s, const void *data, size_t len);
void mc_sha256_final(mc_sha256_t *s, uint8_t out[32]);
void mc_sha256(const void *data, size_t len, uint8_t out[32]);
void mc_hmac_sha256(const uint8_t *key, size_t keylen, const void *data, size_t len, uint8_t out[32]);
/* Comparación en tiempo constante: 0 si son iguales. */
int mc_ct_diff(const uint8_t *a, const uint8_t *b, size_t n);
