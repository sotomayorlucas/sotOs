/*
 * daVE · credencial del operador · ver opcred.h para el porque.
 */
#include "opcred.h"
#include <sotos/sha256.h>
#include <string.h>

/* El SALT · publico a proposito (va en el binario).  Su trabajo no es ser
 * secreto: es que el digest guardado no sirva contra OTRA instalacion ni
 * contra una tabla precomputada.  16 bytes fijos. */
static const uint8_t OPCRED_SALT[DAVE_OPCRED_SALT_LEN] = {
    0x8f, 0x2a, 0xd1, 0x64, 0x0b, 0xe7, 0x9c, 0x35,
    0x51, 0xa8, 0x3e, 0xf2, 0x77, 0x1d, 0xc0, 0x46,
};

/* El DIGEST esperado · hash salado e iterado de la contrasena por omision
 * ("sotdeception").  Es un DEFAULT: cambialo por el de tu contrasena con
 * `tools/opcred-gen "<nueva>"` y pega los 32 bytes aca.  El plaintext NO
 * esta en el binario; esto es su hash. */
static const uint8_t OPCRED_EXPECT[SOTOS_SHA256_DIGEST_SIZE] = {
    0x8d, 0xdf, 0x57, 0xb0, 0x00, 0x00, 0x9f, 0xae,
    0x60, 0xc6, 0x02, 0xaf, 0xfc, 0x5b, 0xcd, 0xb9,
    0xac, 0x10, 0xbe, 0xe9, 0x69, 0x8f, 0x49, 0xfb,
    0xbf, 0xb3, 0xef, 0xa4, 0xf7, 0xc4, 0x07, 0x16,
};

void dave_opcred_derive(const char *pw, uint32_t pw_len, uint8_t out[32])
{
    uint8_t h[SOTOS_SHA256_DIGEST_SIZE];
    sotos_sha256_t c;

    /* H_0 = sha256(salt || pw) */
    sotos_sha256_init(&c);
    sotos_sha256_update(&c, OPCRED_SALT, sizeof OPCRED_SALT);
    sotos_sha256_update(&c, pw, pw_len);
    sotos_sha256_final(&c, h);

    /* H_i = sha256(H_{i-1} || salt) · encarece el ataque offline */
    for (uint32_t i = 0; i < DAVE_OPCRED_ITERS; ++i) {
        sotos_sha256_init(&c);
        sotos_sha256_update(&c, h, sizeof h);
        sotos_sha256_update(&c, OPCRED_SALT, sizeof OPCRED_SALT);
        sotos_sha256_final(&c, h);
    }
    memcpy(out, h, sizeof h);

    /* No dejar el ultimo hash en la pila mas de lo necesario. */
    volatile uint8_t *z = (volatile uint8_t *)h;
    for (size_t i = 0; i < sizeof h; ++i) z[i] = 0;
}

/* Compara n bytes SIN cortar temprano · la latencia no revela cuantos acerto. */
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

int dave_opcred_verify(const char *pw, uint32_t pw_len)
{
    uint8_t h[SOTOS_SHA256_DIGEST_SIZE];
    dave_opcred_derive(pw, pw_len, h);
    int ok = ct_equal(h, OPCRED_EXPECT, sizeof h);
    volatile uint8_t *z = (volatile uint8_t *)h;
    for (size_t i = 0; i < sizeof h; ++i) z[i] = 0;
    return ok;
}
