/* SPDX-License-Identifier: MIT
 * Prueba de host de core/image/image_intake.c: qué imágenes de programa acepta
 * un slot (sot/image.h).
 *
 * Arma imágenes con la misma forma que tools/sotimg.c y las entrega de a trozos.
 * Una bien firmada se acepta, con cualquier partición. Se rechazan: la que tiene
 * cambiado un byte (se prueba con CADA byte de la cabecera y del programa), la
 * de otra clave, la de otro slot, la que llega cortada, repetida o desordenada, y
 * la que no puede ser una imagen por su tamaño. Tras un rechazo no queda ninguna
 * disponible: el slot arranca con la del sistema.
 */
#include <stdio.h>
#include <string.h>
#include "ed25519.h"
#include "image_intake.h"
#include "sha256.h"

static int fails;
#define CHECK(c, msg) do { if (!(c)) { printf("FALLA: %s (linea %d)\n", msg, __LINE__); fails++; } } while (0)

#define SLOT 3u
#define PROGRAM 2500u           /* dos trozos y medio */
#define TOTAL ((uint32_t)sizeof(sot_image_hdr_t) + PROGRAM)

static uint8_t seed[32], public_key[32], image[SOT_IMAGE_MAX];
static image_intake_t in;

static void sign(uint32_t slot, uint32_t program_len, const uint8_t *with_seed)
{
    uint8_t message[sizeof SOT_IMAGE_DOMAIN + SOT_IMAGE_SIGNED], pk[32];
    sot_image_hdr_t h = { .magic = SOT_IMAGE_MAGIC, .slot = slot, .version = 7, .len = program_len };
    for (uint32_t i = 0; i < program_len; i++) image[sizeof h + i] = (uint8_t)(i * 31u + (i >> 8));
    mc_sha256(image + sizeof h, program_len, h.sha256);
    memcpy(message, SOT_IMAGE_DOMAIN, sizeof SOT_IMAGE_DOMAIN);
    memcpy(message + sizeof SOT_IMAGE_DOMAIN, &h, SOT_IMAGE_SIGNED);
    mc_ed25519_public_key(with_seed, pk);
    mc_ed25519_sign(with_seed, pk, message, sizeof message, h.signature);
    memcpy(image, &h, sizeof h);
}

/* La entrega entera, en trozos de `step`. Devuelve lo que dijo el último. */
static image_status_t deliver(uint32_t total, uint32_t step)
{
    image_status_t status = IMAGE_MORE;
    for (uint32_t at = 0; at < total && status == IMAGE_MORE; at += step) {
        status = image_receive(&in, at, total, image + at, total - at < step ? total - at : step);
    }
    return status;
}

static bool nothing_ready(void)
{
    size_t len;
    uint32_t version;
    return image_ready(&in, &len, &version) == NULL;
}

static void test_good(void)
{
    static const uint32_t steps[] = { 1, 119, 120, 121, 1000, SOT_IMAGE_CHUNK, TOTAL };
    size_t len = 0;
    uint32_t version = 0;
    CHECK(nothing_ready(), "recien iniciado no hay ninguna");
    for (unsigned i = 0; i < sizeof steps / sizeof steps[0]; i++) {
        CHECK(deliver(TOTAL, steps[i]) == IMAGE_OK, "una imagen bien firmada vale, con cualquier particion");
        const uint8_t *program = image_ready(&in, &len, &version);
        CHECK(program && len == PROGRAM && version == 7 && !memcmp(program, image + sizeof(sot_image_hdr_t), PROGRAM),
              "y lo que se entrega es el programa, con su version");
    }
    image_forget(&in);
    CHECK(nothing_ready(), "olvidada, no hay ninguna");
    sign(SLOT, SOT_IMAGE_MAX - (uint32_t)sizeof(sot_image_hdr_t), seed);
    CHECK(deliver(SOT_IMAGE_MAX, SOT_IMAGE_CHUNK) == IMAGE_OK, "la mas grande que entra tambien vale");
}

static void test_changed(void)
{
    unsigned accepted = 0;
    sign(SLOT, PROGRAM, seed);
    for (uint32_t i = 0; i < TOTAL; i++) {
        image[i] ^= 0x10;
        accepted += deliver(TOTAL, SOT_IMAGE_CHUNK) == IMAGE_OK || !nothing_ready();
        image[i] ^= 0x10;
    }
    CHECK(accepted == 0, "con un byte cambiado, sea cual sea, no vale");
    CHECK(deliver(TOTAL, SOT_IMAGE_CHUNK) == IMAGE_OK, "control: sin cambiar nada, vale");
    image[TOTAL - 1] ^= 1;
    CHECK(deliver(TOTAL, SOT_IMAGE_CHUNK) == IMAGE_E_HASH, "un programa cambiado lo dice el SHA-256");
}

static void test_not_for_me(void)
{
    uint8_t other[32];
    memset(other, 0x44, sizeof other);
    sign(SLOT, PROGRAM, other);
    CHECK(deliver(TOTAL, SOT_IMAGE_CHUNK) == IMAGE_E_SIGNATURE, "firmada con otra clave no vale, aunque su SHA-256 sea el suyo");
    sign(SLOT + 1, PROGRAM, seed);
    CHECK(deliver(TOTAL, SOT_IMAGE_CHUNK) == IMAGE_E_SLOT, "bien firmada, pero para otro slot, no vale");
}

static void test_delivery(void)
{
    sign(SLOT, PROGRAM, seed);
    CHECK(deliver(TOTAL, SOT_IMAGE_CHUNK) == IMAGE_OK, "hay una lista");
    CHECK(image_receive(&in, 0, TOTAL, image, 500) == IMAGE_MORE && nothing_ready(), "al empezar otra, la anterior se olvida");
    CHECK(image_receive(&in, 600, TOTAL, image + 600, 100) == IMAGE_E_ORDER, "un hueco");
    CHECK(image_receive(&in, 500, TOTAL, image + 500, 100) == IMAGE_E_ORDER, "y despues de un error no se retoma");
    CHECK(image_receive(&in, 0, TOTAL, image, 500) == IMAGE_MORE, "se empieza de nuevo");
    CHECK(image_receive(&in, 500, TOTAL + 1, image + 500, 100) == IMAGE_E_ORDER, "el total no cambia en el medio");
    CHECK(image_receive(&in, 0, TOTAL, image, 0) == IMAGE_E_ORDER, "un trozo vacio");
    CHECK(image_receive(&in, 0, TOTAL, image, TOTAL + 1) == IMAGE_E_ORDER, "un trozo mas largo que el total");
    CHECK(image_receive(&in, 0, sizeof(sot_image_hdr_t), image, sizeof(sot_image_hdr_t)) == IMAGE_E_SIZE, "una cabecera sin programa");
    CHECK(image_receive(&in, 0, SOT_IMAGE_MAX + 1, image, 1024) == IMAGE_E_SIZE, "mas de lo que entra");
    CHECK(deliver(TOTAL - 1, SOT_IMAGE_CHUNK) == IMAGE_E_HEADER, "cortada: el largo no es el de la cabecera");
    CHECK(nothing_ready(), "y al final de todo eso no quedo ninguna");
}

int main(void)
{
    memset(seed, 0x33, sizeof seed);
    mc_ed25519_public_key(seed, public_key);
    image_init(&in, SLOT, public_key);
    sign(SLOT, PROGRAM, seed);
    test_good();
    test_changed();
    test_not_for_me();
    test_delivery();
    printf(fails ? "image_test: %d FALLAS\n" : "image_test: ok\n", fails);
    return fails != 0;
}
