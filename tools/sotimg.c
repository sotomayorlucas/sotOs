/* SPDX-License-Identifier: MIT
 * sotimg · firma la imagen de un programa invitado (sot/image.h). Corre en el
 * host, donde se construye el sistema.
 *
 * Es el único programa que incluye la semilla `images`: ningún PD la tiene, así
 * que nada de lo que corre en sotOs puede firmar una imagen.
 *
 * uso: sotimg <slot> <version> <programa> <salida>
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sot/image.h>
#include "ed25519.h"
#include "images_sk.h"
#include "sha256.h"

static int complain(const char *what, const char *name)
{
    fprintf(stderr, "sotimg: %s %s\n", what, name);
    return 1;
}

int main(int argc, char **argv)
{
    static uint8_t image[SOT_IMAGE_MAX + 1];
    uint8_t message[sizeof SOT_IMAGE_DOMAIN + SOT_IMAGE_SIGNED];
    sot_image_hdr_t h = { .magic = SOT_IMAGE_MAGIC };
    if (argc != 5) return complain("uso:", "sotimg <slot> <version> <programa> <salida>");
    FILE *in = fopen(argv[3], "rb");
    if (!in) return complain("no puedo leer", argv[3]);
    size_t len = fread(image, 1, sizeof image, in);
    fclose(in);
    if (len == 0 || len + sizeof h > SOT_IMAGE_MAX) return complain("no entra en una imagen (64 KiB con su cabecera):", argv[3]);
    h.slot = (uint32_t)strtoul(argv[1], NULL, 10);
    h.version = (uint32_t)strtoul(argv[2], NULL, 10);
    h.len = (uint32_t)len;
    mc_sha256(image, len, h.sha256);
    memcpy(message, SOT_IMAGE_DOMAIN, sizeof SOT_IMAGE_DOMAIN);
    memcpy(message + sizeof SOT_IMAGE_DOMAIN, &h, SOT_IMAGE_SIGNED);
    mc_ed25519_sign(MC_LINK_SEED, MC_LINK_PUBLIC, message, sizeof message, h.signature);
    FILE *out = fopen(argv[4], "wb");
    if (!out || fwrite(&h, sizeof h, 1, out) != 1 || fwrite(image, len, 1, out) != 1 || fclose(out) != 0)
        return complain("no puedo escribir", argv[4]);
    return 0;
}
