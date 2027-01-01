/* SPDX-License-Identifier: MIT
 * image_intake · ver image_intake.h.
 */
#include <string.h>
#include "ed25519.h"
#include "image_intake.h"
#include "sha256.h"

void image_init(image_intake_t *in, uint32_t slot, const uint8_t public_key[32])
{
    in->slot = slot;
    in->public_key = public_key;
    image_forget(in);
}

void image_forget(image_intake_t *in)
{
    in->total = in->have = 0;
    in->ready = false;
}

static image_status_t give_up(image_intake_t *in, image_status_t why)
{
    image_forget(in);
    return why;
}

static bool signature_ok(const image_intake_t *in, const sot_image_hdr_t *h)
{
    uint8_t message[sizeof SOT_IMAGE_DOMAIN + SOT_IMAGE_SIGNED];
    memcpy(message, SOT_IMAGE_DOMAIN, sizeof SOT_IMAGE_DOMAIN);
    memcpy(message + sizeof SOT_IMAGE_DOMAIN, h, SOT_IMAGE_SIGNED);
    return mc_ed25519_verify(in->public_key, message, sizeof message, h->signature) == 1;
}

/* Llegó entera: ¿vale? */
static image_status_t judge(const image_intake_t *in)
{
    sot_image_hdr_t h;
    uint8_t digest[32];
    memcpy(&h, in->bytes, sizeof h);
    if (memcmp(h.magic, SOT_IMAGE_MAGIC, sizeof h.magic) || h._rsvd != 0 || h.len != in->total - sizeof h) return IMAGE_E_HEADER;
    if (h.slot != in->slot) return IMAGE_E_SLOT;
    if (!signature_ok(in, &h)) return IMAGE_E_SIGNATURE;
    mc_sha256(in->bytes + sizeof h, h.len, digest);
    return memcmp(digest, h.sha256, sizeof digest) ? IMAGE_E_HASH : IMAGE_OK;
}

image_status_t image_receive(image_intake_t *in, uint32_t at, uint32_t total, const uint8_t *chunk, uint32_t len)
{
    if (at == 0) {
        image_forget(in);
        in->total = total;
    }
    if (total <= sizeof(sot_image_hdr_t) || total > sizeof in->bytes) return give_up(in, IMAGE_E_SIZE);
    if (in->ready || total != in->total || at != in->have || len == 0 || len > total - at) return give_up(in, IMAGE_E_ORDER);
    memcpy(in->bytes + at, chunk, len);
    in->have += len;
    if (in->have < total) return IMAGE_MORE;
    image_status_t verdict = judge(in);
    if (verdict != IMAGE_OK) return give_up(in, verdict);
    in->ready = true;
    return IMAGE_OK;
}

const uint8_t *image_ready(const image_intake_t *in, size_t *len, uint32_t *version)
{
    sot_image_hdr_t h;
    if (!in->ready) return NULL;
    memcpy(&h, in->bytes, sizeof h);
    *len = h.len;
    *version = h.version;
    return in->bytes + sizeof h;
}

const char *image_why(image_status_t status)
{
    switch (status) {
    case IMAGE_OK:          return "la imagen vale";
    case IMAGE_MORE:        return "faltan trozos";
    case IMAGE_E_ORDER:     return "la imagen no llego en orden";
    case IMAGE_E_SIZE:      return "eso no mide lo que una imagen";
    case IMAGE_E_HEADER:    return "eso no es una imagen firmada";
    case IMAGE_E_SLOT:      return "esa imagen se firmo para otro slot";
    case IMAGE_E_SIGNATURE: return "la firma de la imagen NO vale: no se carga";
    case IMAGE_E_HASH:      return "el SHA-256 del programa NO es el que se firmo: no se carga";
    }
    return "?";
}
