/* SPDX-License-Identifier: MIT
 * zclip · z-core: el portapapeles, con su política.
 *
 * Hay un solo portapapeles. Recuerda de qué dominio de confianza es lo copiado.
 * Quien pide pegar lo recibe si es del mismo dominio. Si es de otro, no recibe
 * nada, y el pedido queda a la vista del operador; si el operador lo autoriza
 * con una tecla que atiende z-core (y que ningún cliente puede producir), ESE
 * cliente recibe ESE contenido una vez. Copiar otra cosa anula lo pendiente.
 *
 * A quien se le bloquea se le contesta lo mismo que si no hubiera nada.
 *
 * Lógica pura: sin Microkit y sin memoria dinámica.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <sot/zsurface.h>

#define ZCLIP_NOBODY (-1)

typedef struct zclip {
    int owner;                  /* cliente que copió, o ZCLIP_NOBODY */
    uint32_t owner_domain;
    uint32_t len;
    uint8_t data[Z_CLIP_MAX];
    int pending;                /* cliente de otro dominio que pidió y espera al operador */
    int granted;                /* cliente autorizado para un pegado */
    uint64_t offers, delivered, blocked, authorized, denied;
} zclip_t;

void zclip_init(zclip_t *z);
/* Un cliente copió. Lo que no entra se corta. */
void zclip_offer(zclip_t *z, int client, uint32_t domain, const uint8_t *data, uint32_t len);
/* Un cliente pide pegar. Devuelve cuántos bytes dejó en `out` (0: nada, o bloqueado). */
uint32_t zclip_request(zclip_t *z, int client, uint32_t domain, uint8_t out[Z_CLIP_MAX]);
/* El operador autorizó o negó lo pendiente. false si no había nada pendiente. */
bool zclip_authorize(zclip_t *z);
bool zclip_deny(zclip_t *z);
/* Un cliente desapareció: lo suyo se olvida. */
void zclip_forget(zclip_t *z, int client);
