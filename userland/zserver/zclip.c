/* SPDX-License-Identifier: MIT
 * zclip · ver zclip.h.
 */
#include <string.h>
#include "zclip.h"

void zclip_init(zclip_t *z)
{
    memset(z, 0, sizeof *z);
    z->owner = z->pending = z->granted = ZCLIP_NOBODY;
}

void zclip_offer(zclip_t *z, int client, uint32_t domain, const uint8_t *data, uint32_t len)
{
    z->owner = client;
    z->owner_domain = domain;
    z->len = len < Z_CLIP_MAX ? len : Z_CLIP_MAX;
    memcpy(z->data, data, z->len);
    z->pending = z->granted = ZCLIP_NOBODY;         /* lo autorizado era para lo anterior */
    z->offers++;
}

uint32_t zclip_request(zclip_t *z, int client, uint32_t domain, uint8_t out[Z_CLIP_MAX])
{
    if (z->owner == ZCLIP_NOBODY || z->len == 0) return 0;
    bool same = domain == z->owner_domain;
    if (!same && z->granted != client) {
        z->pending = client;
        z->blocked++;
        return 0;
    }
    if (!same) {
        z->granted = ZCLIP_NOBODY;                  /* una vez */
    }
    memcpy(out, z->data, z->len);
    z->delivered++;
    return z->len;
}

bool zclip_authorize(zclip_t *z)
{
    if (z->pending == ZCLIP_NOBODY) return false;
    z->granted = z->pending;
    z->pending = ZCLIP_NOBODY;
    z->authorized++;
    return true;
}

bool zclip_deny(zclip_t *z)
{
    if (z->pending == ZCLIP_NOBODY) return false;
    z->pending = ZCLIP_NOBODY;
    z->denied++;
    return true;
}

void zclip_forget(zclip_t *z, int client)
{
    if (z->owner == client) {
        z->owner = ZCLIP_NOBODY;
        z->len = 0;
        z->pending = z->granted = ZCLIP_NOBODY;
    }
    if (z->pending == client) z->pending = ZCLIP_NOBODY;
    if (z->granted == client) z->granted = ZCLIP_NOBODY;
}
