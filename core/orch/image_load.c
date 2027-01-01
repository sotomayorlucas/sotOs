/* SPDX-License-Identifier: MIT
 * image_load · ver image_load.h.
 */
#include <string.h>
#include <sot/fs_ctl.h>
#include <sot/image.h>
#include "image_load.h"

static struct {
    orch_peer_t *slot, *fs;     /* slot == NULL: no hay ninguna carga en curso */
    char name[SOT_FS_NAME_MAX + 1];
    uint32_t index;             /* el trozo en curso */
    uint32_t total;             /* bytes del blob, según el primer trozo */
    uint32_t awaited;           /* el pedido cuya respuesta se espera */
    bool at_slot;               /* ese pedido se le hizo al slot, y no a sotfs */
} load;

static bool ask_chunk(void)
{
    load.at_slot = false;
    load.awaited = load.fs->next_seq + 1;
    return orch_request_data(load.fs, SOT_CTL_FS_CHUNK, load.index, 0, load.name, (uint32_t)strlen(load.name));
}

static bool give_chunk(const uint8_t *bytes, uint32_t len)
{
    load.at_slot = true;
    load.awaited = load.slot->next_seq + 1;
    return orch_request_data(load.slot, SOT_CTL_SLOT_IMAGE, load.index * SOT_IMAGE_CHUNK, load.total, bytes, len);
}

const char *image_load_start(const char *slot_alias, const char *name)
{
    size_t n = strlen(name);
    if (load.slot) return "ya hay una carga en curso";
    load.fs = orch_peer("fs");
    if (!load.fs) return "sin sotfs no hay de donde cargar";
    if (n == 0 || n > SOT_FS_NAME_MAX) return "nombre de blob invalido";
    orch_peer_t *slot = orch_peer(slot_alias);
    if (!slot) return "sin capacidad para ese slot";
    memcpy(load.name, name, n + 1);
    load.index = load.total = 0;
    if (!ask_chunk()) return "el canal de sotfs esta lleno";
    load.slot = slot;
    return NULL;
}

void image_load_abandon(void) { load.slot = NULL; }

static image_load_step_t finish(void)
{
    load.slot = NULL;
    return IMAGE_LOAD_DONE;
}

static image_load_step_t finish_because(sot_ctl_resp_t *r, const char *why)
{
    r->status = SOT_CTL_EINVAL;
    r->len = (uint32_t)strlen(why);
    memcpy(r->text, why, r->len);
    return finish();
}

/* sotfs contesta el largo del blob (u32) y el trozo. */
static image_load_step_t chunk_arrived(sot_ctl_resp_t *r)
{
    uint32_t total;
    if (r->status != SOT_CTL_OK) return finish();
    if (r->len <= sizeof total || r->len > sizeof total + SOT_IMAGE_CHUNK) return finish_because(r, "sotfs contesto algo sin sentido");
    memcpy(&total, r->text, sizeof total);
    if (load.index != 0 && total != load.total) return finish_because(r, "el blob cambio durante la carga");
    load.total = total;
    if (!give_chunk((const uint8_t *)r->text + sizeof total, r->len - (uint32_t)sizeof total))
        return finish_because(r, "el canal del slot esta lleno");
    return IMAGE_LOAD_GOING;
}

image_load_step_t image_load_step(orch_peer_t *p, sot_ctl_resp_t *r)
{
    if (!load.slot || p != (load.at_slot ? load.slot : load.fs) || r->op == SOT_CTL_EVENT || r->seq != load.awaited) return IMAGE_LOAD_NOT_MINE;
    if (!load.at_slot) return chunk_arrived(r);
    load.index++;
    if (r->status != SOT_CTL_OK || (uint64_t)load.index * SOT_IMAGE_CHUNK >= load.total) return finish();
    return ask_chunk() ? IMAGE_LOAD_GOING : finish_because(r, "el canal de sotfs esta lleno");
}
