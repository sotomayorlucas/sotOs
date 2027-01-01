/* SPDX-License-Identifier: MIT
 * zcapture · ver zcapture.h.
 */
#include <sot/zsurface.h>
#include "zcapture.h"

bool zcapture_shows(uint32_t requester_domain, int requester, int owner)
{
    return requester_domain == Z_TRUST_OPERATOR || owner == requester;
}

unsigned zcapture_render(gfx_surf_t *out, const zcap_win_t *wins, int count, uint32_t requester_domain, int requester,
                         const decor_bar_t *bar)
{
    /* Lo que ve cualquiera que no sea el operador en lugar de la barra: sin foco y sin Mercury. */
    static const decor_bar_t decoy_bar = { .status = "", .status_color = DECOR_COL_DIM };
    scene_rect_t all = { 0, 0, out->w, out->h };
    unsigned hidden = 0;
    decor_background(out, all);
    for (int i = 0; i < count; i++) {
        if (!wins[i].visible) continue;
        if (!zcapture_shows(requester_domain, requester, wins[i].client)) {
            hidden++;
            continue;
        }
        decor_window(out, all, &wins[i].look);
    }
    decor_bar(out, all, requester_domain == Z_TRUST_OPERATOR ? bar : &decoy_bar);
    return hidden;
}
