/* SPDX-License-Identifier: MIT
 * zscene · ver zscene.h.
 */
#include <string.h>
#include "zscene.h"

#ifndef ZSC_LOAD
#define ZSC_LOAD(field) __atomic_load_n(&(field), __ATOMIC_ACQUIRE)
#endif
#define READ_TRIES 4

bool zsc_read(const z_scene_t *shared, z_scene_t *mine)
{
    for (int attempt = 0; attempt < READ_TRIES; attempt++) {
        uint32_t before = ZSC_LOAD(shared->seq);
        if (before & 1u) continue;                      /* a medio escribir */
        memcpy(mine, shared, sizeof *mine);
        if (ZSC_LOAD(shared->seq) == before) {
            mine->seq = before;
            return true;
        }
    }
    return false;
}

static bool in_range(int32_t v, int32_t lo, int32_t hi)
{
    return v >= lo && v <= hi;
}

static bool rect_ok(const z_scene_entry_t *e)
{
    return in_range(e->x, -ZSC_POS_MAX, ZSC_POS_MAX) && in_range(e->y, -ZSC_POS_MAX, ZSC_POS_MAX) && in_range(e->w, ZSC_W_MIN, ZSC_SIDE_MAX)
           && in_range(e->h, ZSC_H_MIN, ZSC_SIDE_MAX);
}

static int surface_of(const uint32_t gid_of[SCENE_MAX_WIN], uint32_t gid)
{
    for (int i = 0; gid != 0 && i < SCENE_MAX_WIN; i++) {
        if (gid_of[i] == gid) return i;
    }
    return -1;
}

void zsc_apply(scene_t *view, const z_scene_t *mine, const uint32_t gid_of[SCENE_MAX_WIN], uint32_t wm_flags[SCENE_MAX_WIN],
               zsc_result_t *result)
{
    uint32_t order[SCENE_MAX_WIN];
    uint32_t count = mine->count < Z_SCENE_MAX ? mine->count : Z_SCENE_MAX;
    *result = (zsc_result_t){ 0 };
    for (int i = 0; i < SCENE_MAX_WIN; i++) {
        view->win[i] = (scene_win_t){ 0 };
    }
    view->nz = 0;
    view->focus = -1;
    view->drag = -1;
    for (uint32_t k = 0; k < count; k++) {
        const z_scene_entry_t *e = &mine->entry[k];
        int id = surface_of(gid_of, e->gid);
        if (id < 0 || view->win[id].used || !rect_ok(e)) {
            result->rejected++;
            continue;
        }
        view->win[id] = (scene_win_t){ .used = true, .visible = (e->flags & Z_WIN_VISIBLE) != 0, .focusable = true,
                                       .outer = { e->x, e->y, e->w, e->h } };
        wm_flags[id] = e->flags;
        /* Inserción ordenada por z_order; a igual valor, el que llegó primero queda abajo. */
        int at = view->nz;
        while (at > 0 && order[at - 1] > e->z_order) {
            view->z[at] = view->z[at - 1];
            order[at] = order[at - 1];
            at--;
        }
        view->z[at] = id;
        order[at] = e->z_order;
        view->nz++;
        result->placed++;
    }
    int focus = surface_of(gid_of, mine->focus_gid);
    if (focus >= 0 && view->win[focus].used && view->win[focus].visible) {
        view->focus = focus;
    }
}

void zsc_remove(scene_t *view, int id)
{
    if (id < 0 || id >= SCENE_MAX_WIN || !view->win[id].used) return;
    int n = 0;
    for (int i = 0; i < view->nz; i++) {
        if (view->z[i] != id) {
            view->z[n++] = view->z[i];
        }
    }
    view->nz = n;
    view->win[id] = (scene_win_t){ 0 };
    if (view->focus == id) {
        view->focus = -1;
    }
}
