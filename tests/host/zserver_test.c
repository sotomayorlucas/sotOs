/* SPDX-License-Identifier: MIT
 * Prueba de host de la lógica pura de Z Server (userland/zserver/).
 *
 *  - zsurface: qué descripciones de superficie acepta z-core, campo por campo, y
 *    que lo aceptado nunca deja un píxel fuera de la región del cliente. Con una
 *    página que cambia entre lecturas, lo validado sigue siendo la copia.
 *  - zscene: qué hace z-core con una escena de z-wm, incluida una hostil.
 *  - wm: la política. El mismo mosaico, foco, arrastre y overlay que tenía el
 *    compositor de v1.0; escritorios; y que un z-wm reiniciado, al que se le
 *    cuentan las ventanas con el lugar que tenían, publica la misma escena.
 *  - mecanismo y política juntos, por las mismas estructuras que cruzan entre
 *    los dos PDs: lo que z-wm propone, z-core lo adopta tal cual.
 *  - zclip: el portapapeles no cruza de dominio sin el operador.
 *  - zcapture: la captura que recibe un invitado no tiene un solo píxel del
 *    operador ni de otro slot, y la del operador los tiene todos.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wm.h"
#include "zcapture.h"
#include "zclip.h"
#include "zscene.h"
#include "zsurface.h"

static int fails, checks;
#define CHECK(c, msg) do { checks++; if (!(c)) { printf("FALLA: %s (linea %d)\n", msg, __LINE__); fails++; } } while (0)

#define FRAME 0x400000u

/* ------------------------------------------------------------------ */
/* zsurface                                                            */
/* ------------------------------------------------------------------ */

static z_surface_ctrl_t good_surface(void)
{
    return (z_surface_ctrl_t){ .surface_id = 8, .num_bufs = 2, .buf_offset = { 0, 0x200000 }, .width = 640, .height = 400,
                               .stride = 2560, .format = Z_FORMAT_XRGB8888, .active_buf_idx = 1, .damage_w = 640, .damage_h = 400,
                               .commit_seq = 7 };
}

static void test_surface(void)
{
    zs_snap_t snap;
    z_surface_ctrl_t s = good_surface();
    CHECK(zs_snapshot(&s, FRAME, &snap) == ZS_OK && snap.offset == 0x200000 && snap.width == 640 && snap.commit_seq == 7,
          "una superficie bien descrita vale, y el offset es el del buffer activo");
    struct { const char *what; zs_status_t want; z_surface_ctrl_t s; } bad[16];
    int n = 0;
#define BAD(text, status, change) do { bad[n].what = text; bad[n].want = status; bad[n].s = good_surface(); { z_surface_ctrl_t *p = &bad[n].s; change; } n++; } while (0)
    BAD("lugar libre", ZS_E_FREE, p->surface_id = 0);
    BAD("sin buffers", ZS_E_BUFS, p->num_bufs = 0);
    BAD("demasiados buffers", ZS_E_BUFS, p->num_bufs = 5);
    BAD("indice igual a la cantidad", ZS_E_INDEX, p->active_buf_idx = 2);
    BAD("indice enorme", ZS_E_INDEX, p->active_buf_idx = 0xffffffffu);
    BAD("formato desconocido", ZS_E_FORMAT, p->format = 7);
    BAD("ancho cero", ZS_E_SIZE, p->width = 0);
    BAD("alto enorme", ZS_E_SIZE, p->height = 4097);
    BAD("stride menor que el ancho", ZS_E_STRIDE, p->stride = 2556);
    BAD("stride desalineado", ZS_E_STRIDE, p->stride = 2562);
    BAD("stride enorme", ZS_E_STRIDE, p->stride = 0x80000000u);
    BAD("offset desalineado", ZS_E_BOUNDS, p->buf_offset[1] = 0x200002);
    BAD("el buffer termina un byte despues de la region", ZS_E_BOUNDS, p->buf_offset[1] = FRAME - 2560 * 400 + 4);
    BAD("offset que da la vuelta", ZS_E_BOUNDS, p->buf_offset[1] = 0xfffffffcu);
    BAD("alto por stride mas grande que la region", ZS_E_BOUNDS, (p->height = 4096, p->stride = 16384, p->width = 4096));
    for (int i = 0; i < n; i++) {
        zs_status_t got = zs_snapshot(&bad[i].s, FRAME, &snap);
        if (got != bad[i].want) printf("  %s: dio %s\n", bad[i].what, zs_why(got));
        CHECK(got == bad[i].want, "cada descripcion imposible se rechaza por lo suyo");
    }
    s = good_surface();
    s.buf_offset[1] = FRAME - 2560 * 400;
    CHECK(zs_snapshot(&s, FRAME, &snap) == ZS_OK, "justo al final de la region, entra");
    s.damage_x = 600;
    s.damage_w = 5000;
    s.damage_y = 9999;
    CHECK(zs_snapshot(&s, FRAME, &snap) == ZS_OK && snap.damage_x == 600 && snap.damage_w == 40 && snap.damage_y == 400 && snap.damage_h == 0,
          "un dano que se pasa se recorta a la superficie");

    /* Barrido: lo aceptado siempre cabe. */
    unsigned accepted = 0, wrong = 0;
    uint32_t seed = 12345;
    for (int i = 0; i < 200000; i++) {
        uint32_t r[8];
        for (int k = 0; k < 8; k++) {
            seed = seed * 1664525u + 1013904223u;
            r[k] = seed >> 8;
        }
        z_surface_ctrl_t t = { .surface_id = 1 + (r[0] & 3), .num_bufs = r[1] % 6, .buf_offset = { r[2] % (FRAME + 64), (r[3] % FRAME) & ~3u, 0, FRAME },
                               .width = r[4] % 5000, .height = r[5] % 5000, .stride = (r[6] % 20000) & (i & 1 ? ~0u : ~3u),
                               .format = r[7] % 3, .active_buf_idx = r[7] % 5 };
        if (i % 3 == 0) { t.width = 1 + r[4] % 800; t.height = 1 + r[5] % 600; t.stride = t.width * 4; t.num_bufs = 1 + r[1] % 4; t.format = r[7] & 1; t.active_buf_idx = r[7] % t.num_bufs; }
        if (zs_snapshot(&t, FRAME, &snap) != ZS_OK) continue;
        accepted++;
        wrong += (uint64_t)snap.offset + (uint64_t)snap.stride * snap.height > FRAME || snap.active_buf_idx >= snap.num_bufs
                 || snap.stride < snap.width * 4 || snap.offset != t.buf_offset[snap.active_buf_idx];
    }
    CHECK(accepted > 1000 && wrong == 0, "de 200.000 descripciones al azar, toda la que se acepta cabe en la region");

    z_client_ctrl_t page;
    memset(&page, 0, sizeof page);
    page.surface[2] = good_surface();
    CHECK(zs_find(&page, 8, FRAME, &snap) == -1, "una pagina sin su marca no se mira");
    page.magic = Z_SURFACE_MAGIC;
    CHECK(zs_find(&page, 8, FRAME, &snap) == 2 && zs_find(&page, 9, FRAME, &snap) == -1 && zs_find(&page, 0, FRAME, &snap) == -1,
          "se encuentra la superficie por su id, y solo esa");
    page.surface[2].active_buf_idx = 9;
    CHECK(zs_find(&page, 8, FRAME, &snap) == -1, "y si su descripcion no vale, no hay superficie");
}

/* ------------------------------------------------------------------ */
/* wm, y wm con zscene                                                 */
/* ------------------------------------------------------------------ */

#define W 1280
#define H 800
enum { TERM = 0, SLOT0 = 4, MERCUI = 8, LAUNCHER = 12, DEMO = 16, DEMO2 = 17, SLOT2 = 20, HAVOC = 24 };

static uint32_t next_seq;
static uint32_t gid_of[SCENE_MAX_WIN];

static z_wm_event_t event(uint16_t type)
{
    return (z_wm_event_t){ .seq = ++next_seq, .epoch = 1, .type = type };
}

static void send(wm_t *w, z_wm_event_t e)
{
    wm_event(w, &e);
}

static void add(wm_t *w, int id, uint16_t trust, uint32_t role, int fw, int fh)
{
    z_wm_event_t e = event(Z_EV_SURFACE);
    gid_of[id] = 0x100u + (uint32_t)id;
    e.gid = gid_of[id];
    e.order = (uint32_t)id;
    e.trust_domain = trust;
    e.a = role;
    e.w = fw;
    e.h = fh;
    send(w, e);
}

static void shortcut(wm_t *w, uint32_t key, uint32_t arg)
{
    z_wm_event_t e = event(Z_EV_SHORTCUT);
    e.a = key;
    e.b = arg;
    send(w, e);
}

static void press(wm_t *w, int x, int y)
{
    z_wm_event_t e = event(Z_EV_PRESS);
    e.x = x;
    e.y = y;
    send(w, e);
}

/* El escritorio de siempre: terminal a la izquierda, cuatro a la derecha, una flotante. */
static void desktop(wm_t *w)
{
    z_wm_event_t reset = event(Z_EV_RESET);
    memset(gid_of, 0, sizeof gid_of);
    wm_init(w);
    reset.a = W;
    reset.b = H;
    send(w, reset);
    add(w, TERM, Z_TRUST_OPERATOR, Z_ROLE_TILED, 0, 0);
    add(w, SLOT0, Z_TRUST_LUCAS, Z_ROLE_TILED, 0, 0);
    add(w, MERCUI, Z_TRUST_OPERATOR, Z_ROLE_TILED, 0, 0);
    add(w, LAUNCHER, Z_TRUST_OPERATOR, Z_ROLE_TILED, 0, 0);
    z_wm_event_t role = event(Z_EV_ROLE);
    role.gid = gid_of[LAUNCHER];
    role.a = Z_ROLE_OVERLAY;
    send(w, role);
    add(w, DEMO, Z_TRUST_SOTHYPER, Z_ROLE_TILED, 0, 0);
    add(w, DEMO2, Z_TRUST_SOTHYPER, Z_ROLE_FLOATING, 0, 0);
    add(w, SLOT2, Z_TRUST_LUCAS, Z_ROLE_TILED, 0, 0);
}

/* Lo que hace z-core con lo que publica z-wm: lo lee de la página y arma su vista. */
static void core_view(const wm_t *w, scene_t *view, uint32_t flags[SCENE_MAX_WIN], zsc_result_t *res)
{
    static z_scene_t shared;
    z_scene_t scene, mine;
    wm_scene(w, &scene);
    wm_publish(&shared, &scene);
    scene_init(view, W, H);
    CHECK(zsc_read(&shared, &mine), "la escena publicada se lee entera");
    zsc_apply(view, &mine, gid_of, flags, res);
}

static const z_scene_entry_t *entry_of(const z_scene_t *s, uint32_t gid)
{
    for (uint32_t i = 0; i < s->count; i++) {
        if (s->entry[i].gid == gid) return &s->entry[i];
    }
    return NULL;
}

static bool rect_is(const scene_t *v, int id, int x, int y, int w, int h)
{
    scene_rect_t r = v->win[id].outer;
    return v->win[id].used && r.x == x && r.y == y && r.w == w && r.h == h;
}

static void test_policy(void)
{
    static wm_t w;
    scene_t view;
    uint32_t flags[SCENE_MAX_WIN];
    zsc_result_t res;
    desktop(&w);
    core_view(&w, &view, flags, &res);
    CHECK(res.placed == 7 && res.rejected == 0, "z-core adopta las siete ventanas que z-wm propone");
    CHECK(rect_is(&view, TERM, 0, 24, 648, 776) && rect_is(&view, SLOT0, 648, 24, 632, 194) && rect_is(&view, MERCUI, 648, 218, 632, 194)
              && rect_is(&view, DEMO, 648, 412, 632, 194) && rect_is(&view, SLOT2, 648, 606, 632, 194),
          "el mosaico es el de v1.0: la terminal a la izquierda y las demas apiladas a la derecha");
    CHECK(rect_is(&view, DEMO2, 240, 324, 368, 264) && view.win[DEMO2].visible && view.z[view.nz - 1] == LAUNCHER,
          "la segunda ventana de un cliente flota, donde flotaba en v1.0; arriba de todo queda el overlay");
    CHECK(view.win[LAUNCHER].used && !view.win[LAUNCHER].visible, "el lanzador es un overlay y arranca oculto");
    CHECK(view.focus == TERM, "el foco es de la primera ventana que aparecio");

    zsc_result_t ignore;
    press(&w, 700, 300);                                    /* el contenido de mercury-ui */
    core_view(&w, &view, flags, &ignore);
    CHECK(view.focus == MERCUI, "un clic en otra ventana le da el foco");
    press(&w, 300, 334);                                    /* la barra de titulo de la flotante */
    z_wm_event_t move = event(Z_EV_MOTION);
    move.x = 500;
    move.y = 454;
    send(&w, move);
    send(&w, event(Z_EV_RELEASE));
    core_view(&w, &view, flags, &ignore);
    CHECK(view.focus == DEMO2 && rect_is(&view, DEMO2, 440, 444, 368, 264), "arrastrar de la barra de titulo la mueve, con el foco");
    move = event(Z_EV_MOTION);
    move.x = 900;
    send(&w, move);
    core_view(&w, &view, flags, &ignore);
    CHECK(rect_is(&view, DEMO2, 440, 444, 368, 264), "y soltada, un movimiento mas no la arrastra");

    shortcut(&w, Z_KEY_OVERLAY, 0);
    core_view(&w, &view, flags, &ignore);
    CHECK(view.win[LAUNCHER].visible && view.focus == LAUNCHER && view.z[view.nz - 1] == LAUNCHER, "Super+Space abre el lanzador arriba de todo y con el foco");
    press(&w, 700, 100);
    core_view(&w, &view, flags, &ignore);
    CHECK(view.focus == LAUNCHER, "mientras se ve es modal: un clic afuera no cambia el foco");
    shortcut(&w, Z_KEY_OVERLAY, 0);
    core_view(&w, &view, flags, &ignore);
    CHECK(!view.win[LAUNCHER].visible && view.focus == DEMO2, "al cerrarlo el foco vuelve a quien lo tenia");
    shortcut(&w, Z_KEY_ATTENTION, 0);
    core_view(&w, &view, flags, &ignore);
    CHECK(view.focus == TERM && view.z[view.nz - 2] == TERM, "Super+Esc: el operador con el foco y arriba de todo lo que no es overlay");
    shortcut(&w, Z_KEY_NEXT, 0);
    core_view(&w, &view, flags, &ignore);
    CHECK(view.focus == SLOT0, "Super+Tab pasa a la siguiente");

    z_wm_event_t dead = event(Z_EV_DEAD);
    dead.gid = gid_of[SLOT0];
    send(&w, dead);
    core_view(&w, &view, flags, &ignore);
    CHECK(view.focus == TERM, "si el cliente con foco queda detenido, el foco vuelve al operador");
    z_wm_event_t gone = event(Z_EV_GONE);
    gone.gid = gid_of[DEMO];
    send(&w, gone);
    gid_of[DEMO] = 0;
    core_view(&w, &view, flags, &ignore);
    CHECK(!view.win[DEMO].used && rect_is(&view, SLOT0, 648, 24, 632, 258) && rect_is(&view, SLOT2, 648, 540, 632, 260),
          "cuando una ventana del mosaico se va, las demas se reparten su lugar");
}

static void test_workspaces(void)
{
    static wm_t w;
    scene_t view;
    uint32_t flags[SCENE_MAX_WIN];
    zsc_result_t res;
    desktop(&w);
    press(&w, 700, 100);                                    /* foco en slot0 */
    shortcut(&w, Z_KEY_SEND, 1);                            /* slot0 al escritorio 2 */
    core_view(&w, &view, flags, &res);
    CHECK(view.win[SLOT0].used && !view.win[SLOT0].visible && view.focus == TERM && rect_is(&view, MERCUI, 648, 24, 632, 258),
          "mandar una ventana a otro escritorio la saca de la vista y las demas ocupan su lugar");
    shortcut(&w, Z_KEY_WORKSPACE, 1);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[SLOT0].visible && view.focus == SLOT0 && rect_is(&view, SLOT0, 0, 24, W, 776) && !view.win[TERM].visible,
          "en el otro escritorio esta sola, entera, y con el foco; las del primero no se ven");
    shortcut(&w, Z_KEY_OVERLAY, 0);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[LAUNCHER].visible && view.focus == LAUNCHER, "el lanzador sigue al operador al escritorio en el que este");
    shortcut(&w, Z_KEY_ATTENTION, 0);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[TERM].visible && view.focus == TERM && !view.win[SLOT0].visible && !view.win[LAUNCHER].visible,
          "Super+Esc desde un escritorio sin operador vuelve al que lo tiene");
    CHECK(res.placed == 7, "las ventanas de los escritorios que no se ven siguen en la escena, ocultas");
}

/* Lo que z-core le cuenta a un z-wm recien reiniciado: cada ventana con el lugar que tenia. */
static void restore_into(wm_t *fresh, const z_scene_t *last, const wm_t *old)
{
    z_wm_event_t reset = { .seq = ++next_seq, .epoch = 2, .type = Z_EV_RESET, .a = W, .b = H, .z_order = last->workspace };
    wm_init(fresh);
    wm_event(fresh, &reset);
    for (uint32_t i = 0; i < last->count; i++) {
        const z_scene_entry_t *e = &last->entry[i];
        int id = -1;
        for (int k = 0; k < SCENE_MAX_WIN; k++) {
            if (gid_of[k] == e->gid) id = k;
        }
        z_wm_event_t s = { .seq = ++next_seq, .epoch = 2, .type = Z_EV_SURFACE, .trust_domain = old->trust[id], .gid = e->gid,
                           .order = (uint32_t)id, .x = e->x, .y = e->y, .w = e->w, .h = e->h, .z_order = i,
                           .flags = Z_SURF_RESTORE | (e->gid == last->focus_gid ? Z_SURF_FOCUS : 0), .wm_flags = e->flags };
        wm_event(fresh, &s);
    }
}

static void test_restart(void)
{
    static wm_t w, again;
    z_scene_t before, after;
    desktop(&w);
    press(&w, 300, 334);
    z_wm_event_t move = event(Z_EV_MOTION);
    move.x = 520;
    move.y = 470;
    send(&w, move);
    send(&w, event(Z_EV_RELEASE));
    press(&w, 1000, 430);                                   /* foco en wl_demo, por su barra de titulo */
    send(&w, event(Z_EV_RELEASE));
    shortcut(&w, Z_KEY_SEND, 2);                            /* y al tercer escritorio */
    press(&w, 1000, 100);
    send(&w, event(Z_EV_RELEASE));
    wm_scene(&w, &before);
    CHECK(entry_of(&before, gid_of[DEMO2])->x == 460 && !(entry_of(&before, gid_of[DEMO])->flags & Z_WIN_VISIBLE) && before.focus_gid == gid_of[SLOT0],
          "antes de reiniciar: una flotante movida, una ventana en otro escritorio, el foco en un slot");

    restore_into(&again, &before, &w);
    wm_scene(&again, &after);
    bool same = before.count == after.count && before.focus_gid == after.focus_gid && before.workspace == after.workspace;
    for (uint32_t i = 0; same && i < before.count; i++) {
        const z_scene_entry_t *a = &before.entry[i];
        const z_scene_entry_t *b = entry_of(&after, a->gid);
        same = b && a->x == b->x && a->y == b->y && a->w == b->w && a->h == b->h && a->flags == b->flags;
    }
    CHECK(same && before.count == 7, "un z-wm reiniciado, al que se le cuentan las ventanas como estaban, publica la misma escena");
    CHECK(after.epoch == 2 && again.acked == next_seq, "con el arranque nuevo, y acusando lo que recibio");

    z_wm_event_t stale = { .seq = ++next_seq, .epoch = 1, .type = Z_EV_GONE, .gid = gid_of[TERM] };
    CHECK(wm_event(&again, &stale) == WM_NOTHING && again.gid[TERM] != 0 && again.acked != stale.seq,
          "un evento del arranque anterior se ignora y no se acusa");
    wm_t cold;
    wm_init(&cold);
    z_wm_event_t early = event(Z_EV_SURFACE);
    early.gid = 5;
    CHECK(wm_event(&cold, &early) == WM_NOTHING && cold.gid[0] == 0, "y sin haber recibido el reinicio no se atiende nada");
    z_wm_event_t test = { .seq = ++next_seq, .epoch = 2, .type = Z_EV_TEST, .a = Z_TEST_CRASH };
    CHECK(wm_event(&again, &test) == WM_TEST_CRASH, "el gancho de prueba le pide al PD que falle");

    /* Arrastrar despues de reiniciar anda: no quedo nada a medias. */
    uint32_t demo2 = gid_of[DEMO2];
    z_wm_event_t p = { .seq = ++next_seq, .epoch = 2, .type = Z_EV_PRESS, .x = 700, .y = 470 };     /* su titulo, donde no lo tapa la terminal */
    wm_event(&again, &p);
    z_wm_event_t m = { .seq = ++next_seq, .epoch = 2, .type = Z_EV_MOTION, .x = 620, .y = 400 };
    wm_event(&again, &m);
    wm_scene(&again, &after);
    CHECK(entry_of(&after, demo2)->x == entry_of(&before, demo2)->x - 80 && after.focus_gid == demo2, "y despues de reiniciado sigue haciendo su trabajo");
}

/* Z Server v2 (v1.4): el mosaico y el tamaño, decididos por la política con los mismos eventos. */
static void test_policy_v2(void)
{
    static wm_t w, again;
    scene_t view;
    uint32_t flags[SCENE_MAX_WIN];
    zsc_result_t res;
    z_scene_t before, after;
    desktop(&w);
    core_view(&w, &view, flags, &res);
    scene_rect_t term = view.win[TERM].outer, slot0 = view.win[SLOT0].outer;
    CHECK(term.w == SCENE_LEFT_W && slot0.x == SCENE_LEFT_W, "de arranque, el reparto de siempre");

    /* Super+L: columnas, grilla, y de vuelta. */
    shortcut(&w, Z_KEY_LAYOUT, 0);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[TERM].outer.w == W / 5 && view.win[SLOT0].outer.x == W / 5 && view.win[SLOT0].outer.h == H - SCENE_BAR_H && res.rejected == 0,
          "Super+L: las cinco del mosaico pasan a columnas iguales, y z-core acepta la escena entera");
    shortcut(&w, Z_KEY_LAYOUT, 0);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[TERM].outer.w == W / 3 && view.win[TERM].outer.h == (H - SCENE_BAR_H) / 2 && view.win[SLOT2].outer.y == SCENE_BAR_H + (H - SCENE_BAR_H) / 2,
          "otra vez: grilla de tres columnas y dos filas");
    shortcut(&w, Z_KEY_LAYOUT, 0);
    core_view(&w, &view, flags, &res);
    CHECK(rect_is(&view, TERM, term.x, term.y, term.w, term.h) && rect_is(&view, SLOT0, slot0.x, slot0.y, slot0.w, slot0.h),
          "y otra: vuelve al de arranque, con cada ventana donde estaba");

    /* La división. */
    shortcut(&w, Z_KEY_SPLIT, Z_DIR_RIGHT);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[TERM].outer.w == SCENE_LEFT_W + SCENE_SPLIT_STEP && view.win[SLOT0].outer.x == SCENE_LEFT_W + SCENE_SPLIT_STEP
          && view.win[SLOT0].outer.w == W - SCENE_LEFT_W - SCENE_SPLIT_STEP, "Super+Right corre la division: la principal se agranda y las demas se achican");
    shortcut(&w, Z_KEY_SPLIT, Z_DIR_LEFT);
    shortcut(&w, Z_KEY_SPLIT, Z_DIR_LEFT);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[TERM].outer.w == SCENE_LEFT_W - SCENE_SPLIT_STEP, "y Super+Left, para el otro lado");
    z_scene_t quiet, moved;
    wm_scene(&w, &quiet);
    shortcut(&w, Z_KEY_SPLIT, 7);
    wm_scene(&w, &moved);
    CHECK(!memcmp(&quiet.entry, &moved.entry, sizeof quiet.entry), "una direccion que no existe no mueve nada");

    /* Promover: el foco pasa a wl_demo por su título, y Super+M la hace principal. */
    press(&w, 1000, view.win[DEMO].outer.y + 8);
    send(&w, event(Z_EV_RELEASE));
    scene_rect_t demo = view.win[DEMO].outer, main_place = view.win[TERM].outer;
    shortcut(&w, Z_KEY_MASTER, 0);
    core_view(&w, &view, flags, &res);
    CHECK(rect_is(&view, DEMO, main_place.x, main_place.y, main_place.w, main_place.h) && view.win[TERM].outer.x == main_place.w
          && view.win[TERM].outer.y == SCENE_BAR_H && view.focus == DEMO, "Super+M: la ventana con foco pasa a ser la principal y la terminal, la primera de la pila");
    (void)demo;

    /* Tamaño con el teclado: sale del mosaico, y las demás no saltan. */
    scene_rect_t others[3] = { view.win[TERM].outer, view.win[SLOT0].outer, view.win[SLOT2].outer };
    shortcut(&w, Z_KEY_RESIZE, Z_DIR_LEFT);
    shortcut(&w, Z_KEY_RESIZE, Z_DIR_UP);
    core_view(&w, &view, flags, &res);
    CHECK(view.win[DEMO].outer.w == main_place.w - SCENE_STEP && view.win[DEMO].outer.h == main_place.h - SCENE_STEP && view.win[DEMO].outer.x == main_place.x,
          "Super+Shift+Left y Up: la ventana con foco se achica por su borde derecho y por el de abajo");
    CHECK(rect_is(&view, TERM, others[0].x, others[0].y, others[0].w, others[0].h) && rect_is(&view, SLOT0, others[1].x, others[1].y, others[1].w, others[1].h)
          && rect_is(&view, SLOT2, others[2].x, others[2].y, others[2].w, others[2].h), "y las demas quedan donde estaban");
    shortcut(&w, Z_KEY_TILE, 0);
    core_view(&w, &view, flags, &res);
    CHECK(rect_is(&view, DEMO, main_place.x, main_place.y, main_place.w, main_place.h), "Super+T la devuelve al mosaico, a su lugar");
    shortcut(&w, Z_KEY_TILE, 0);
    shortcut(&w, Z_KEY_LAYOUT, 0);
    core_view(&w, &view, flags, &res);
    CHECK(rect_is(&view, DEMO, main_place.x, main_place.y, main_place.w, main_place.h) && view.win[TERM].outer.w == W / 5,
          "Super+T otra vez la saca: el reparto cambia para las demas y a ella no la toca");
    shortcut(&w, Z_KEY_LAYOUT, 0);
    shortcut(&w, Z_KEY_LAYOUT, 0);
    shortcut(&w, Z_KEY_TILE, 0);

    /* Tamaño con el puntero: el borde derecho de la flotante. */
    core_view(&w, &view, flags, &res);
    scene_rect_t f = view.win[DEMO2].outer;
    press(&w, f.x + 40, f.y + 8);                           /* primero el foco, por el título */
    send(&w, event(Z_EV_RELEASE));
    press(&w, f.x + f.w - 2, f.y + 120);
    z_wm_event_t drag = event(Z_EV_MOTION);
    drag.x = f.x + f.w - 2 + 90;
    drag.y = f.y + 300;
    send(&w, drag);
    send(&w, event(Z_EV_RELEASE));
    core_view(&w, &view, flags, &res);
    CHECK(rect_is(&view, DEMO2, f.x, f.y, f.w + 90, f.h), "arrastrar el borde derecho de una ventana le cambia el ancho, y solo eso");
    drag = event(Z_EV_MOTION);
    drag.x = 10;
    drag.y = 10;
    send(&w, drag);
    core_view(&w, &view, flags, &res);
    CHECK(rect_is(&view, DEMO2, f.x, f.y, f.w + 90, f.h), "soltado el boton, mover el puntero no cambia nada");
    press(&w, f.x + 200, f.y + f.h - 2);
    drag = event(Z_EV_MOTION);
    drag.x = f.x + 200;
    drag.y = -30000;
    send(&w, drag);
    send(&w, event(Z_EV_RELEASE));
    core_view(&w, &view, flags, &res);
    CHECK(view.win[DEMO2].outer.h == SCENE_MIN_H && view.win[DEMO2].outer.y == f.y && res.rejected == 0,
          "llevar el borde de abajo hasta afuera de la pantalla la deja en su alto minimo: z-core la acepta");

    /* El overlay no entra en nada de esto. */
    shortcut(&w, Z_KEY_OVERLAY, 0);
    wm_scene(&w, &quiet);
    shortcut(&w, Z_KEY_RESIZE, Z_DIR_RIGHT);
    shortcut(&w, Z_KEY_TILE, 0);
    shortcut(&w, Z_KEY_MASTER, 0);
    wm_scene(&w, &moved);
    CHECK(!memcmp(&quiet.entry, &moved.entry, sizeof quiet.entry), "con el lanzador abierto, los atajos de tamaño y de mosaico no le hacen nada al lanzador");
    shortcut(&w, Z_KEY_OVERLAY, 0);

    /* Todo eso sobrevive a un reinicio de z-wm: el reparto, la división, el orden y los tamaños. */
    shortcut(&w, Z_KEY_LAYOUT, 0);                          /* columnas */
    shortcut(&w, Z_KEY_LAYOUT, 0);                          /* grilla */
    shortcut(&w, Z_KEY_LAYOUT, 0);                          /* principal y pila, con la división corrida y wl_demo de principal */
    shortcut(&w, Z_KEY_LAYOUT, 0);                          /* y columnas otra vez: se reinicia con un reparto que no es el de arranque */
    wm_scene(&w, &before);
    restore_into(&again, &before, &w);
    wm_scene(&again, &after);
    bool same = before.count == after.count && before.focus_gid == after.focus_gid;
    for (uint32_t i = 0; same && i < before.count; i++) {
        const z_scene_entry_t *a = &before.entry[i];
        const z_scene_entry_t *b = entry_of(&after, a->gid);
        same = b && a->x == b->x && a->y == b->y && a->w == b->w && a->h == b->h && a->flags == b->flags;
    }
    CHECK(same, "un z-wm reiniciado publica la misma escena: cada ventana con su lugar, su tamaño y sus marcas");
    CHECK(again.ws[0].layout == SCENE_LAYOUT_COLUMNS && again.ws[0].split == w.ws[0].split && again.ws[0].split == SCENE_LEFT_W - SCENE_SPLIT_STEP,
          "y recuerda el reparto y la division de ese escritorio");
    /* Y sigue decidiendo igual: el mismo atajo, en el viejo y en el nuevo, da la misma escena. */
    shortcut(&w, Z_KEY_LAYOUT, 0);
    z_wm_event_t key = { .seq = ++next_seq, .epoch = 2, .type = Z_EV_SHORTCUT, .a = Z_KEY_LAYOUT };
    wm_event(&again, &key);
    wm_scene(&w, &before);
    wm_scene(&again, &after);
    same = before.count == after.count;
    for (uint32_t i = 0; same && i < before.count; i++) {
        const z_scene_entry_t *a = &before.entry[i];
        const z_scene_entry_t *b = entry_of(&after, a->gid);
        same = b && a->x == b->x && a->y == b->y && a->w == b->w && a->h == b->h;
    }
    CHECK(same, "despues del reinicio, el mismo atajo reparte igual: el orden del mosaico tambien se conservo");

    /* Marcas que no sirven (z-core se las devuelve tal cual, pero podrían venir de una escena vieja). */
    static wm_t odd;
    z_wm_event_t reset = { .seq = ++next_seq, .epoch = 3, .type = Z_EV_RESET, .a = W, .b = H };
    wm_init(&odd);
    wm_event(&odd, &reset);
    z_wm_event_t surf = { .seq = ++next_seq, .epoch = 3, .type = Z_EV_SURFACE, .gid = 0x777, .order = 3, .x = 0, .y = SCENE_BAR_H, .w = 400, .h = 300,
                          .flags = Z_SURF_RESTORE, .wm_flags = WM_F_SHOWN | (3u << WM_F_LAYOUT_SHIFT) | (5u << WM_F_SPLIT_SHIFT) };
    wm_event(&odd, &surf);
    CHECK(odd.ws[0].layout == SCENE_LAYOUT_MASTER && odd.ws[0].split == SCENE_LEFT_W, "un reparto que no existe o una division imposible en las marcas se ignoran");
}

static void test_hostile_scene(void)
{
    static z_scene_t shared, mine;
    static wm_t w;
    scene_t view;
    uint32_t flags[SCENE_MAX_WIN];
    zsc_result_t res;
    desktop(&w);
    z_scene_t s;
    wm_scene(&w, &s);

    z_scene_t bad = s;
    bad.count = 0xffffffffu;
    bad.entry[0].gid = 0xdead;                              /* una superficie que no existe */
    bad.entry[1].gid = bad.entry[2].gid;                    /* la misma dos veces */
    bad.entry[3].x = 0x7fffffff;                            /* un lugar imposible */
    bad.entry[4].w = 3;
    bad.entry[5].h = -5;
    bad.focus_gid = 0xdead;
    for (uint32_t i = 7; i < Z_SCENE_MAX; i++) bad.entry[i] = (z_scene_entry_t){ .gid = 0x100u + i, .x = -100000, .w = 100000 };
    scene_init(&view, W, H);
    zsc_apply(&view, &bad, gid_of, flags, &res);
    bool sound = view.nz <= SCENE_MAX_WIN && view.focus == -1;
    for (int i = 0; i < view.nz; i++) {
        int id = view.z[i];
        sound = sound && id >= 0 && id < SCENE_MAX_WIN && view.win[id].used && gid_of[id] != 0 && view.win[id].outer.w >= ZSC_W_MIN
                && view.win[id].outer.w <= ZSC_SIDE_MAX && view.win[id].outer.x >= -ZSC_POS_MAX && view.win[id].outer.x <= ZSC_POS_MAX;
        for (int k = 0; k < i; k++) sound = sound && view.z[k] != id;
    }
    CHECK(sound && res.placed == 2 && res.rejected == 30, "de una escena hostil queda solo lo que tiene sentido, sin indices ni rectangulos imposibles");
    scene_zone_t zone;
    int hits = 0;
    for (int y = -50; y < H + 50; y += 7) {
        for (int x = -50; x < W + 50; x += 11) {
            int hit = scene_hit(&view, x, y, &zone);
            hits += hit >= 0;
            if (hit < -1 || hit >= SCENE_MAX_WIN || (hit >= 0 && !view.win[hit].visible) || (y >= 0 && y < SCENE_BAR_H && hit >= 0)) sound = false;
        }
    }
    CHECK(sound && hits > 0, "y a que le pega el puntero sigue estando bien definido; la barra no es de nadie");

    /* El contador par/impar: una escena a medio escribir no se toma. */
    wm_publish(&shared, &s);
    uint32_t even = shared.seq;
    CHECK((even & 1u) == 0 && zsc_read(&shared, &mine) && mine.count == s.count, "una escena publicada tiene contador par y se lee");
    shared.seq = even + 1;
    CHECK(!zsc_read(&shared, &mine), "con el contador impar (z-wm escribiendo, o muerto a mitad) no se toma: z-core sigue con la anterior");
    shared.seq = even;

    /* No hay donde escribir un dominio de confianza: una escena no lo lleva. */
    CHECK(sizeof(z_scene_entry_t) == 32 && sizeof s.entry[0]._rsvd == 4, "una entrada son un id, un rectangulo, un orden y banderas: nada mas");
}

/* ------------------------------------------------------------------ */
/* zclip                                                               */
/* ------------------------------------------------------------------ */

static void test_clipboard(void)
{
    enum { TERMINAL = 0, SLOT = 1, MONITOR = 2, VM = 4 };
    zclip_t z;
    uint8_t out[Z_CLIP_MAX];
    uint8_t big[Z_CLIP_MAX + 50];
    zclip_init(&z);
    CHECK(zclip_request(&z, SLOT, Z_TRUST_LUCAS, out) == 0 && z.pending == ZCLIP_NOBODY, "vacio, no hay nada que pegar ni que autorizar");
    zclip_offer(&z, TERMINAL, Z_TRUST_OPERATOR, (const uint8_t *)"secreto", 7);
    CHECK(zclip_request(&z, MONITOR, Z_TRUST_OPERATOR, out) == 7 && !memcmp(out, "secreto", 7), "dentro del mismo dominio, pasa");
    memset(out, 0, sizeof out);
    CHECK(zclip_request(&z, SLOT, Z_TRUST_LUCAS, out) == 0 && out[0] == 0 && z.pending == SLOT && z.blocked == 1,
          "a otro dominio no le llega nada, y el pedido queda esperando al operador");
    CHECK(zclip_request(&z, VM, Z_TRUST_SOTHYPER, out) == 0 && z.pending == VM, "tampoco a un tercero");
    CHECK(zclip_authorize(&z) && zclip_request(&z, SLOT, Z_TRUST_LUCAS, out) == 0, "lo que se autoriza es para quien lo pidio ultimo, no para otro");
    CHECK(zclip_request(&z, VM, Z_TRUST_SOTHYPER, out) == 7 && !memcmp(out, "secreto", 7), "el autorizado lo recibe");
    CHECK(zclip_request(&z, VM, Z_TRUST_SOTHYPER, out) == 0, "una vez: la segunda vuelve a esperar al operador");
    CHECK(zclip_deny(&z) && z.pending == ZCLIP_NOBODY && zclip_request(&z, VM, Z_TRUST_SOTHYPER, out) == 0 && !zclip_authorize(&z) == false,
          "si el operador dice que no, no pasa");
    zclip_authorize(&z);
    zclip_offer(&z, TERMINAL, Z_TRUST_OPERATOR, (const uint8_t *)"otra cosa", 9);
    CHECK(zclip_request(&z, VM, Z_TRUST_SOTHYPER, out) == 0, "una autorizacion no vale para lo que se copie despues");
    zclip_offer(&z, SLOT, Z_TRUST_LUCAS, (const uint8_t *)"rm -rf\n", 7);
    CHECK(zclip_request(&z, TERMINAL, Z_TRUST_OPERATOR, out) == 0 && z.pending == TERMINAL, "tampoco entra al operador lo que copio un slot sin que el lo autorice");
    CHECK(zclip_request(&z, MONITOR, Z_TRUST_OPERATOR, out) == 0, "ni a otra ventana del operador");
    memset(big, 'x', sizeof big);
    zclip_offer(&z, SLOT, Z_TRUST_LUCAS, big, sizeof big);
    CHECK(z.len == Z_CLIP_MAX && zclip_request(&z, SLOT, Z_TRUST_LUCAS, out) == Z_CLIP_MAX, "lo que no entra se corta");
    zclip_request(&z, TERMINAL, Z_TRUST_OPERATOR, out);
    zclip_forget(&z, SLOT);
    CHECK(z.owner == ZCLIP_NOBODY && z.pending == ZCLIP_NOBODY && zclip_request(&z, SLOT, Z_TRUST_LUCAS, out) == 0, "si el que copio desaparece, lo suyo tambien");
}

/* ------------------------------------------------------------------ */
/* zcapture                                                            */
/* ------------------------------------------------------------------ */

#define CW 320
#define CH 200
#define OPERATOR_PIXEL 0x00123456u
#define SLOT_A_PIXEL 0x00a1a1a1u
#define SLOT_B_PIXEL 0x00b2b2b2u

static unsigned count(const uint32_t *pixels, uint32_t color)
{
    unsigned n = 0;
    for (int i = 0; i < CW * CH; i++) n += pixels[i] == color;
    return n;
}

static void test_capture(void)
{
    static uint32_t op_pixels[100 * 60], a_pixels[100 * 60], b_pixels[100 * 60], out[CW * CH];
    for (int i = 0; i < 100 * 60; i++) {
        op_pixels[i] = OPERATOR_PIXEL;
        a_pixels[i] = SLOT_A_PIXEL;
        b_pixels[i] = SLOT_B_PIXEL;
    }
    zcap_win_t wins[3] = {
        { .client = 0, .visible = true, .look = { .outer = { 4, 30, 108, 84 }, .who = "OPERADOR", .label = "sotos-term", .color = DECOR_COL_OPERATOR,
                                                    .claim_prefix = "  - ", .title = "clave: hunter2", .shm = op_pixels, .shm_size = sizeof op_pixels,
                                                    .has_buf = true, .b_w = 100, .b_h = 60, .b_stride = 400 } },
        { .client = 1, .visible = true, .look = { .outer = { 120, 30, 108, 84 }, .who = "SOTBOX", .label = "slot0", .detail = "lucAs | hardening",
                                                    .color = DECOR_COL_HARDENING, .claim_prefix = "  dice: ", .title = "a", .shm = a_pixels,
                                                    .shm_size = sizeof a_pixels, .has_buf = true, .b_w = 100, .b_h = 60, .b_stride = 400 } },
        { .client = 5, .visible = true, .look = { .outer = { 60, 100, 108, 84 }, .who = "SOTBOX", .label = "slot2", .detail = "lucAs | hardening",
                                                    .color = DECOR_COL_HARDENING, .claim_prefix = "  dice: ", .title = "b", .shm = b_pixels,
                                                    .shm_size = sizeof b_pixels, .has_buf = true, .b_w = 100, .b_h = 60, .b_stride = 400 } },
    };
    decor_bar_t bar = { .focus_who = "OPERADOR", .focus_label = "sotos-term", .focus_color = DECOR_COL_OPERATOR, .status = "Mercury deception  ok 12",
                        .status_color = DECOR_COL_DECEPTION };
    gfx_surf_t surf = { out, CW, CH, CW };

    unsigned hidden = zcapture_render(&surf, wins, 3, Z_TRUST_OPERATOR, 0, &bar);
    unsigned op_all = count(out, OPERATOR_PIXEL), a_all = count(out, SLOT_A_PIXEL), b_all = count(out, SLOT_B_PIXEL);
    unsigned teal_all = count(out, DECOR_COL_OPERATOR), purple_all = count(out, DECOR_COL_DECEPTION);
    CHECK(hidden == 0 && op_all > 3000 && a_all > 3000 && b_all > 3000 && teal_all > 0 && purple_all > 0, "el operador recibe la pantalla: las tres ventanas y la barra de verdad");

    hidden = zcapture_render(&surf, wins, 3, Z_TRUST_LUCAS, 5, &bar);
    CHECK(hidden == 2, "a un slot se le dejan afuera las dos ventanas que no son suyas");
    CHECK(count(out, OPERATOR_PIXEL) == 0, "en su captura no hay ni un pixel del contenido del operador");
    CHECK(count(out, DECOR_COL_OPERATOR) == 0, "ni de su marco, ni de su nombre en la barra");
    CHECK(count(out, SLOT_A_PIXEL) == 0, "ni un pixel de otro slot");
    CHECK(count(out, DECOR_COL_DECEPTION) == 0, "ni el estado de Mercury");
    CHECK(count(out, SLOT_B_PIXEL) == 100 * 60, "sus propias ventanas estan enteras, donde estan: no hay nada que las tape");
    CHECK(out[2 * CW + 300] == DECOR_COL_BAR && out[150 * CW + 300] == DECOR_COL_BG, "y el resto es un escritorio: barra y fondo");

    wins[2].visible = false;
    zcapture_render(&surf, wins, 3, Z_TRUST_LUCAS, 5, &bar);
    CHECK(count(out, SLOT_B_PIXEL) == 0 && count(out, OPERATOR_PIXEL) == 0, "una ventana propia que no se ve tampoco aparece");
    CHECK(zcapture_shows(Z_TRUST_OPERATOR, 0, 5) && zcapture_shows(Z_TRUST_SOTHYPER, 4, 4) && !zcapture_shows(Z_TRUST_SOTHYPER, 4, 6)
              && !zcapture_shows(Z_TRUST_DECEPTION, 7, 0) && !zcapture_shows(Z_TRUST_DAVE, 3, 2),
          "la regla: el operador ve todo; cualquier otro dominio, solo lo suyo");
}

int main(void)
{
    test_surface();
    test_policy();
    test_workspaces();
    test_restart();
    test_policy_v2();
    test_hostile_scene();
    test_clipboard();
    test_capture();
    printf("zserver_test: %d de %d comprobaciones ok\n", checks - fails, checks);
    return fails != 0;
}
