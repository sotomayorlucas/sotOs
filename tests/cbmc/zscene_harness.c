/* SPDX-License-Identifier: MIT
 * Arneses de CBMC para lo que z-core hace con una escena de z-wm, y para el último paso antes de
 * la pantalla: a qué le pega el puntero y la copia recortada de los píxeles de un cliente.
 *
 *   HARNESS_APPLY   zsc_apply (zscene.c) con una escena cualquiera
 *   HARNESS_HIT     scene_hit y scene_pointer_target (scene.c) sobre cualquier vista que cumpla
 *                   lo que HARNESS_APPLY comprueba que zsc_apply deja
 *                   Los dos se compilan con SCENE_MAX_WIN y Z_SCENE_MAX achicados.
 *   HARNESS_BLIT    blit_client (decor.c): la copia de píxeles de un cliente al scanout
 *
 * Qué se comprueba:
 *   V1  la vista que queda nombra solo superficies que z-core conoce, cada una una vez; todo
 *       índice es válido; todo rectángulo queda dentro de sus topes; el foco es una ventana
 *       visible de la vista, o ninguno. Sin accesos fuera de los arreglos.
 *   V2  a qué le pega un punto cualquiera: nada, o una ventana visible que lo contiene y que no
 *       tiene encima otra visible que también lo contenga; la zona que se informa es la del
 *       punto; y sobre la barra superior no le pega a ninguna.
 *   V3  ninguna cuenta con signo desborda, ni al validar ni al buscar.
 *   B1  la copia final: con un buffer validado (las condiciones de zsurface.c), una ventana en
 *       cualquier lugar que zscene.c deja pasar, y un recorte cualquiera, toda lectura cae
 *       dentro de la región del cliente y toda escritura dentro de la pantalla.
 *
 * Cotas: escenas de hasta 6 superficies al armar la vista, y vistas de 4 para el puntero (el
 * sistema usa 32; con más, el resolvedor no termina en el tiempo que se le da); pantalla de hasta 4x3 píxeles y
 * región de cliente de hasta 256 bytes en B1, con ventana, buffer y recorte de cualquier medida
 * dentro de los topes reales. El código es el del sistema; que valga con 32 superficies y con una
 * pantalla de 1280x800 es un argumento (las cuentas son las mismas), no un resultado.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include "zscene.h"

int nondet_int(void);
uint32_t nondet_u32(void);

static bool holds(const scene_win_t *w, int x, int y)
{
    return x >= w->outer.x && y >= w->outer.y && x < w->outer.x + w->outer.w && y < w->outer.y + w->outer.h;
}

static bool rect_in_bounds(scene_rect_t r)
{
    return r.x >= -ZSC_POS_MAX && r.x <= ZSC_POS_MAX && r.y >= -ZSC_POS_MAX && r.y <= ZSC_POS_MAX && r.w >= ZSC_W_MIN && r.w <= ZSC_SIDE_MAX
           && r.h >= ZSC_H_MIN && r.h <= ZSC_SIDE_MAX;
}

#if defined(HARNESS_APPLY)
int main(void)
{
    z_scene_t mine;
    uint32_t gid_of[SCENE_MAX_WIN], wm_flags[SCENE_MAX_WIN];
    scene_t view;
    zsc_result_t result;
    zsc_apply(&view, &mine, gid_of, wm_flags, &result);

    __CPROVER_assert(view.nz >= 0 && view.nz <= SCENE_MAX_WIN && result.placed == (unsigned)view.nz, "V1 la vista no tiene mas ventanas que lugar");
    int i = nondet_int(), j = nondet_int();
    __CPROVER_assume(i >= 0 && i < view.nz && j >= 0 && j < view.nz && i != j);
    int id = view.z[i];
    __CPROVER_assert(id >= 0 && id < SCENE_MAX_WIN, "V1 todo indice de la vista es valido");
    __CPROVER_assert(view.win[id].used && gid_of[id] != 0, "V1 solo superficies que z-core conoce");
    __CPROVER_assert(view.z[j] != id, "V1 cada superficie, una sola vez");
    __CPROVER_assert(rect_in_bounds(view.win[id].outer), "V1 todo rectangulo queda dentro de sus topes");
    __CPROVER_assert(view.focus == -1 || (view.focus >= 0 && view.focus < SCENE_MAX_WIN && view.win[view.focus].used && view.win[view.focus].visible),
                     "V1 el foco es una ventana visible de la vista, o ninguno");
    return 0;
}
#elif defined(HARNESS_HIT)
/* Sobre CUALQUIER vista que cumpla V1 (lo que zsc_apply garantiza): a que le pega un punto. */
int main(void)
{
    scene_t view;
    __CPROVER_assume(view.nz >= 0 && view.nz <= SCENE_MAX_WIN);
    for (int i = 0; i < SCENE_MAX_WIN; i++) {
        if (i < view.nz) {
            __CPROVER_assume(view.z[i] >= 0 && view.z[i] < SCENE_MAX_WIN && view.win[view.z[i]].used && rect_in_bounds(view.win[view.z[i]].outer));
        }
    }
    __CPROVER_assume(view.focus >= -1 && view.focus < SCENE_MAX_WIN);
    int x = nondet_int(), y = nondet_int();
    __CPROVER_assume(x >= -20000 && x <= 20000 && y >= -20000 && y <= 20000);
    scene_zone_t zone;
    int hit = scene_hit(&view, x, y, &zone);
    __CPROVER_assert(hit >= -1 && hit < SCENE_MAX_WIN, "V2 le pega a una ventana de la vista, o a ninguna");
    if (y < SCENE_BAR_H) {
        __CPROVER_assert(hit == -1 && zone == SCENE_ZONE_BAR, "V2 sobre la barra no le pega a ninguna ventana");
    } else if (hit >= 0) {
        __CPROVER_assert(view.win[hit].used && view.win[hit].visible && holds(&view.win[hit], x, y), "V2 la ventana se ve y contiene el punto");
        scene_rect_t content = scene_content(&view.win[hit]);
        bool inside = x >= content.x && y >= content.y && x < content.x + content.w && y < content.y + content.h;
        __CPROVER_assert((zone == SCENE_ZONE_CONTENT) == inside && zone != SCENE_ZONE_NONE && zone != SCENE_ZONE_BAR, "V2 la zona es la del punto");
        int p = nondet_int(), above = nondet_int();
        __CPROVER_assume(p >= 0 && p < view.nz && above > p && above < view.nz);
        /* `p` es el lugar mas alto del orden donde esta la ventana a la que le pego. */
        bool topmost = view.z[p] == hit;
        for (int k = 0; k < SCENE_MAX_WIN; k++) {
            topmost = topmost && !(k > p && k < view.nz && view.z[k] == hit);
        }
        __CPROVER_assume(topmost);
        const scene_win_t *over = &view.win[view.z[above]];
        __CPROVER_assert(!(over->visible && holds(over, x, y)), "V2 no hay otra visible encima que tambien lo contenga");
    } else {
        int k = nondet_int();
        __CPROVER_assume(k >= 0 && k < view.nz);
        __CPROVER_assert(!(view.win[view.z[k]].visible && holds(&view.win[view.z[k]], x, y)), "V2 si no le pega a ninguna, ninguna visible lo contiene");
    }
    int target = scene_pointer_target(&view, x, y);
    __CPROVER_assert(target == -1 || (target == view.focus && target == hit && zone == SCENE_ZONE_CONTENT),
                     "V2 el puntero es de un cliente solo sobre el contenido de la ventana con foco");
    return 0;
}
#elif defined(HARNESS_BLIT)
#include <sot/zsurface.h>
#include "decor.c"

#define FRAME_MAX 256u
#define FB_W 4
#define FB_H 3

int main(void)
{
    uint32_t frame = nondet_u32();
    int fw = nondet_int(), fh = nondet_int();
    __CPROVER_assume(frame >= 4 && frame <= FRAME_MAX && (frame & 3u) == 0 && fw >= 1 && fw <= FB_W && fh >= 1 && fh <= FB_H);
    uint32_t *region = malloc(frame);
    uint32_t *screen = malloc((size_t)fw * (size_t)fh * 4u);
    __CPROVER_assume(region != NULL && screen != NULL);
    gfx_surf_t fb = { screen, fw, fh, fw };

    /* Un buffer que zsurface.c habria aceptado para esa region. */
    decor_win_t w = { .shm = region, .shm_size = frame, .has_buf = true, .b_off = nondet_u32(), .b_w = nondet_u32(), .b_h = nondet_u32(),
                      .b_stride = nondet_u32() };
    __CPROVER_assume(w.b_w >= 1 && w.b_w <= Z_SURFACE_SIDE_MAX && w.b_h >= 1 && w.b_h <= Z_SURFACE_SIDE_MAX && w.b_stride >= w.b_w * 4u
                     && w.b_stride <= Z_SURFACE_SIDE_MAX * 4u && (w.b_stride & 3u) == 0 && (w.b_off & 3u) == 0
                     && (uint64_t)w.b_off + (uint64_t)w.b_stride * w.b_h <= (uint64_t)frame);
    /* Una ventana donde zscene.c la deja estar, y un recorte cualquiera. */
    scene_rect_t content = { nondet_int(), nondet_int(), nondet_int(), nondet_int() };
    scene_rect_t clip = { nondet_int(), nondet_int(), nondet_int(), nondet_int() };
    __CPROVER_assume(content.x >= -ZSC_POS_MAX && content.x <= ZSC_POS_MAX + SCENE_BORDER && content.y >= -ZSC_POS_MAX
                     && content.y <= ZSC_POS_MAX + SCENE_TITLE_H && content.w >= 1 && content.w <= ZSC_SIDE_MAX && content.h >= 1
                     && content.h <= ZSC_SIDE_MAX);
    __CPROVER_assume(clip.x >= -20000 && clip.x <= 20000 && clip.y >= -20000 && clip.y <= 20000 && clip.w >= 0 && clip.w <= 20000 && clip.h >= 0
                     && clip.h <= 20000);
    blit_client(&fb, clip, &w, content);        /* B1: lo comprueban las cotas de punteros de CBMC */
    return 0;
}
#endif
