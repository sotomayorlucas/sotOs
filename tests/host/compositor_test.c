/* SPDX-License-Identifier: MIT
 * Prueba de host del compositor: las tres piezas de lógica pura con las que
 * userland/zserver/core_main.c arma el escritorio.
 *
 *   scene      a qué le pega un clic, foco, orden de apilado y arrastre
 *   wl_server  el protocolo real, mensaje por mensaje, sobre anillos reales:
 *              validación de create_buffer, varias ventanas, desconexión
 *   decor      qué píxeles puede alterar un cliente: ninguno del marco
 *
 * Nada acá es un doble: son los mismos .c que se enlazan en el PD. Lo que la
 * prueba no cubre es main.c (la tabla de clientes y el cableado con Microkit);
 * eso lo ejercita tests/smoke_qemu.py sobre la imagen real.
 */
#define _GNU_SOURCE
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sot/wl.h>
#include "scene.h"
#include "decor.h"
#include "wl_server.h"

static int fails, checks;
#define CHECK(c, msg)                                                                                         \
    do {                                                                                                      \
        checks++;                                                                                             \
        if (!(c)) {                                                                                           \
            printf("FALLA (%s:%d): %s\n", __FILE__, __LINE__, msg);                                           \
            fails++;                                                                                          \
        }                                                                                                     \
    } while (0)

/* ------------------------------------------------------------------ */
/* scene                                                               */
/* ------------------------------------------------------------------ */

enum { TERM = 0, BOX = 4, MON = 8, LAUNCHER = 12, BOX_SECOND = 5 };

static void desktop(scene_t *s)
{
    scene_init(s, 1280, 800);
    scene_show(s, TERM, SCENE_TILED);
    scene_show(s, BOX, SCENE_TILED);
    scene_show(s, MON, SCENE_TILED);
}

static void test_scene_tiling_and_zones(void)
{
    scene_t s;
    scene_zone_t zone;
    desktop(&s);
    CHECK(s.win[TERM].outer.x == 0 && s.win[TERM].outer.y == SCENE_BAR_H && s.win[TERM].outer.w == SCENE_LEFT_W,
          "la primera ventana ocupa la columna izquierda");
    CHECK(s.win[BOX].outer.x == SCENE_LEFT_W && s.win[BOX].outer.y == SCENE_BAR_H, "la segunda va arriba a la derecha");
    CHECK(s.win[MON].outer.y + s.win[MON].outer.h == 800, "la ultima llega al borde inferior");

    CHECK(scene_hit(&s, 100, 10, &zone) == -1 && zone == SCENE_ZONE_BAR, "la barra superior no es de ninguna ventana");
    CHECK(scene_hit(&s, 100, SCENE_BAR_H + 5, &zone) == TERM && zone == SCENE_ZONE_TITLE, "barra de titulo");
    CHECK(scene_hit(&s, 1, 400, &zone) == TERM && zone == SCENE_ZONE_BORDER, "borde izquierdo");
    CHECK(scene_hit(&s, 100, 400, &zone) == TERM && zone == SCENE_ZONE_CONTENT, "contenido");
    CHECK(scene_hit(&s, 900, 100, &zone) == BOX && zone == SCENE_ZONE_CONTENT, "contenido de la otra ventana");
}

static void test_scene_focus_by_click(void)
{
    scene_t s;
    desktop(&s);
    s.focus = TERM;

    scene_press_t p = scene_press(&s, 900, 100);            /* contenido de BOX, que no tiene el foco */
    CHECK(p.win == BOX && p.focus && !p.deliver && !p.drag, "el clic que da el foco no se entrega al cliente");
    CHECK(s.focus == BOX, "el foco paso a la ventana clickeada");

    p = scene_press(&s, 900, 100);                          /* ahora sí tiene el foco */
    CHECK(p.win == BOX && !p.focus && p.deliver, "un clic en el contenido de la ventana con foco se entrega");

    p = scene_press(&s, 1278, 100);                         /* borde de BOX */
    CHECK(p.win == BOX && !p.deliver && p.drag && s.edges == SCENE_EDGE_RIGHT,
          "un clic en el borde no se entrega al cliente: desde v1.4 empieza a cambiarle el tamaño");
    scene_drag_end(&s);

    p = scene_press(&s, 100, 10);                           /* barra superior */
    CHECK(p.win == -1 && !p.focus && !p.deliver && s.focus == BOX, "un clic en la barra superior no hace nada");

    CHECK(scene_pointer_target(&s, 900, 100) == BOX, "el puntero sobre el contenido con foco va a esa ventana");
    CHECK(scene_pointer_target(&s, 100, 400) == -1, "el puntero sobre una ventana sin foco no va a nadie");
    CHECK(scene_pointer_target(&s, 900, SCENE_BAR_H + 5) == -1, "el puntero sobre la barra de titulo no va a nadie");

    s.win[MON].focusable = false;                           /* cliente detenido */
    p = scene_press(&s, 900, 700);
    CHECK(p.win == MON && !p.focus && !p.deliver && s.focus == BOX, "una ventana detenida no toma el foco");
}

static void test_scene_stacking(void)
{
    scene_t s;
    scene_zone_t zone;
    desktop(&s);
    scene_show(&s, BOX_SECOND, SCENE_FLOATING);             /* flota sobre el mosaico */
    scene_rect_t f = s.win[BOX_SECOND].outer;
    int fx = f.x + f.w / 2, fy = f.y + f.h / 2;
    CHECK(scene_hit(&s, fx, fy, &zone) == BOX_SECOND, "la flotante esta arriba del mosaico");

    s.focus = TERM;
    CHECK(scene_pointer_target(&s, fx, fy) == -1, "una ventana tapada no recibe el puntero aunque tenga el foco");

    scene_press_t p = scene_press(&s, 5, 400);              /* borde de TERM, a la vista */
    CHECK(p.win == TERM && p.raise, "clickear una ventana la trae al frente");
    CHECK(scene_hit(&s, fx, fy, &zone) == TERM, "despues de subirla, es ella la que esta arriba");

    scene_show_floating(&s, 30, 600, 360);
    scene_rect_t asked = scene_content(&s.win[30]);
    CHECK(asked.w == 600 && asked.h == 360, "una flotante con tamano propio tiene ese contenido, justo");
    scene_show_floating(&s, 31, 5000, 5000);
    CHECK(s.win[31].outer.w <= s.screen_w && s.win[31].outer.y + s.win[31].outer.h <= s.screen_h && s.win[31].outer.y >= SCENE_BAR_H,
          "y una mas grande que la pantalla se recorta, sin tapar la barra");
    scene_hide(&s, 30);
    scene_hide(&s, 31);
    scene_show(&s, LAUNCHER, SCENE_OVERLAY);
    CHECK(!s.win[LAUNCHER].visible, "un overlay nace oculto");
    scene_set_visible(&s, LAUNCHER, true);
    scene_raise(&s, TERM);
    CHECK(scene_hit(&s, 640, 400, &zone) == LAUNCHER, "nada sube por encima de un overlay visible");
    p = scene_press(&s, 5, 400);
    CHECK(p.win == -1 && s.focus == TERM, "con un overlay visible, lo demas no responde");
}

static void test_scene_drag(void)
{
    scene_t s;
    scene_rect_t old;
    desktop(&s);
    s.focus = TERM;
    scene_rect_t before = s.win[BOX].outer;

    scene_press_t p = scene_press(&s, before.x + 100, before.y + 5);
    CHECK(p.win == BOX && p.drag && p.focus && !p.deliver, "apretar en la barra de titulo empieza un arrastre");
    CHECK(scene_drag_to(&s, before.x + 100 - 300, before.y + 5 + 200, &old), "mover el puntero mueve la ventana");
    CHECK(old.x == before.x && old.y == before.y, "informa donde estaba, para repintar");
    CHECK(s.win[BOX].outer.x == before.x - 300 && s.win[BOX].outer.y == before.y + 200, "se movio lo que se movio el puntero");
    CHECK(s.win[BOX].outer.w == before.w && s.win[BOX].outer.h == before.h, "arrastrar no cambia el tamano");

    scene_drag_to(&s, 500, -500, &old);
    CHECK(s.win[BOX].outer.y == SCENE_BAR_H, "una ventana no se puede subir sobre la barra superior");
    scene_drag_to(&s, -5000, 5000, &old);
    CHECK(s.win[BOX].outer.x + s.win[BOX].outer.w >= SCENE_GRIP, "siempre queda titulo a mano por la izquierda");
    CHECK(s.win[BOX].outer.y <= 800 - SCENE_TITLE_H, "la barra de titulo no se va por abajo");
    scene_drag_to(&s, 5000, 300, &old);
    CHECK(s.win[BOX].outer.x <= 1280 - SCENE_GRIP, "siempre queda titulo a mano por la derecha");

    scene_rect_t placed = s.win[BOX].outer;
    scene_drag_end(&s);
    CHECK(!scene_drag_to(&s, 10, 10, &old), "sin arrastre en curso, mover el puntero no mueve nada");
    scene_show(&s, 16, SCENE_TILED);                        /* aparece otra ventana: se reparte el mosaico */
    CHECK(s.win[BOX].outer.x == placed.x && s.win[BOX].outer.y == placed.y, "el mosaico no toca una ventana que el operador movio");

    CHECK(scene_abs_to_px(0, 32767, 1280) == 0 && scene_abs_to_px(32767, 32767, 1280) == 1279, "extremos del eje absoluto");
    CHECK(scene_abs_to_px(99999, 32767, 800) == 799, "un valor fuera de rango se recorta");
}

/* ------------------------------------------------------------------ */
/* wl_server                                                           */
/* ------------------------------------------------------------------ */

/* Super+Esc. No importa cuántas ventanas de sotBox estén encima ni cuál se haya
 * subido último: después de la tecla, la del operador tiene el foco y está
 * arriba de todas en cada punto donde alguna la tapaba. */
/* ---- Z Server v2 (v1.4): repartos del mosaico, división, promover, y tamaño ---- */

static bool same(scene_rect_t a, scene_rect_t b)
{
    return a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h;
}

static bool covers_screen(const scene_t *s, const int *ids, int n)
{
    /* Las ventanas del mosaico cubren la pantalla (bajo la barra) sin pisarse: las áreas suman la
     * de la pantalla y ningún par se toca. */
    long area = 0;
    for (int i = 0; i < n; i++) {
        scene_rect_t a = s->win[ids[i]].outer;
        if (a.x < 0 || a.y < SCENE_BAR_H || a.x + a.w > s->screen_w || a.y + a.h > s->screen_h || a.w <= 0 || a.h <= 0) return false;
        area += (long)a.w * a.h;
        for (int j = i + 1; j < n; j++) {
            if (scene_rect_intersect(a, s->win[ids[j]].outer, NULL)) return false;
        }
    }
    return area == (long)s->screen_w * (s->screen_h - SCENE_BAR_H);
}

static void test_scene_layouts(void)
{
    scene_t s;
    int ids[7] = { 0, 1, 2, 3, 4, 5, 6 };
    scene_init(&s, 1280, 800);
    CHECK(s.layout == SCENE_LAYOUT_MASTER && s.split == SCENE_LEFT_W, "un escritorio arranca con el reparto de siempre y su division");
    for (int n = 1; n <= 7; n++) {
        scene_show(&s, ids[n - 1], SCENE_TILED);
        for (int layout = 0; layout < SCENE_LAYOUTS; layout++) {
            scene_set_layout(&s, (scene_layout_t)layout);
            char what[96];
            snprintf(what, sizeof what, "reparto %d con %d ventanas: cubren la pantalla sin pisarse", layout, n);
            CHECK(covers_screen(&s, ids, n), what);
        }
        scene_set_layout(&s, SCENE_LAYOUT_MASTER);
    }
    CHECK(!scene_set_layout(&s, SCENE_LAYOUT_MASTER) && !scene_set_layout(&s, SCENE_LAYOUTS), "pedir el reparto que ya esta, o uno que no existe, no cambia nada");

    /* Columnas: todas del mismo alto y casi del mismo ancho, en su orden. */
    scene_set_layout(&s, SCENE_LAYOUT_COLUMNS);
    bool columns = true;
    for (int i = 0; i < 7; i++) {
        scene_rect_t r = s.win[i].outer;
        columns = columns && r.y == SCENE_BAR_H && r.h == 776 && r.x == i * (1280 / 7) && (i == 6 || r.w == 1280 / 7);
    }
    CHECK(columns && s.win[6].outer.x + s.win[6].outer.w == 1280, "columnas: iguales, de izquierda a derecha; la ultima se queda con lo que sobra");

    /* Grilla: 7 ventanas son 3 columnas y 3 filas, con una sola en la última, que ocupa todo el ancho. */
    scene_set_layout(&s, SCENE_LAYOUT_GRID);
    CHECK(s.win[0].outer.w == 1280 / 3 && s.win[0].outer.h == 776 / 3 && s.win[3].outer.y == SCENE_BAR_H + 776 / 3 && s.win[3].outer.x == 0
          && s.win[6].outer.x == 0 && s.win[6].outer.w == 1280 && s.win[6].outer.y + s.win[6].outer.h == 800,
          "grilla: filas de tres, y la que queda sola en la ultima fila ocupa todo el ancho");

    /* La división. */
    scene_set_layout(&s, SCENE_LAYOUT_MASTER);
    CHECK(scene_split_by(&s, SCENE_SPLIT_STEP) && s.win[0].outer.w == SCENE_LEFT_W + SCENE_SPLIT_STEP
          && s.win[1].outer.x == SCENE_LEFT_W + SCENE_SPLIT_STEP && covers_screen(&s, ids, 7), "correr la division agranda la principal y achica las demas");
    for (int i = 0; i < 40; i++) {
        scene_split_by(&s, SCENE_SPLIT_STEP);
    }
    CHECK(s.split == 1280 - SCENE_SPLIT_MIN && !scene_split_by(&s, 1) && covers_screen(&s, ids, 7), "hasta un tope: a las demas les queda un minimo");
    for (int i = 0; i < 40; i++) {
        scene_split_by(&s, -SCENE_SPLIT_STEP);
    }
    CHECK(s.split == SCENE_SPLIT_MIN && !scene_split_by(&s, -1), "y para el otro lado tambien");
    CHECK(scene_split_by(&s, 0x7fffffff) && s.split == 1280 - SCENE_SPLIT_MIN, "un corrimiento enorme no desborda: queda en el tope");
    scene_t tiny;
    scene_init(&tiny, 400, 300);
    scene_show(&tiny, 0, SCENE_TILED);
    scene_show(&tiny, 1, SCENE_TILED);
    CHECK(tiny.split == 200 && !scene_split_by(&tiny, 64) && tiny.win[0].outer.w == 200 && tiny.win[1].outer.x == 200,
          "en una pantalla donde no entran dos lados minimos la division queda al medio y no se mueve");

    /* Promover. */
    scene_init(&s, 1280, 800);
    for (int i = 0; i < 4; i++) {
        scene_show(&s, i, SCENE_TILED);
    }
    scene_rect_t main_place = s.win[0].outer, second_place = s.win[1].outer;
    CHECK(scene_promote(&s, 2) && same(s.win[2].outer, main_place) && same(s.win[0].outer, second_place),
          "promover una ventana la pone de principal, y la que estaba pasa a ser la segunda");
    CHECK(!scene_promote(&s, 2) && !scene_promote(&s, 9) && covers_screen(&s, ids, 4), "promover a la que ya es principal, o a una que no existe, no cambia nada");
    scene_show(&s, 5, SCENE_FLOATING);
    CHECK(!scene_promote(&s, 5), "una flotante no se promueve: no esta en el mosaico");

    /* Entrar y salir del mosaico. */
    scene_rect_t floating = s.win[5].outer;
    CHECK(scene_tile(&s, 5, true) && s.win[5].kind == SCENE_TILED && !s.win[5].moved && s.win[5].outer.x == s.split
          && s.win[5].outer.y + s.win[5].outer.h == 800, "una flotante entra al mosaico, al final");
    int five[5] = { 0, 1, 2, 3, 5 };
    CHECK(covers_screen(&s, five, 5) && !scene_tile(&s, 5, true), "y las demas le hacen lugar");
    scene_rect_t tiled_place = s.win[5].outer;
    CHECK(scene_tile(&s, 5, false) && s.win[5].moved && same(s.win[5].outer, tiled_place) && !scene_tile(&s, 5, false),
          "sacarla la deja donde esta, y el mosaico no la toca mas");
    scene_resize_by(&s, 5, -64, -64);
    CHECK(scene_tile(&s, 5, true) && same(s.win[5].outer, tiled_place), "y al volver recupera su lugar");
    (void)floating;
    scene_show(&s, 6, SCENE_OVERLAY);
    CHECK(!scene_tile(&s, 6, true) && !scene_resize_by(&s, 6, 32, 32), "el overlay no entra al mosaico ni cambia de tamaño");
}

static void test_scene_resize(void)
{
    scene_t s;
    desktop(&s);
    scene_show(&s, BOX_SECOND, SCENE_FLOATING);
    scene_rect_t f = s.win[BOX_SECOND].outer;

    /* Con el teclado. */
    CHECK(scene_resize_by(&s, BOX_SECOND, SCENE_STEP, 0) && s.win[BOX_SECOND].outer.w == f.w + SCENE_STEP && s.win[BOX_SECOND].outer.x == f.x
          && s.win[BOX_SECOND].outer.h == f.h, "agrandar a lo ancho mueve el borde derecho y nada mas");
    CHECK(scene_resize_by(&s, BOX_SECOND, 0, -SCENE_STEP) && s.win[BOX_SECOND].outer.h == f.h - SCENE_STEP && s.win[BOX_SECOND].outer.y == f.y,
          "achicar a lo alto mueve el borde de abajo");
    for (int i = 0; i < 100; i++) {
        scene_resize_by(&s, BOX_SECOND, -SCENE_STEP, -SCENE_STEP);
    }
    CHECK(s.win[BOX_SECOND].outer.w == SCENE_MIN_W && s.win[BOX_SECOND].outer.h == SCENE_MIN_H && !scene_resize_by(&s, BOX_SECOND, -1, -1),
          "una ventana no se achica por debajo del minimo");
    CHECK(scene_resize_by(&s, BOX_SECOND, 0x7fffffff, 0x7fffffff) && s.win[BOX_SECOND].outer.w == 1280 && s.win[BOX_SECOND].outer.h == 776,
          "ni se agranda mas que la pantalla, pidan lo que pidan");
    CHECK(scene_resize_by(&s, BOX_SECOND, (int)0x80000000, (int)0x80000000) && s.win[BOX_SECOND].outer.w == SCENE_MIN_W
          && s.win[BOX_SECOND].outer.h == SCENE_MIN_H, "y el pedido mas negativo que existe tampoco desborda");
    scene_rect_t box = s.win[BOX].outer, mon = s.win[MON].outer;
    CHECK(scene_resize_by(&s, BOX, -SCENE_STEP, 0) && s.win[BOX].moved && same(s.win[MON].outer, mon) && s.win[BOX].outer.w == box.w - SCENE_STEP,
          "cambiarle el tamaño a una del mosaico la saca de el, y las demas no saltan");
    CHECK(!scene_resize_by(&s, 31, 32, 32), "una ventana que no existe no cambia");

    /* Con el puntero: el borde derecho. */
    desktop(&s);
    scene_show(&s, BOX_SECOND, SCENE_FLOATING);
    f = s.win[BOX_SECOND].outer;
    s.focus = BOX_SECOND;
    scene_press_t p = scene_press(&s, f.x + f.w - 2, f.y + 100);
    CHECK(p.win == BOX_SECOND && p.drag && !p.deliver && s.edges == SCENE_EDGE_RIGHT, "apretar el borde derecho empieza a cambiar el ancho");
    scene_rect_t old;
    CHECK(scene_drag_to(&s, f.x + f.w - 2 + 50, f.y + 300, &old) && same(old, f) && s.win[BOX_SECOND].outer.w == f.w + 50
          && s.win[BOX_SECOND].outer.h == f.h && s.win[BOX_SECOND].outer.x == f.x && s.win[BOX_SECOND].moved,
          "el borde sigue al puntero a lo ancho; mover el puntero en vertical no cambia el alto");
    CHECK(scene_drag_to(&s, f.x - 500, f.y, NULL) && s.win[BOX_SECOND].outer.w == SCENE_MIN_W && s.win[BOX_SECOND].outer.x == f.x,
          "y no pasa del minimo aunque el puntero cruce el otro borde");
    scene_drag_end(&s);
    CHECK(s.drag == -1 && s.edges == 0 && !scene_drag_to(&s, 10, 10, NULL), "al soltar termina");

    /* El borde izquierdo: se mueve x y cambia el ancho; el borde derecho queda quieto. */
    s.win[BOX_SECOND].outer = f;
    p = scene_press(&s, f.x + 1, f.y + 100);
    CHECK(p.drag && s.edges == SCENE_EDGE_LEFT, "apretar el borde izquierdo");
    CHECK(scene_drag_to(&s, f.x + 1 - 40, f.y + 100, NULL) && s.win[BOX_SECOND].outer.x == f.x - 40 && s.win[BOX_SECOND].outer.w == f.w + 40,
          "el borde izquierdo sigue al puntero y el derecho queda donde estaba");
    scene_drag_to(&s, f.x + f.w + 300, f.y, NULL);
    CHECK(s.win[BOX_SECOND].outer.w == SCENE_MIN_W && s.win[BOX_SECOND].outer.x + s.win[BOX_SECOND].outer.w == f.x + f.w,
          "hasta el minimo, con el borde derecho siempre quieto");
    scene_drag_end(&s);

    /* El de abajo, y la esquina. */
    s.win[BOX_SECOND].outer = f;
    p = scene_press(&s, f.x + f.w / 2, f.y + f.h - 2);
    CHECK(p.drag && s.edges == SCENE_EDGE_BOTTOM, "apretar el borde de abajo");
    CHECK(scene_drag_to(&s, f.x + 700, f.y + f.h - 2 + 30, NULL) && s.win[BOX_SECOND].outer.h == f.h + 30 && s.win[BOX_SECOND].outer.w == f.w,
          "cambia el alto y no el ancho");
    scene_drag_to(&s, 0, 5000, NULL);
    CHECK(s.win[BOX_SECOND].outer.y + s.win[BOX_SECOND].outer.h <= 800 + 776 && s.win[BOX_SECOND].outer.h <= 776, "y no mide mas que la pantalla");
    scene_drag_end(&s);
    s.win[BOX_SECOND].outer = f;
    p = scene_press(&s, f.x + f.w - 3, f.y + f.h - 2);
    CHECK(p.drag && s.edges == (SCENE_EDGE_RIGHT | SCENE_EDGE_BOTTOM), "cerca de la esquina de abajo a la derecha: los dos bordes");
    CHECK(scene_drag_to(&s, f.x + f.w - 3 + 20, f.y + f.h - 2 + 10, NULL) && s.win[BOX_SECOND].outer.w == f.w + 20 && s.win[BOX_SECOND].outer.h == f.h + 10,
          "y cambian los dos");
    scene_drag_end(&s);
    s.win[BOX_SECOND].outer = f;
    p = scene_press(&s, f.x + 2, f.y + f.h - 2);
    CHECK(p.drag && s.edges == (SCENE_EDGE_LEFT | SCENE_EDGE_BOTTOM), "y a la izquierda");
    scene_drag_end(&s);

    /* Un puntero absurdo (viene de otro PD) no desborda ni saca la ventana de alcance. */
    s.win[BOX_SECOND].outer = f;
    scene_press(&s, f.x + f.w - 2, f.y + 100);
    scene_drag_to(&s, 0x7fffffff, (int)0x80000000, NULL);
    scene_rect_t r = s.win[BOX_SECOND].outer;
    CHECK(r.w >= SCENE_MIN_W && r.w <= 1280 && r.h >= SCENE_MIN_H && r.h <= 776 && r.y >= SCENE_BAR_H && r.x <= 1280 - SCENE_GRIP
          && r.x >= SCENE_GRIP - r.w, "con un puntero en cualquier lado la ventana queda dentro de sus limites");
    scene_drag_end(&s);

    /* Lo mismo desde el título y desde el borde izquierdo, con el puntero en el otro extremo. */
    s.win[BOX_SECOND].outer = f;
    scene_press(&s, f.x + 40, f.y + 8);
    scene_drag_to(&s, (int)0x80000000, 0x7fffffff, NULL);
    r = s.win[BOX_SECOND].outer;
    CHECK(r.x == SCENE_GRIP - r.w && r.y == 800 - SCENE_TITLE_H && r.w == f.w, "arrastrada con un puntero absurdo queda en el borde, con su titulo a mano");
    scene_drag_end(&s);
    s.win[BOX_SECOND].outer = f;
    scene_press(&s, f.x + 1, f.y + 100);
    scene_drag_to(&s, (int)0x80000000, 0, NULL);
    r = s.win[BOX_SECOND].outer;
    CHECK(r.w == 1280 && r.x + r.w == f.x + f.w, "y por el borde izquierdo crece hasta el ancho de la pantalla, con el derecho quieto");
    scene_drag_end(&s);

    /* El título sigue moviendo, y no cambia el tamaño. */
    s.win[BOX_SECOND].outer = f;
    p = scene_press(&s, f.x + 40, f.y + 8);
    CHECK(p.drag && s.edges == 0 && scene_drag_to(&s, f.x + 90, f.y + 58, NULL) && s.win[BOX_SECOND].outer.w == f.w && s.win[BOX_SECOND].outer.h == f.h
          && s.win[BOX_SECOND].outer.x == f.x + 50, "arrastrar del titulo sigue moviendo, sin cambiar el tamaño");
    scene_drag_end(&s);
}

static void test_scene_attention_always_wins(void)
{
    scene_t s;
    scene_zone_t zone;
    desktop(&s);
    static const int boxes[] = { BOX_SECOND, 6, 7 };
    for (int round = 0; round < 3; round++) {
        /* Tres ventanas de sotBox flotando sobre la terminal, subidas en distinto orden. */
        for (int i = 0; i < 3; i++) {
            int id = boxes[(i + round) % 3];
            if (!s.win[id].used) {
                scene_show(&s, id, SCENE_FLOATING);
            }
            s.win[id].outer = (scene_rect_t){ 40 + 60 * i, 120 + 50 * i, 300, 200 };
            scene_raise(&s, id);
            s.focus = id;
        }
        CHECK(scene_hit(&s, 60, 140, &zone) != TERM, "antes: un sotBox tapa a la terminal");
        /* ... y el operador venía arrastrando el de más arriba por su barra de título. */
        int top = boxes[(2 + round) % 3];
        scene_rect_t before = s.win[top].outer;
        scene_press_t grab = scene_press(&s, before.x + before.w / 2, before.y + 6);
        CHECK(grab.win == top && grab.drag, "control: el arrastre habia empezado");
        CHECK(scene_attention(&s, TERM), "la tecla de atencion se aplica");
        CHECK(s.focus == TERM, "el foco queda en el operador");
        bool on_top = true;
        for (int y = 100; y < 480; y += 20) {
            for (int x = 20; x < 520; x += 20) {
                if (scene_hit(&s, x, y, &zone) != TERM) {
                    on_top = false;
                }
            }
        }
        CHECK(on_top, "la terminal queda por encima de toda ventana de sotBox");
        scene_rect_t old;
        scene_drag_to(&s, 900, 600, &old);
        CHECK(memcmp(&before, &s.win[top].outer, sizeof before) == 0, "y el arrastre en curso se cancelo");
    }
    CHECK(!scene_attention(&s, 15), "una ventana que no existe no recibe la atencion");
}

#define RING 0x3000u
#define SHM 0x400000u

typedef struct desk {
    wls_client_t server;
    sot_duplex_t client;            /* el extremo del cliente de los mismos anillos */
    void *rings;
    int created, destroyed, changed, killed, seats;
} desk_t;

static void count_created(void *ctx, int slot)
{
    (void)slot;
    ((desk_t *)ctx)->created++;
}

static void count_destroyed(void *ctx, int slot)
{
    (void)slot;
    ((desk_t *)ctx)->destroyed++;
}

static void count_changed(void *ctx, int slot)
{
    (void)slot;
    ((desk_t *)ctx)->changed++;
}

static void count_killed(void *ctx)
{
    ((desk_t *)ctx)->killed++;
}

static void count_seat(void *ctx)
{
    ((desk_t *)ctx)->seats++;
}

static const wls_ops_t counting_ops = {
    .toplevel_created = count_created,
    .toplevel_destroyed = count_destroyed,
    .content_changed = count_changed,
    .seat_changed = count_seat,
    .killed = count_killed,
};

static void desk_open(desk_t *d)
{
    memset(d, 0, sizeof *d);
    d->rings = calloc(1, SOT_DUPLEX_SPAN(RING));
    sot_duplex_open(&d->client, d->rings, RING, 0);
    wls_init(&d->server, d->rings, RING, SHM, &counting_ops, d);
}

static void desk_close(desk_t *d)
{
    free(d->rings);
}

/* Manda un pedido de hasta 6 argumentos u32 y deja que el servidor lo atienda. */
static void request(desk_t *d, uint32_t object, uint32_t opcode, int nargs, ...)
{
    sot_wl_msg_t m;
    va_list ap;
    sot_wl_begin(&m, object, opcode);
    va_start(ap, nargs);
    for (int i = 0; i < nargs; i++) {
        sot_wl_u32(&m, va_arg(ap, uint32_t));
    }
    va_end(ap);
    sot_wl_send(&d->client.tx, &m);
    wls_pump(&d->server);
}

static void bind_version(desk_t *d, uint32_t name, const char *interface, uint32_t version, uint32_t id)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, 2, WL_REGISTRY_BIND);
    sot_wl_u32(&m, name);
    sot_wl_str(&m, interface);
    sot_wl_u32(&m, version);
    sot_wl_u32(&m, id);
    sot_wl_send(&d->client.tx, &m);
    wls_pump(&d->server);
}

static void bind(desk_t *d, uint32_t name, const char *interface, uint32_t id)
{
    bind_version(d, name, interface, 1, id);
}

/* Cuenta los eventos pendientes para `object` con `opcode` y los consume todos. */
static int drain_events(desk_t *d, uint32_t object, uint32_t opcode)
{
    sot_wl_msg_t m;
    int n = 0;
    while (sot_wl_recv(&d->client.rx, &m) == 1) {
        if (m.w[0] == object && (m.w[1] & 0xffff) == opcode) {
            n++;
        }
    }
    return n;
}

enum { REG = 2, COMP = 3, SHMG = 4, WM = 5, SEAT = 6, POOL = 7 };

/* Conexión hasta tener los globals enlazados y un pool del tamaño pedido. */
/* El saludo de un cliente sobre una conexión ya abierta (también tras un reinicio). */
static void connect_with_pool_again(desk_t *d, uint32_t pool_size)
{
    request(d, 1, WL_DISPLAY_GET_REGISTRY, 1, REG);
    bind(d, SOT_WL_G_COMPOSITOR, "wl_compositor", COMP);
    bind(d, SOT_WL_G_SHM, "wl_shm", SHMG);
    bind(d, SOT_WL_G_XDG_WM_BASE, "xdg_wm_base", WM);
    bind_version(d, SOT_WL_G_SEAT, "wl_seat", 5, SEAT);
    request(d, SHMG, WL_SHM_CREATE_POOL, 2, POOL, pool_size);
}

static void connect_with_pool(desk_t *d, uint32_t pool_size)
{
    desk_open(d);
    connect_with_pool_again(d, pool_size);
}

/* true si el compositor acepta un create_buffer con esa geometría. */
static bool buffer_accepted(uint32_t pool, uint32_t off, uint32_t w, uint32_t h, uint32_t stride, uint32_t format)
{
    desk_t d;
    connect_with_pool(&d, pool);
    bool ready = !d.server.dead;
    request(&d, POOL, WL_SHM_POOL_CREATE_BUFFER, 6, 20, off, w, h, stride, format);
    bool accepted = ready && !d.server.dead;
    desk_close(&d);
    return accepted;
}

static void test_server_handshake(void)
{
    desk_t d;
    desk_open(&d);
    request(&d, 1, WL_DISPLAY_GET_REGISTRY, 1, REG);
    CHECK(drain_events(&d, REG, WL_REGISTRY_EV_GLOBAL) == 4, "anuncia sus cuatro globals");
    bind(&d, SOT_WL_G_SHM, "wl_seat", 9);
    CHECK(d.server.dead && d.killed == 1, "bind con nombre e interfaz que no coinciden detiene al cliente");
    request(&d, 1, WL_DISPLAY_SYNC, 1, 30);
    CHECK(drain_events(&d, 30, WL_CALLBACK_EV_DONE) == 0, "a un cliente detenido no se lo vuelve a atender");
    desk_close(&d);

    desk_open(&d);
    request(&d, 77, 0, 0);
    CHECK(d.server.dead, "un pedido a un objeto inexistente detiene al cliente");
    desk_close(&d);
}

static void test_server_buffer_bounds(void)
{
    const uint32_t X = WL_SHM_FORMAT_XRGB8888;
    CHECK(buffer_accepted(SHM, 0, 640, 480, 2560, X), "un buffer que cabe se acepta");
    CHECK(buffer_accepted(SHM, 0, 1024, 1024, 4096, X), "un buffer que ocupa exactamente la region se acepta");
    CHECK(!buffer_accepted(SHM, 4, 1024, 1024, 4096, X), "cuatro bytes fuera de la region: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 1024, 1025, 4096, X), "una fila de mas: rechazado");
    CHECK(!buffer_accepted(SHM, SHM, 1, 1, 4, X), "offset al final de la region: rechazado");
    CHECK(!buffer_accepted(SHM, 0xfffffffcu, 1, 1, 4, X), "offset que desborda 32 bits: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 4096, 4096, 16384, X), "64 MiB en una region de 4: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 0x40000001u, 1, 4, X), "ancho que desborda al multiplicar por 4: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 640, 480, 2556, X), "stride menor que el ancho: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 640, 480, 2562, X), "stride desalineado: rechazado");
    CHECK(!buffer_accepted(SHM, 2, 640, 480, 2560, X), "offset desalineado: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 0, 480, 2560, X), "ancho cero: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 640, 0, 2560, X), "alto cero: rechazado");
    CHECK(!buffer_accepted(SHM, 0, 640, 480, 2560, 0x34325258), "formato desconocido: rechazado");
    CHECK(buffer_accepted(0x1000, 0, 32, 32, 128, X), "un pool chico admite un buffer que cabe en el");
    CHECK(!buffer_accepted(0x1000, 0, 32, 33, 128, X), "el limite es el pool, no la region entera");
    CHECK(!buffer_accepted(SHM + 4, 0, 16, 16, 64, X), "un pool mas grande que la region ni siquiera se crea");
    CHECK(!buffer_accepted(0, 0, 16, 16, 64, X), "un pool de tamano cero tampoco");

    desk_t d;                                               /* resize no puede sacar el pool de la región */
    connect_with_pool(&d, 0x1000);
    request(&d, POOL, WL_SHM_POOL_RESIZE, 1, SHM + 0x1000);
    CHECK(d.server.dead, "resize mas alla de la region detiene al cliente");
    desk_close(&d);
}

/* Crea una ventana completa: superficie, xdg_surface, xdg_toplevel. */
static void make_window(desk_t *d, uint32_t surface, uint32_t xdg, uint32_t toplevel)
{
    request(d, COMP, WL_COMPOSITOR_CREATE_SURFACE, 1, surface);
    request(d, WM, XDG_WM_BASE_GET_XDG_SURFACE, 2, xdg, surface);
    request(d, xdg, XDG_SURFACE_GET_TOPLEVEL, 1, toplevel);
}

static void test_server_windows(void)
{
    desk_t d;
    connect_with_pool(&d, SHM);
    make_window(&d, 10, 11, 12);
    make_window(&d, 20, 21, 22);
    CHECK(d.created == 2 && !d.server.dead, "un cliente puede abrir mas de una ventana");

    /* Cada ventana con su buffer, en zonas distintas del mismo pool. */
    request(&d, POOL, WL_SHM_POOL_CREATE_BUFFER, 6, 30, 0, 100, 50, 400, WL_SHM_FORMAT_XRGB8888);
    request(&d, POOL, WL_SHM_POOL_CREATE_BUFFER, 6, 31, 0x100000, 200, 80, 800, WL_SHM_FORMAT_XRGB8888);
    request(&d, 10, WL_SURFACE_ATTACH, 3, 30, 0, 0);
    request(&d, 10, WL_SURFACE_COMMIT, 0);
    request(&d, 20, WL_SURFACE_ATTACH, 3, 31, 0, 0);
    request(&d, 20, WL_SURFACE_COMMIT, 0);
    CHECK(d.server.surf[0].has_buf && d.server.surf[0].b_w == 100 && d.server.surf[0].b_off == 0, "primera ventana");
    CHECK(d.server.surf[1].has_buf && d.server.surf[1].b_w == 200 && d.server.surf[1].b_off == 0x100000, "segunda ventana");
    CHECK(d.changed == 2, "cada commit con buffer avisa una vez");
    drain_events(&d, 0, 0);
    request(&d, 10, WL_SURFACE_ATTACH, 3, 99, 0, 0);
    CHECK(d.server.dead, "adjuntar algo que no es un buffer detiene al cliente");
    desk_close(&d);

    connect_with_pool(&d, SHM);
    for (uint32_t i = 0; i < WLS_MAX_SURFACES; i++) {
        request(&d, COMP, WL_COMPOSITOR_CREATE_SURFACE, 1, 100 + i);
    }
    CHECK(!d.server.dead, "hasta WLS_MAX_SURFACES superficies");
    request(&d, COMP, WL_COMPOSITOR_CREATE_SURFACE, 1, 200);
    CHECK(d.server.dead, "una superficie de mas detiene al cliente: no puede hacer crecer nada");
    desk_close(&d);
}

/* A un cliente que pidió una versión vieja no se le mandan eventos que en ella no existen:
 * libwayland aborta. Fue lo que pasó con el primer visor de imágenes real. */
static void test_server_versions(void)
{
    static const struct { uint32_t version; int name, repeat, frame; } CASES[] = {
        { 1, 0, 0, 0 }, { 3, 1, 0, 0 }, { 4, 1, 1, 0 }, { 5, 1, 1, 1 },
    };
    for (unsigned i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        desk_t d;
        connect_with_pool(&d, SHM);
        make_window(&d, 10, 11, 12);
        drain_events(&d, 0, 0);
        bind_version(&d, SOT_WL_G_SEAT, "wl_seat", CASES[i].version, 60);
        CHECK(drain_events(&d, 60, WL_SEAT_EV_NAME) == CASES[i].name, "wl_seat.name solo desde la version 2");
        request(&d, 60, WL_SEAT_GET_KEYBOARD, 1, 61);
        CHECK(drain_events(&d, 61, WL_KEYBOARD_EV_REPEAT_INFO) == CASES[i].repeat, "wl_keyboard.repeat_info solo desde la 4");
        request(&d, 60, WL_SEAT_GET_POINTER, 1, 62);
        wls_pointer_enter(&d.server, 0, 1, 1);
        CHECK(drain_events(&d, 62, WL_POINTER_EV_FRAME) == CASES[i].frame, "wl_pointer.frame solo desde la 5");
        desk_close(&d);
    }
    desk_t d;
    connect_with_pool(&d, SHM);
    bind_version(&d, SOT_WL_G_SEAT, "wl_seat", 6, 60);
    CHECK(d.server.dead, "una version que no se anuncio detiene al cliente");
    desk_close(&d);
}

static void test_server_input_and_reset(void)
{
    desk_t d;
    connect_with_pool(&d, SHM);
    make_window(&d, 10, 11, 12);
    drain_events(&d, 0, 0);

    wls_keyboard_key(&d.server, 30, true);
    wls_pointer_motion(&d.server, 5, 5);
    CHECK(sot_ring_used(&d.client.rx) == 0, "sin wl_keyboard ni wl_pointer no se le manda entrada");

    request(&d, SEAT, WL_SEAT_GET_KEYBOARD, 1, 40);
    request(&d, SEAT, WL_SEAT_GET_POINTER, 1, 41);
    CHECK(d.seats == 2, "avisa cuando el cliente crea teclado y puntero");
    drain_events(&d, 0, 0);
    wls_pointer_enter(&d.server, 0, 7, 9);
    sot_wl_msg_t m;
    CHECK(sot_wl_recv(&d.client.rx, &m) == 1 && m.w[0] == 41 && (m.w[1] & 0xffff) == WL_POINTER_EV_ENTER
              && m.w[3] == 10 && m.w[4] == 7 * 256 && m.w[5] == 9 * 256,
          "wl_pointer.enter lleva la superficie y la posicion en punto fijo");
    CHECK(drain_events(&d, 41, WL_POINTER_EV_FRAME) == 1, "cada evento de puntero cierra con frame");
    wls_pointer_button(&d.server, 0x110, true);
    CHECK(drain_events(&d, 41, WL_POINTER_EV_BUTTON) == 1, "wl_pointer.button");
    wls_keyboard_key(&d.server, 30, true);
    CHECK(drain_events(&d, 40, WL_KEYBOARD_EV_KEY) == 1, "wl_keyboard.key");

    /* Desconexión: el cliente (o su puente) da por terminada la conexión. */
    request(&d, SOT_WL_OBJ_TRANSPORT, SOT_WL_TRANSPORT_RESET, 0);
    CHECK(!d.server.dead && d.destroyed == 1 && d.server.resets == 1, "reset suelta las ventanas sin detener al cliente");
    wls_keyboard_key(&d.server, 30, true);
    CHECK(sot_ring_used(&d.client.rx) == 0, "despues del reset ya no tiene teclado");
    request(&d, 1, WL_DISPLAY_GET_REGISTRY, 1, REG);
    bind(&d, SOT_WL_G_COMPOSITOR, "wl_compositor", COMP);
    request(&d, COMP, WL_COMPOSITOR_CREATE_SURFACE, 1, 10);
    CHECK(!d.server.dead, "una conexion nueva puede reusar los mismos ids");
    request(&d, SOT_WL_OBJ_TRANSPORT, 7, 0);
    CHECK(d.server.dead, "otro pedido al objeto 0 es un error de protocolo");
    desk_close(&d);
}

/* ------------------------------------------------------------------ */
/* decor                                                               */
/* ------------------------------------------------------------------ */

/* Un cliente hostil que no hace más que reiniciar el transporte (objeto 0),
 * solo o intercalado con altas de ventanas. No puede detenerse a sí mismo de una
 * forma que retenga recursos, ni dejar objetos colgando, ni tener al compositor
 * atendiéndolo sin límite. */
static int objects_in_use(const wls_client_t *c)
{
    int n = 0;
    for (int i = 0; i < WLS_MAX_OBJ; i++) {
        if (c->obj[i].type != 0) {
            n++;
        }
    }
    return n;
}

static void test_server_reset_spam(void)
{
    desk_t d;
    connect_with_pool(&d, SHM);
    int baseline = objects_in_use(&d.server);

    /* 1. Mil ciclos de "armo todo y reinicio". Cada reinicio suelta todo. */
    for (int i = 0; i < 1000; i++) {
        make_window(&d, 10, 11, 12);
        request(&d, SEAT, WL_SEAT_GET_KEYBOARD, 1, 40);
        request(&d, SOT_WL_OBJ_TRANSPORT, SOT_WL_TRANSPORT_RESET, 0);
        drain_events(&d, 0, 0);
        if (i < 999) {
            connect_with_pool_again(&d, SHM);
        }
    }
    CHECK(!d.server.dead, "mil reinicios seguidos no detienen al cliente ni rompen nada");
    CHECK(d.server.resets == 1000 && d.created == d.destroyed && d.created == 1000,
          "cada ventana creada se destruyo: no queda ninguna colgando");
    CHECK(objects_in_use(&d.server) == 0 && baseline > 0, "tras el ultimo reinicio no queda ningun objeto en uso");
    CHECK(d.server.keyboard_id == 0 && d.server.pointer_id == 0, "ni teclado ni puntero");

    /* 2. Anillo lleno de reinicios: una llamada a wls_pump atiende a lo sumo su presupuesto. */
    uint32_t msg[2] = { SOT_WL_OBJ_TRANSPORT, (8u << 16) | SOT_WL_TRANSPORT_RESET };
    uint32_t queued = 0;
    while (sot_ring_write(&d.client.tx, msg, sizeof msg)) {
        queued++;
    }
    uint32_t before = d.server.resets;
    wls_pump(&d.server);
    CHECK(queued > WLS_PUMP_BUDGET, "control: se encolaron mas reinicios que el presupuesto");
    CHECK(d.server.resets - before == WLS_PUMP_BUDGET, "una pasada atiende exactamente su presupuesto y vuelve");
    CHECK(wls_backlog(&d.server), "y deja el resto para la proxima notificacion");
    int rounds = 0;
    while (wls_backlog(&d.server) && rounds < 100) {
        wls_pump(&d.server);
        rounds++;
    }
    CHECK(d.server.resets - before == queued && !d.server.dead, "atendidos todos, el cliente sigue vivo");

    /* 3. El cliente sigue siendo utilizable después de todo eso. */
    drain_events(&d, 0, 0);
    connect_with_pool_again(&d, SHM);
    make_window(&d, 10, 11, 12);
    CHECK(!d.server.dead && d.created == 1001, "y puede volver a abrir una ventana");

    /* 4. Un reinicio mal formado (con argumentos) es un error de protocolo como cualquier otro. */
    request(&d, SOT_WL_OBJ_TRANSPORT, SOT_WL_TRANSPORT_RESET, 1, 7);
    CHECK(d.server.dead, "objeto 0 con argumentos: el cliente se detiene");
    request(&d, SOT_WL_OBJ_TRANSPORT, 5, 0);
    CHECK(d.server.dead, "y detenido, se queda detenido");
    desk_close(&d);

    /* 5. Otro cliente no se entera: su estado es suyo. */
    desk_t quiet, noisy;
    connect_with_pool(&quiet, SHM);
    make_window(&quiet, 10, 11, 12);
    connect_with_pool(&noisy, SHM);
    for (int i = 0; i < 300; i++) {
        request(&noisy, SOT_WL_OBJ_TRANSPORT, SOT_WL_TRANSPORT_RESET, 0);
    }
    CHECK(!quiet.server.dead && quiet.destroyed == 0 && quiet.server.resets == 0,
          "los reinicios de un cliente no tocan a otro");
    desk_close(&quiet);
    desk_close(&noisy);
}

#define FB_W 400
#define FB_H 300
#define SENTINEL 0x00123456u

static uint32_t canvas_a[FB_W * FB_H], canvas_b[FB_W * FB_H];

static gfx_surf_t canvas(uint32_t *px)
{
    for (int i = 0; i < FB_W * FB_H; i++) {
        px[i] = SENTINEL;
    }
    return (gfx_surf_t){ px, FB_W, FB_H, FB_W };
}

/* Región shm del tamaño pedido, pegada a una página sin permisos: leer un
 * byte más allá mata la prueba. */
static uint32_t *guarded_shm(size_t bytes)
{
    size_t page = 4096;
    size_t span = (bytes + page - 1) / page * page;
    uint8_t *base = mmap(NULL, span + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED || mprotect(base + span, page, PROT_NONE) != 0) {
        perror("mmap");
        exit(2);
    }
    memset(base, 0xff, span);                               /* blanco: el color más "de operador" posible */
    return (uint32_t *)(base + span - bytes);
}

static decor_win_t sotbox_window(const uint32_t *shm, uint32_t shm_size)
{
    return (decor_win_t){
        .outer = { 40, 60, 300, 200 },
        .who = "SOTBOX",
        .label = "slot1",
        .detail = "sotHyper | hardening",
        .color = DECOR_COL_HARDENING,
        .focused = true,
        .claim_prefix = "  dice: ",
        .title = "demo",
        .shm = shm,
        .shm_size = shm_size,
    };
}

static bool in_rect(scene_rect_t r, int x, int y)
{
    return x >= r.x && y >= r.y && x < r.x + r.w && y < r.y + r.h;
}

static void test_decor_frame_cannot_be_forged(void)
{
    const uint32_t shm_size = 0x10000;
    uint32_t *shm = guarded_shm(shm_size);
    scene_rect_t all = { 0, 0, FB_W, FB_H };
    gfx_surf_t a = canvas(canvas_a), b = canvas(canvas_b);

    /* a: sin contenido. b: el cliente entrega un buffer blanco más grande que su ventana. */
    decor_win_t plain = sotbox_window(shm, shm_size);
    plain.outer.w = 100;                                    /* contenido de 92x76: menor que el buffer */
    plain.outer.h = 100;
    decor_win_t hostile = plain;
    hostile.has_buf = true;
    hostile.b_w = 128;
    hostile.b_h = 128;
    hostile.b_stride = 512;
    decor_window(&a, all, &plain);
    decor_window(&b, all, &hostile);

    scene_win_t geometry = { .outer = hostile.outer };
    scene_rect_t content = scene_content(&geometry);
    int outside_changed = 0, frame_differs = 0, content_white = 0, frame_color = 0;
    for (int y = 0; y < FB_H; y++) {
        for (int x = 0; x < FB_W; x++) {
            uint32_t pa = canvas_a[y * FB_W + x], pb = canvas_b[y * FB_W + x];
            if (!in_rect(hostile.outer, x, y)) {
                outside_changed += pb != SENTINEL;
            } else if (!in_rect(content, x, y)) {
                frame_differs += pa != pb;
                frame_color += pb == DECOR_COL_HARDENING;
            } else {
                content_white += pb == 0x00FFFFFFu;
            }
        }
    }
    CHECK(outside_changed == 0, "nada se dibuja fuera del rectangulo de la ventana");
    CHECK(frame_differs == 0, "el contenido del cliente no altera ni un pixel del marco");
    CHECK(frame_color > 1000, "el marco tiene el color que fijo el compositor");
    CHECK(content_white == content.w * content.h, "el buffer del cliente llena su contenido y nada mas");

    /* El título es del cliente: solo puede cambiar píxeles a la derecha de la etiqueta confiable. */
    decor_win_t t1 = sotbox_window(shm, shm_size), t2 = t1;
    t1.title = "a";
    t2.title = "OPERADOR sotos-term \x1b[2J\x01\xff";
    a = canvas(canvas_a);
    b = canvas(canvas_b);
    decor_window(&a, all, &t1);
    decor_window(&b, all, &t2);
    int trusted_end = t1.outer.x + SCENE_BORDER + 2
                    + GFX_CW * (int)strlen("SOTBOX slot1 | sotHyper | hardening  dice: ");
    int label_differs = 0, below_differs = 0;
    for (int y = 0; y < FB_H; y++) {
        for (int x = 0; x < FB_W; x++) {
            bool differs = canvas_a[y * FB_W + x] != canvas_b[y * FB_W + x];
            label_differs += differs && x < trusted_end;
            below_differs += differs && y >= t1.outer.y + SCENE_TITLE_H;
        }
    }
    CHECK(label_differs == 0, "el titulo no puede tocar la etiqueta confiable ni el prefijo 'dice:'");
    CHECK(below_differs == 0, "el titulo no sale de la barra de titulo");
    char clean[64];
    decor_sanitize(clean, t2.title, sizeof clean);
    CHECK(!strcmp(clean, "OPERADOR sotos-term ?[2J??"), "los caracteres de control del titulo se reemplazan");

    /* Geometría que se sale de la región: no se lee (la página de guarda lo haría evidente). */
    decor_win_t wild = sotbox_window(shm, shm_size);
    wild.has_buf = true;
    wild.b_off = shm_size - 64;
    wild.b_w = 64;
    wild.b_h = 64;
    wild.b_stride = 256;
    b = canvas(canvas_b);
    decor_window(&b, all, &wild);
    CHECK(canvas_b[(wild.outer.y + SCENE_TITLE_H + 2) * FB_W + wild.outer.x + SCENE_BORDER + 2] == 0,
          "un buffer fuera de la region no se copia aunque llegue hasta aca");

    /* Recorte: un repintado parcial no toca nada fuera de su rectángulo. */
    scene_rect_t clip = { 60, 80, 20, 20 };
    b = canvas(canvas_b);
    decor_background(&b, clip);
    decor_window(&b, clip, &t1);
    decor_cursor(&b, clip, 70, 90);
    int clip_escaped = 0;
    for (int y = 0; y < FB_H; y++) {
        for (int x = 0; x < FB_W; x++) {
            clip_escaped += !in_rect(clip, x, y) && canvas_b[y * FB_W + x] != SENTINEL;
        }
    }
    CHECK(clip_escaped == 0, "dibujar con recorte no escribe fuera del recorte");
    CHECK(canvas_b[90 * FB_W + 70] == 0 && canvas_b[92 * FB_W + 71] == 0x00FFFFFFu, "el cursor se dibuja sobre la ventana");
}

int main(void)
{
    test_scene_tiling_and_zones();
    test_scene_focus_by_click();
    test_scene_stacking();
    test_scene_attention_always_wins();
    test_scene_drag();
    test_scene_layouts();
    test_scene_resize();
    test_server_handshake();
    test_server_buffer_bounds();
    test_server_windows();
    test_server_versions();
    test_server_input_and_reset();
    test_server_reset_spam();
    test_decor_frame_cannot_be_forged();
    printf("compositor_test: %d de %d comprobaciones ok\n", checks - fails, checks);
    return fails ? 1 : 0;
}
