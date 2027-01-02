/* SPDX-License-Identifier: MIT
 * scene · geometría del escritorio: ventanas, orden de apilado, a qué le pega
 * un clic, y arrastre.
 *
 * Lógica pura: no conoce Microkit, ni Wayland, ni píxeles. El compositor le
 * cuenta qué ventanas existen y dónde está el puntero; `scene` contesta qué
 * ventana y qué zona hay debajo y qué corresponde hacer. Está separada para
 * poder probarla en el host (tests/host/compositor_test.c): de estas
 * decisiones depende que el foco y el arrastre no se puedan engañar.
 *
 * Qué garantiza:
 *  - Una ventana nunca queda sobre la barra superior ni fuera de alcance: el
 *    arrastre recorta (scene_drag_to), y redimensionar también.
 *  - El clic que le da el foco a una ventana no se le entrega a su cliente.
 *  - Solo la zona de contenido de la ventana con foco recibe el puntero; el
 *    marco y la barra de título son siempre del compositor.
 *  - Una ventana nunca mide menos que SCENE_MIN_W x SCENE_MIN_H ni más que la
 *    pantalla: ni por el mosaico, ni por el teclado, ni por el puntero.
 *
 * Desde v1.4 (Z Server v2): tres repartos del mosaico, una división que se
 * corre, promover una ventana a principal, y redimensionar con el teclado o
 * arrastrando un borde. Todo son cuentas con rectángulos: acá no hay un píxel.
 *
 * Qué no hace: minimizar, maximizar, varios monitores.
 */
#pragma once
#include <stdbool.h>

#ifndef SCENE_MAX_WIN            /* los arneses de CBMC la achican: el código es el mismo */
#define SCENE_MAX_WIN 32
#endif

/* Medidas del marco de confianza. Las comparte quien dibuja (decor.c). */
#define SCENE_BAR_H   24    /* barra superior del escritorio */
#define SCENE_BORDER  4
#define SCENE_TITLE_H 20
#define SCENE_LEFT_W  648   /* ancho de la columna izquierda del mosaico */
#define SCENE_GRIP    48    /* cuánto de la barra de título queda siempre a la vista */
/* Z Server v2 (v1.4). */
#define SCENE_MIN_W   160   /* lo menos que mide una ventana por fuera, al redimensionarla */
#define SCENE_MIN_H   96
#define SCENE_STEP    32    /* cuánto cambia con cada atajo de teclado */
#define SCENE_SPLIT_STEP 64 /* cuánto se corre la división del mosaico con cada atajo */
#define SCENE_SPLIT_MIN 320 /* lo menos que mide cada lado de esa división */
#define SCENE_CORNER  16    /* cerca de una esquina inferior, el borde redimensiona en los dos sentidos */

typedef struct scene_rect {
    int x, y, w, h;
} scene_rect_t;

typedef enum {
    SCENE_TILED,        /* la ubica el mosaico hasta que el operador la arrastra */
    SCENE_FLOATING,     /* flota desde que aparece */
    SCENE_OVERLAY,      /* centrada, siempre arriba, modal mientras se ve */
} scene_kind_t;

typedef enum {
    SCENE_ZONE_NONE,    /* fondo */
    SCENE_ZONE_BAR,     /* barra superior */
    SCENE_ZONE_TITLE,   /* barra de título de una ventana */
    SCENE_ZONE_BORDER,
    SCENE_ZONE_CONTENT,
} scene_zone_t;

/* Cómo reparte el mosaico la pantalla entre las ventanas SCENE_TILED. */
typedef enum {
    SCENE_LAYOUT_MASTER,    /* una principal a la izquierda y las demás apiladas a la derecha (el de siempre) */
    SCENE_LAYOUT_COLUMNS,   /* todas en columnas iguales */
    SCENE_LAYOUT_GRID,      /* en grilla: tantas columnas como haga falta para que sea casi cuadrada */
    SCENE_LAYOUTS,
} scene_layout_t;

/* Qué bordes de una ventana se están arrastrando. El de arriba no: es la barra de título, que mueve. */
#define SCENE_EDGE_LEFT 1
#define SCENE_EDGE_RIGHT 2
#define SCENE_EDGE_BOTTOM 4

typedef struct scene_win {
    bool used;
    bool visible;
    bool focusable;     /* falso para un cliente detenido */
    bool moved;         /* el operador la arrastró o le cambió el tamaño: el mosaico ya no la toca */
    scene_kind_t kind;
    scene_rect_t outer; /* marco incluido */
    int rank;           /* su lugar en el mosaico, de 0 a SCENE_MAX_WIN - 1: la de menor número va primero (a igual
                         * número, la de menor id). Una ventana nueva entra con su id: el orden de arranque no
                         * depende de quién llegó antes */
} scene_win_t;

typedef struct scene {
    int screen_w, screen_h;
    scene_win_t win[SCENE_MAX_WIN];
    int z[SCENE_MAX_WIN];       /* ids, del fondo hacia arriba */
    int nz;
    int focus;                  /* id o -1 */
    int drag;                   /* id que se está arrastrando o -1 */
    int grab_dx, grab_dy;       /* del puntero a la esquina de la ventana arrastrada (o al borde, si se redimensiona) */
    int floats;                 /* cuántas flotantes se ubicaron (para la cascada) */
    int edges;                  /* SCENE_EDGE_*: el arrastre en curso cambia el tamaño por esos bordes; 0: la mueve */
    scene_layout_t layout;      /* cómo reparte el mosaico */
    int split;                  /* SCENE_LAYOUT_MASTER: ancho de la columna de la principal */
} scene_t;

/* Qué corresponde hacer con una pulsación del botón izquierdo. */
typedef struct scene_press {
    int win;                    /* ventana bajo el puntero o -1 */
    scene_zone_t zone;
    bool focus;                 /* el foco pasa a `win` */
    bool raise;                 /* `win` sube al frente */
    bool drag;                  /* empieza un arrastre de `win`: la mueve (desde el título) o le cambia el tamaño (desde un borde) */
    bool deliver;               /* la pulsación es para el cliente de `win` */
} scene_press_t;

void scene_init(scene_t *s, int screen_w, int screen_h);

/* Altas, bajas y visibilidad. `id` lo elige el llamador (0..SCENE_MAX_WIN-1). */
bool scene_show(scene_t *s, int id, scene_kind_t kind);
/* Lo mismo para una ventana flotante cuyo contenido mide w x h (recortado a la pantalla). */
bool scene_show_floating(scene_t *s, int id, int w, int h);
void scene_hide(scene_t *s, int id);
void scene_set_visible(scene_t *s, int id, bool visible);

/* Recalcula el mosaico de las ventanas SCENE_TILED que nadie movió. */
void scene_retile(scene_t *s);

/* ---- Z Server v2: el mosaico y el tamaño, a pedido del operador ---- */

/* Cambia el reparto del mosaico. true si cambió algo. */
bool scene_set_layout(scene_t *s, scene_layout_t layout);
/* Corre la división de SCENE_LAYOUT_MASTER `delta` píxeles (negativo: hacia la izquierda), sin dejar
 * a ningún lado con menos de SCENE_SPLIT_MIN. true si se movió. */
bool scene_split_by(scene_t *s, int delta);
/* Pone una ventana del mosaico primera: pasa a ser la principal. true si cambió el orden. */
bool scene_promote(scene_t *s, int id);
/* Mete una ventana en el mosaico (deja de flotar, o vuelve si se la había movido) o la saca (queda
 * donde está y el mosaico no la toca más). true si cambió. Un overlay no entra. */
bool scene_tile(scene_t *s, int id, bool tiled);
/* Cambia el tamaño de una ventana en (dw, dh), por su borde derecho y su borde inferior. Recorta a
 * los mínimos y a la pantalla. Una ventana del mosaico sale de él. true si cambió. */
bool scene_resize_by(scene_t *s, int id, int dw, int dh);

scene_rect_t scene_content(const scene_win_t *w);
bool scene_rect_intersect(scene_rect_t a, scene_rect_t b, scene_rect_t *out);
scene_rect_t scene_rect_union(scene_rect_t a, scene_rect_t b);

/* Ventana visible más alta bajo (x, y), o -1; `zone` dice qué parte. */
int scene_hit(const scene_t *s, int x, int y, scene_zone_t *zone);

/* Sube una ventana al frente (debajo de los overlays). true si cambió el orden. */
bool scene_raise(scene_t *s, int id);

/* Tecla de atención segura: le da el foco a `operator_id` y la sube por encima
 * de toda ventana que no sea un overlay, pase lo que pase con las demás. Cancela
 * un arrastre en curso. true si la ventana existe y quedó con el foco. */
bool scene_attention(scene_t *s, int operator_id);

/* Decide y aplica (foco, orden, inicio de arrastre) una pulsación en (x, y). */
scene_press_t scene_press(scene_t *s, int x, int y);

/* Mueve la ventana arrastrada, o le cambia el tamaño si el arrastre empezó en un borde. true si
 * cambió; `old` es el rectángulo que tenía. */
bool scene_drag_to(scene_t *s, int x, int y, scene_rect_t *old);
void scene_drag_end(scene_t *s);

/* Ventana cuyo CONTENIDO debe recibir el puntero en (x, y): solo la que tiene
 * el foco, y solo si es ella la que se ve ahí. -1 si ninguna. */
int scene_pointer_target(const scene_t *s, int x, int y);

/* Siguiente ventana enfocable después de `from`, sin contar overlays. -1 si no hay. */
int scene_next_focusable(const scene_t *s, int from);

/* Lleva un valor absoluto normalizado [0, max] a un píxel [0, extent-1]. */
int scene_abs_to_px(unsigned value, unsigned max, int extent);
