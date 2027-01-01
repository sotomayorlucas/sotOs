/* SPDX-License-Identifier: MIT
 * sot/zwm.h · Z Server: lo que se dicen z-core (el mecanismo) y z-wm (la política).
 *
 * Todo es asíncrono: dos regiones de un solo escritor y una notificación por
 * sentido. z-core nunca llama a z-wm ni espera su respuesta.
 *
 *   z-core -> z-wm   un anillo de registros z_wm_event_t (sot/ring.h): qué
 *                    superficies hay, y lo que el operador hizo que le toca
 *                    decidir a la política (un clic fuera del contenido con
 *                    foco, un arrastre, un atajo). Desde v1.4 un arrastre que
 *                    empieza en el borde de una ventana le cambia el tamaño, y
 *                    hay atajos para el mosaico: los dos son decisiones de z-wm
 *                    sobre rectángulos, con los mismos eventos de siempre.
 *   z-wm -> z-core   z_scene_t, publicada con un contador par/impar: dónde va
 *                    cada superficie, en qué orden, cuál tiene el foco.
 *
 * Lo que z-wm NO ve ni propone: píxeles, títulos, teclas, la posición del
 * puntero fuera de un arrastre, ni el dominio de confianza de nadie. De una
 * superficie conoce un identificador opaco y lo que z-core le cuenta en
 * Z_EV_SURFACE; el `trust_domain` viaja en ese evento como dato y no existe en
 * z_scene_t: no hay campo donde z-wm pueda escribirlo.
 *
 * z-core valida cada escena antes de usarla (zscene.c) y se queda con la última
 * válida: si z-wm se cuelga o falla, la pantalla se sigue componiendo con ella.
 * Cada evento lleva un número; z-wm dice en la escena hasta cuál atendió
 * (`acked_event`), y eso es su latido.
 */
#pragma once
#include <stdint.h>

#ifndef Z_SCENE_MAX
#define Z_SCENE_MAX 32u                 /* superficies en una escena */
#endif
#define Z_WM_RING 0x3000u               /* bytes del anillo de eventos */

/* ---- eventos: z-core -> z-wm ---- */
enum {
    Z_EV_RESET = 1,         /* z-wm arranca (o vuelve): olvida todo. a = ancho, b = alto de la pantalla */
    Z_EV_SURFACE = 2,       /* hay una superficie: ver z_wm_event_t */
    Z_EV_GONE = 3,          /* la superficie `gid` ya no existe */
    Z_EV_ROLE = 4,          /* `gid` cambió de rol: a = Z_ROLE_* */
    Z_EV_DEAD = 5,          /* el cliente de `gid` quedó detenido: no puede tener el foco */
    Z_EV_PRESS = 6,         /* botón izquierdo en (x, y): gid = lo que había debajo (0: nada), a = Z_ZONE_* */
    Z_EV_MOTION = 7,        /* el puntero se movió con ese botón apretado */
    Z_EV_RELEASE = 8,
    Z_EV_SHORTCUT = 9,      /* a = Z_KEY_*, b = su argumento */
    Z_EV_PING = 10,         /* nada que hacer: solo acusar recibo */
    Z_EV_TEST = 11,         /* GANCHO DE PRUEBA: a = Z_TEST_* */
};

enum { Z_ROLE_TILED = 0, Z_ROLE_FLOATING = 1, Z_ROLE_OVERLAY = 2 };
enum { Z_ZONE_NONE = 0, Z_ZONE_TITLE = 1, Z_ZONE_BORDER = 2, Z_ZONE_CONTENT = 3 };
enum {
    Z_KEY_ATTENTION = 1,    /* Super+Esc. z-core ya le dio el foco al operador: es un aviso */
    Z_KEY_NEXT = 2,         /* Super+Tab */
    Z_KEY_OVERLAY = 3,      /* Super+Space */
    Z_KEY_WORKSPACE = 4,    /* Super+1..4: b = cuál */
    Z_KEY_SEND = 5,         /* Super+Shift+1..4: la ventana con foco va a ese escritorio */
    /* Z Server v2 (v1.4). z-core no sabe qué hace cada una: manda la tecla y la política decide. */
    Z_KEY_LAYOUT = 6,       /* Super+L: el reparto siguiente del mosaico */
    Z_KEY_MASTER = 7,       /* Super+M: la ventana con foco pasa a ser la principal */
    Z_KEY_TILE = 8,         /* Super+T: la ventana con foco entra al mosaico, o sale de él */
    Z_KEY_SPLIT = 9,        /* Super+Left / Super+Right: la división del mosaico se corre. b = Z_DIR_LEFT o Z_DIR_RIGHT */
    Z_KEY_RESIZE = 10,      /* Super+Shift+flecha: la ventana con foco cambia de tamaño. b = Z_DIR_* */
};
enum { Z_DIR_LEFT = 0, Z_DIR_RIGHT = 1, Z_DIR_UP = 2, Z_DIR_DOWN = 3 };
enum { Z_TEST_CRASH = 1, Z_TEST_HANG = 2 };

/* Z_EV_SURFACE.flags */
#define Z_SURF_RESTORE 1u   /* la superficie ya estaba en pantalla: x, y, w, h, z_order y wm_flags son los que tenía */
#define Z_SURF_FOCUS 2u     /* y tenía el foco */

typedef struct z_wm_event {
    uint32_t seq;           /* 1, 2, 3...: lo que z-wm acusa en z_scene_t.acked_event */
    uint32_t epoch;         /* cuál arranque de z-wm: los de otro se ignoran */
    uint16_t type;          /* Z_EV_* */
    uint16_t trust_domain;  /* Z_EV_SURFACE: Z_TRUST_* (sot/zsurface.h). Es un dato: z-wm no lo puede cambiar */
    uint32_t gid;           /* identificador opaco de la superficie */
    uint32_t order;         /* Z_EV_SURFACE: lugar fijo de la superficie (0..Z_SCENE_MAX-1); ordena el mosaico */
    uint32_t a, b;
    int32_t x, y, w, h;     /* puntero, o rectángulo de una superficie restaurada; w y h de Z_EV_SURFACE sin restaurar: tamaño pedido, o 0 */
    uint32_t z_order;
    uint32_t flags;         /* Z_SURF_* */
    uint32_t wm_flags;      /* lo que z-wm había puesto en z_scene_entry_t.flags */
} z_wm_event_t;
_Static_assert(sizeof(z_wm_event_t) == 56, "un evento mide 56 bytes");

/* ---- escena: z-wm -> z-core ---- */

/* z_scene_entry_t.flags. z-core entiende solo el primero; los demás se los
 * guarda a z-wm y se los devuelve si hay que reiniciarlo. */
#define Z_WIN_VISIBLE 1u
#define Z_WIN_WM_MASK 0xFFFFFFFEu

typedef struct z_scene_entry {
    uint32_t gid;
    int32_t x, y, w, h;     /* por fuera, con el marco que dibuja z-core */
    uint32_t z_order;       /* mayor = más arriba */
    uint32_t flags;
    uint32_t _rsvd;
} z_scene_entry_t;
_Static_assert(sizeof(z_scene_entry_t) == 32, "una entrada mide 32 bytes");

typedef struct z_scene {
    uint32_t seq;           /* impar mientras z-wm escribe; par y distinto: escena nueva */
    uint32_t epoch;         /* el del Z_EV_RESET al que responde */
    uint32_t acked_event;   /* último evento atendido */
    uint32_t attention_ack; /* último Z_KEY_ATTENTION atendido (su seq) */
    uint32_t count;         /* entradas válidas */
    uint32_t focus_gid;     /* 0: nadie */
    uint32_t workspace;     /* cuál se ve: solo para mostrarlo */
    uint32_t _rsvd;
    z_scene_entry_t entry[Z_SCENE_MAX];
} z_scene_t;
_Static_assert(sizeof(z_scene_t) == 32 + 32 * Z_SCENE_MAX, "la escena entra en una página");
