/* SPDX-License-Identifier: MIT
 * sotOs compositor · compositor Wayland por software, confiable, sobre Microkit.
 *
 * Este archivo es el PD: une las piezas y decide la política. Las piezas son
 * lógica pura y se prueban en el host (tests/host/compositor_test.c):
 *   wl_server.c  protocolo Wayland de un cliente y validación de sus buffers
 *   scene.c      geometría, orden de apilado, a qué le pega un clic, arrastre
 *   decor.c      todo lo que se dibuja: marcos, barra, contenido, cursor
 *   gpu_backend.c  scanout por el driver virtio-gpu de sDDF
 *
 * Qué es confiable acá y por qué:
 *  - La identidad de un cliente es el canal por el que llega su notificación.
 *    Lo fija el SDF (tabla de capacidades de seL4); el cliente no la elige.
 *  - El marco, el color y la etiqueta de cada ventana los dibuja este PD con
 *    datos de la tabla estática `clients[]` y de la página de estado de Mercury.
 *    Nada de lo que envía el cliente entra en esa zona: su título se muestra
 *    aparte, saneado y, para un sotBox, precedido de "dice:".
 *  - Los buffers de los clientes están mapeados en solo lectura. Antes de cada
 *    copia se valida (offset, w, h, stride) contra el tamaño de la región.
 *  - Teclas y puntero llegan solo acá, y de acá solo a la ventana con foco. Con
 *    Super apretada ninguna tecla se reenvía: son del compositor (Super+Esc es
 *    la tecla de atención segura y además trae al operador al frente).
 *  - El clic que cambia el foco y todo lo que pasa sobre un marco o una barra
 *    de título (arrastrar) es del compositor: no se le entrega a ningún cliente.
 *
 * Límites (cada uno con su TODO):
 *  - Una ventana puede tapar el marco de otra: es un escritorio con ventanas
 *    apiladas. Lo que nunca se tapa es la barra superior, que dice quién tiene
 *    el foco.
 *  - Sin redimensionar, sin popups, sin subsuperficies, sin wl_output.
 *  - Los eventos no llevan hora real: `time` es un contador (no hay reloj en
 *    este PD).
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/input.h>
#include <sot/wl.h>
#include <sot/mercury_status.h>
#include "layout.h"
#include "gfx.h"
#include "gpu_backend.h"
#include "scene.h"
#include "decor.h"
#include "wl_server.h"

#define CH_GPU 1
#define CH_INPUT 2
#define CH_MERCURY 4

#define SHM_SIZE ((uint32_t)L_WL_SHM_SIZE)

enum { CLASS_OPERATOR = 0, CLASS_SOTBOX = 1 };

/* ---- símbolos que rellena el SDF ---- */
uintptr_t fb_vaddr;
uintptr_t input_ring_vaddr;
uintptr_t mercury_status_vaddr;
uintptr_t wl_term_ctrl_vaddr, wl_term_shm_vaddr;
uintptr_t wl_launcher_ctrl_vaddr, wl_launcher_shm_vaddr;
uintptr_t wl_mercui_ctrl_vaddr, wl_mercui_shm_vaddr;
uintptr_t wl_slot0_ctrl_vaddr, wl_slot0_shm_vaddr;
uintptr_t wl_slot1_ctrl_vaddr, wl_slot1_shm_vaddr;
uintptr_t wl_slot1b_ctrl_vaddr, wl_slot1b_shm_vaddr;
uintptr_t wl_slot1c_ctrl_vaddr, wl_slot1c_shm_vaddr;
uintptr_t wl_slot2_ctrl_vaddr, wl_slot2_shm_vaddr;

/* ------------------------------------------------------------------ */
/* Clientes: la tabla estática de la que sale toda identidad           */
/* ------------------------------------------------------------------ */

typedef struct client {
    /* estático: de esta tabla, nunca del cliente */
    const char *label;
    const char *kind;               /* "nativo", "lucAs", "sotHyper" */
    int klass;
    bool governed;                  /* su red pasa por Mercury: el marco muestra el perfil */
    microkit_channel ch;            /* 10..19 operador, 20..29 sotBox */
    uintptr_t *ctrl_p, *shm_p;
    int float_w, float_h;           /* 0: su primera ventana va al mosaico. Si no, flota y mide esto */
    /* dinámico */
    bool present;
    bool keyboard_inside;           /* ya se le mandó wl_keyboard.enter */
    wls_client_t wl;
} client_t;

#define NCLIENTS 8
static client_t clients[NCLIENTS] = {
    { .label = "sotos-term",   .kind = "nativo", .klass = CLASS_OPERATOR, .ch = 10,
      .ctrl_p = &wl_term_ctrl_vaddr, .shm_p = &wl_term_shm_vaddr },
    { .label = "slot0",        .kind = "lucAs",  .klass = CLASS_SOTBOX,   .ch = 20, .governed = true,
      .ctrl_p = &wl_slot0_ctrl_vaddr, .shm_p = &wl_slot0_shm_vaddr },
    { .label = "mercury-ui",   .kind = "nativo", .klass = CLASS_OPERATOR, .ch = 12,
      .ctrl_p = &wl_mercui_ctrl_vaddr, .shm_p = &wl_mercui_shm_vaddr },
    { .label = "sot-launcher", .kind = "nativo", .klass = CLASS_OPERATOR, .ch = 11,
      .ctrl_p = &wl_launcher_ctrl_vaddr, .shm_p = &wl_launcher_shm_vaddr },
    /* El slot 1 es una nanoVM: quien llega por este canal es su VMM, con las ventanas de
     * un cliente Wayland del invitado. Para el compositor es un sotBox más. */
    { .label = "slot1",        .kind = "sotHyper", .klass = CLASS_SOTBOX, .ch = 21, .governed = true,
      .ctrl_p = &wl_slot1_ctrl_vaddr, .shm_p = &wl_slot1_shm_vaddr },
    /* El slot 2 es otro proceso sobre LucAs (la estación remota DNP3). Va al final de la
     * tabla para que las ventanas que ya había conserven su número. */
    { .label = "slot2",        .kind = "lucAs",  .klass = CLASS_SOTBOX,   .ch = 22, .governed = true,
      .ctrl_p = &wl_slot2_ctrl_vaddr, .shm_p = &wl_slot2_shm_vaddr },
    /* Los otros dos clientes Wayland de la nanoVM del slot 1. Llegan por el mismo VMM y por
     * canales y regiones propios: para el compositor son dos clientes más, con la identidad del
     * slot. Que uno se equivoque de protocolo no detiene a los otros. */
    { .label = "slot1",        .kind = "sotHyper", .klass = CLASS_SOTBOX, .ch = 23, .governed = true,
      .ctrl_p = &wl_slot1b_ctrl_vaddr, .shm_p = &wl_slot1b_shm_vaddr, .float_w = 600, .float_h = 360 },
    { .label = "slot1",        .kind = "sotHyper", .klass = CLASS_SOTBOX, .ch = 24, .governed = true,
      .ctrl_p = &wl_slot1c_ctrl_vaddr, .shm_p = &wl_slot1c_shm_vaddr, .float_w = 400, .float_h = 300 },
};

/* Una ventana es (cliente, superficie): su id en `scene` sale de los dos. */
_Static_assert(NCLIENTS * WLS_MAX_SURFACES <= SCENE_MAX_WIN, "scene no tiene lugar para todas las ventanas");

static int win_id(const client_t *c, int slot)
{
    return (int)(c - clients) * WLS_MAX_SURFACES + slot;
}

static client_t *win_client(int id)
{
    return &clients[id / WLS_MAX_SURFACES];
}

static int win_slot(int id)
{
    return id % WLS_MAX_SURFACES;
}

/* ------------------------------------------------------------------ */
/* Estado                                                              */
/* ------------------------------------------------------------------ */

static gpu_backend_t gpu;
static gfx_surf_t fb;
static sot_ring_t in;
static scene_t scene;
static sot_merc_status_t merc;
static bool merc_valid;
static char merc_text[96];

static int keyboard_focus = -1;     /* ventana a la que se le avisó el foco */
static int prev_focus = -1;         /* a quién volver cuando se cierra el lanzador */
static uint32_t mods;

static bool pointer_seen;           /* el cursor no se dibuja hasta el primer evento */
static int pointer_x, pointer_y;
static int pending_x, pending_y;    /* posición acumulada hasta el próximo SYN */
static bool pending_motion;
static int pointer_inside = -1;     /* ventana a la que se le mandó wl_pointer.enter */
static int pointer_grab = -1;       /* ventana que recibió una pulsación y espera soltarla */
static uint32_t grab_buttons;       /* botones entregados a pointer_grab, por bit */

/* ------------------------------------------------------------------ */
/* Dibujo                                                              */
/* ------------------------------------------------------------------ */

static bool deception(void)
{
    return merc_valid && merc.profile == SOT_PROFILE_DECEPTION;
}

static uint32_t class_color(const client_t *c)
{
    if (c->wl.dead) return DECOR_COL_DEAD;
    if (c->klass == CLASS_OPERATOR) return DECOR_COL_OPERATOR;
    return (c->governed && deception()) ? DECOR_COL_DECEPTION : DECOR_COL_HARDENING;
}

static void append(char *b, int *n, int cap, const char *s)
{
    while (*s && *n < cap - 1) {
        b[(*n)++] = *s++;
    }
    b[*n] = 0;
}

static void append_u(char *b, int *n, int cap, uint64_t v)
{
    char digits[24];
    int k = 0;
    do {
        digits[k++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (k && *n < cap - 1) {
        b[(*n)++] = digits[--k];
    }
    b[*n] = 0;
}

/* Junta lo que decor necesita para una ventana. `detail` es de quien llama. */
static void describe_window(int id, decor_win_t *w, char *detail, int detail_cap)
{
    client_t *c = win_client(id);
    const wls_surface_t *s = &c->wl.surf[win_slot(id)];
    bool sotbox = c->klass == CLASS_SOTBOX;
    int n = 0;
    detail[0] = 0;
    if (sotbox) {
        append(detail, &n, detail_cap, c->kind);
        append(detail, &n, detail_cap, " | ");
        append(detail, &n, detail_cap, !c->governed ? "sin red" : deception() ? "deception" : "hardening");
    }
    *w = (decor_win_t){
        .outer = scene.win[id].outer,
        .who = sotbox ? "SOTBOX" : "OPERADOR",
        .label = c->label,
        .detail = sotbox ? detail : NULL,
        .color = class_color(c),
        .focused = id == scene.focus,
        .dead = c->wl.dead,
        .dead_reason = c->wl.dead_reason,
        .claim_prefix = sotbox ? "  dice: " : "  - ",
        .title = s->title,
        .shm = (const uint32_t *)*c->shm_p,
        .shm_size = SHM_SIZE,
        .has_buf = s->has_buf,
        .b_off = s->b_off,
        .b_w = s->b_w,
        .b_h = s->b_h,
        .b_stride = s->b_stride,
    };
}

static void describe_bar(decor_bar_t *b)
{
    *b = (decor_bar_t){ .status = merc_text, .status_color = DECOR_COL_DIM };
    if (merc_valid) {
        b->status_color = merc.shadow_alerts ? DECOR_COL_ALERT : deception() ? DECOR_COL_DECEPTION
                                                                             : DECOR_COL_HARDENING;
    }
    if (scene.focus >= 0) {
        client_t *c = win_client(scene.focus);
        b->focus_who = c->klass == CLASS_OPERATOR ? "OPERADOR" : "SOTBOX";
        b->focus_label = c->label;
        b->focus_color = class_color(c);
    }
}

/* Recompone un rectángulo de la pantalla: fondo, ventanas de abajo hacia
 * arriba, barra y cursor, todo recortado a `r`. Es el único camino por el que
 * se escribe el scanout. */
static void repaint(scene_rect_t r)
{
    scene_rect_t screen = { 0, 0, fb.w, fb.h };
    if (!gpu.ready || !scene_rect_intersect(r, screen, &r)) return;
    decor_background(&fb, r);
    for (int i = 0; i < scene.nz; i++) {
        int id = scene.z[i];
        if (scene.win[id].visible && scene_rect_intersect(r, scene.win[id].outer, NULL)) {
            char detail[48];
            decor_win_t w;
            describe_window(id, &w, detail, sizeof detail);
            decor_window(&fb, r, &w);
        }
    }
    decor_bar_t bar;
    describe_bar(&bar);
    decor_bar(&fb, r, &bar);
    if (pointer_seen) {
        decor_cursor(&fb, r, pointer_x, pointer_y);
    }
    gpu_backend_damage(&gpu, r.x, r.y, r.w, r.h);
}

static void repaint_all(void)
{
    repaint((scene_rect_t){ 0, 0, fb.w, fb.h });
}

static void repaint_bar(void)
{
    repaint((scene_rect_t){ 0, 0, fb.w, SCENE_BAR_H });
}

static void repaint_window(int id)
{
    if (id >= 0 && scene.win[id].used) {
        repaint(scene.win[id].outer);
    }
}

/* ------------------------------------------------------------------ */
/* Foco de teclado                                                     */
/* ------------------------------------------------------------------ */

static void keyboard_leave(int id)
{
    client_t *c = win_client(id);
    if (c->keyboard_inside) {
        wls_keyboard_leave(&c->wl, win_slot(id));
        c->keyboard_inside = false;
    }
}

static void keyboard_enter(int id)
{
    client_t *c = win_client(id);
    if (!c->keyboard_inside && c->wl.keyboard_id && scene.win[id].used) {
        wls_keyboard_enter(&c->wl, win_slot(id), mods & ~SOT_MOD_SUPER);
        c->keyboard_inside = true;
    }
}

/* Pone de acuerdo lo que se le dijo a los clientes con `scene.focus`. */
static void sync_focus(void)
{
    int old = keyboard_focus;
    int now = scene.focus;
    if (old == now) return;
    if (old >= 0) {
        keyboard_leave(old);
    }
    keyboard_focus = now;
    if (now >= 0) {
        keyboard_enter(now);
    }
    repaint_bar();
    repaint_window(old);
    repaint_window(now);
}

static void set_focus(int id)
{
    scene.focus = id;
    if (id >= 0 && scene_raise(&scene, id)) {
        repaint_window(id);
    }
    sync_focus();
}

/* Primera ventana de operador que puede tener el foco (no el lanzador). */
static int operator_window(void)
{
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        const scene_win_t *w = &scene.win[id];
        if (w->used && w->visible && w->focusable && w->kind != SCENE_OVERLAY
            && win_client(id)->klass == CLASS_OPERATOR) {
            return id;
        }
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Puntero                                                             */
/* ------------------------------------------------------------------ */

/* Decide qué ventana tiene el puntero adentro y se lo avisa a quien corresponda.
 * `moved` indica que además cambió la posición. */
static void pointer_retarget(bool moved)
{
    int target = pointer_grab >= 0 ? pointer_grab : scene_pointer_target(&scene, pointer_x, pointer_y);
    if (target >= 0 && !win_client(target)->wl.pointer_id) {
        target = -1;
    }
    int x = 0;
    int y = 0;
    if (target >= 0) {
        scene_rect_t content = scene_content(&scene.win[target]);
        x = pointer_x - content.x;
        y = pointer_y - content.y;
    }
    if (target != pointer_inside) {
        if (pointer_inside >= 0) {
            wls_pointer_leave(&win_client(pointer_inside)->wl, win_slot(pointer_inside));
        }
        if (target >= 0) {
            wls_pointer_enter(&win_client(target)->wl, win_slot(target), x, y);
        }
        pointer_inside = target;
    } else if (target >= 0 && moved) {
        wls_pointer_motion(&win_client(target)->wl, x, y);
    }
}

static void pointer_move(int x, int y)
{
    scene_rect_t old_cursor = decor_cursor_rect(pointer_x, pointer_y);
    scene_rect_t old_window;
    bool first = !pointer_seen;
    pointer_seen = true;
    pointer_x = x;
    pointer_y = y;
    if (scene_drag_to(&scene, x, y, &old_window)) {
        repaint(old_window);
        repaint_window(scene.drag);
    }
    pointer_retarget(true);
    if (!first) {
        repaint(old_cursor);
    }
    repaint(decor_cursor_rect(x, y));
}

static void left_press(void)
{
    scene_press_t p = scene_press(&scene, pointer_x, pointer_y);
    if (p.win < 0) return;
    if (p.raise) {
        repaint_window(p.win);
    }
    sync_focus();
    if (p.deliver) {
        pointer_grab = p.win;
    }
    pointer_retarget(false);
}

static void pointer_button(uint16_t code, bool pressed)
{
    uint32_t bit = 1u << (code - SOT_BTN_LEFT);
    if (pressed && code == SOT_BTN_LEFT) {
        left_press();
    }
    if (pressed && pointer_grab < 0) {
        /* Botones que no son el izquierdo: solo sobre el contenido de la ventana con foco. */
        int target = scene_pointer_target(&scene, pointer_x, pointer_y);
        if (code != SOT_BTN_LEFT && target >= 0) {
            pointer_grab = target;
        }
    }
    if (pressed && pointer_grab >= 0 && pointer_grab == pointer_inside) {
        grab_buttons |= bit;
        wls_pointer_button(&win_client(pointer_grab)->wl, code, true);
    }
    if (!pressed && code == SOT_BTN_LEFT) {
        scene_drag_end(&scene);
    }
    if (!pressed && (grab_buttons & bit)) {
        grab_buttons &= ~bit;
        wls_pointer_button(&win_client(pointer_grab)->wl, code, false);
    }
    if (!pressed && grab_buttons == 0 && pointer_grab >= 0) {
        pointer_grab = -1;
        pointer_retarget(false);
    }
}

static void pointer_wheel(int32_t steps)
{
    if (pointer_inside >= 0) {
        wls_pointer_axis(&win_client(pointer_inside)->wl, -steps);
    }
}

/* Una ventana desaparece o deja de responder: nada debe seguir apuntándola. */
static void forget_window(int id)
{
    if (pointer_grab == id) {
        pointer_grab = -1;
        grab_buttons = 0;
    }
    if (pointer_inside == id) {
        pointer_inside = -1;
    }
    if (keyboard_focus == id) {
        win_client(id)->keyboard_inside = false;
        keyboard_focus = -1;
    }
    if (prev_focus == id) {
        prev_focus = -1;
    }
}

/* ------------------------------------------------------------------ */
/* Ventanas: lo que avisa wl_server                                    */
/* ------------------------------------------------------------------ */

/* Después de un cambio de disposición: le configura el tamaño a cada ventana
 * cuyo contenido cambió de medida, y repinta todo. */
static void apply_layout(void)
{
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (!scene.win[id].used) continue;
        client_t *c = win_client(id);
        wls_surface_t *s = &c->wl.surf[win_slot(id)];
        scene_rect_t content = scene_content(&scene.win[id]);
        if (content.w != s->conf_w || content.h != s->conf_h) {
            wls_configure(&c->wl, win_slot(id), content.w, content.h, id == scene.focus);
        }
    }
    repaint_all();
}

static bool client_has_window(const client_t *c)
{
    for (int slot = 0; slot < WLS_MAX_SURFACES; slot++) {
        if (scene.win[win_id(c, slot)].used) return true;
    }
    return false;
}

static void on_toplevel_created(void *ctx, int slot)
{
    client_t *c = ctx;
    int id = win_id(c, slot);
    /* La primera ventana de un cliente entra al mosaico, salvo que su fila diga que flota; las
     * demás flotan. */
    bool shown = c->float_w && !client_has_window(c) ? scene_show_floating(&scene, id, c->float_w, c->float_h)
                                                     : scene_show(&scene, id, client_has_window(c) ? SCENE_FLOATING : SCENE_TILED);
    if (!shown) return;
    apply_layout();
    if (scene.focus < 0) {
        set_focus(id);
    }
}

static void on_toplevel_destroyed(void *ctx, int slot)
{
    client_t *c = ctx;
    int id = win_id(c, slot);
    bool had_focus = scene.focus == id;
    forget_window(id);
    scene_hide(&scene, id);
    if (had_focus) {
        scene.focus = operator_window();
        sync_focus();
    }
    apply_layout();
}

static void on_content_changed(void *ctx, int slot)
{
    repaint_window(win_id((client_t *)ctx, slot));
}

/* El rol de overlay (el lanzador) solo se concede a clientes de operador. */
static void on_app_id_changed(void *ctx, int slot)
{
    client_t *c = ctx;
    int id = win_id(c, slot);
    bool overlay = c->klass == CLASS_OPERATOR && !strcmp(c->wl.surf[slot].app_id, "sot-launcher");
    if (!scene.win[id].used || overlay == (scene.win[id].kind == SCENE_OVERLAY)) return;
    bool had_focus = scene.focus == id;
    forget_window(id);
    scene_hide(&scene, id);
    scene_show(&scene, id, overlay ? SCENE_OVERLAY : SCENE_TILED);
    if (had_focus) {
        scene.focus = operator_window();
        sync_focus();
    }
    apply_layout();
}

static void on_seat_changed(void *ctx)
{
    client_t *c = ctx;
    if (keyboard_focus >= 0 && win_client(keyboard_focus) == c) {
        keyboard_enter(keyboard_focus);
    }
    pointer_retarget(false);
}

static void on_killed(void *ctx)
{
    client_t *c = ctx;
    sddf_dprintf("compositor: cliente %s detenido: %s\n", c->label, c->wl.dead_reason);
    for (int slot = 0; slot < WLS_MAX_SURFACES; slot++) {
        int id = win_id(c, slot);
        if (!scene.win[id].used) continue;
        scene.win[id].focusable = false;
        forget_window(id);
        if (scene.focus == id) {
            scene.focus = operator_window();
        }
        repaint_window(id);
    }
    sync_focus();
}

static const wls_ops_t wl_ops = {
    .toplevel_created = on_toplevel_created,
    .toplevel_destroyed = on_toplevel_destroyed,
    .content_changed = on_content_changed,
    .app_id_changed = on_app_id_changed,
    .seat_changed = on_seat_changed,
    .killed = on_killed,
};

/* ------------------------------------------------------------------ */
/* Teclado                                                             */
/* ------------------------------------------------------------------ */

static int overlay_window(void)
{
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (scene.win[id].used && scene.win[id].kind == SCENE_OVERLAY) return id;
    }
    return -1;
}

static void toggle_overlay(void)
{
    int overlay = overlay_window();
    if (overlay < 0) return;
    bool show = !scene.win[overlay].visible;
    scene_set_visible(&scene, overlay, show);
    if (show) {
        prev_focus = scene.focus;
        set_focus(overlay);
    } else {
        bool back = prev_focus >= 0 && scene.win[prev_focus].used && scene.win[prev_focus].focusable;
        if (pointer_grab == overlay) {
            pointer_grab = -1;
            grab_buttons = 0;
        }
        set_focus(back ? prev_focus : operator_window());
    }
    pointer_retarget(false);
    repaint(scene.win[overlay].outer);
}

static uint32_t modifier_bit(uint16_t code)
{
    switch (code) {
    case SOT_KEY_LEFTSHIFT:
    case SOT_KEY_RIGHTSHIFT:
        return SOT_MOD_SHIFT;
    case SOT_KEY_LEFTCTRL:
    case SOT_KEY_RIGHTCTRL:
        return SOT_MOD_CTRL;
    case SOT_KEY_LEFTALT:
    case SOT_KEY_RIGHTALT:
        return SOT_MOD_ALT;
    case SOT_KEY_LEFTMETA:
    case SOT_KEY_RIGHTMETA:
        return SOT_MOD_SUPER;
    default:
        return 0;
    }
}

static void on_modifier(uint32_t bit, bool pressed)
{
    uint32_t old = mods;
    mods = pressed ? (mods | bit) : (mods & ~bit);
    if (bit != SOT_MOD_SUPER && mods != old && keyboard_focus >= 0) {
        wls_keyboard_modifiers(&win_client(keyboard_focus)->wl, mods & ~SOT_MOD_SUPER);
    }
}

/* Teclas del compositor: con Super apretada nada llega a un cliente. */
static void on_super_key(uint16_t code)
{
    if (code == SOT_KEY_ESC) {                  /* tecla de atención segura */
        int overlay = overlay_window();
        if (overlay >= 0 && scene.win[overlay].visible) {
            toggle_overlay();
        }
        /* La regla (foco y tope del orden) está en scene_attention(), que se
         * prueba en el host; acá solo se repinta lo que cambió. */
        int op = operator_window();
        if (op >= 0 && scene_attention(&scene, op)) {
            repaint_window(op);
            sync_focus();
            pointer_retarget(false);
        }
    } else if (code == SOT_KEY_TAB) {
        int next = scene_next_focusable(&scene, scene.focus);
        if (next >= 0) {
            set_focus(next);
            pointer_retarget(false);
        }
    } else if (code == SOT_KEY_SPACE) {
        toggle_overlay();
    }
}

static void on_key(uint16_t code, uint32_t value)
{
    uint32_t bit = modifier_bit(code);
    if (bit) {
        on_modifier(bit, value != 0);
        return;
    }
    if (mods & SOT_MOD_SUPER) {
        if (value == 1) {
            on_super_key(code);
        }
        return;
    }
    if (keyboard_focus >= 0) {
        wls_keyboard_key(&win_client(keyboard_focus)->wl, code, value != 0);
    }
}

/* ------------------------------------------------------------------ */
/* Entrada: del anillo del driver a teclado y puntero                  */
/* ------------------------------------------------------------------ */

static void flush_motion(void)
{
    if (!pending_motion) return;
    pending_motion = false;
    pointer_move(pending_x, pending_y);
}

static void on_input_event(const sot_input_event_t *e)
{
    if (e->type == SOT_EV_ABS && e->code == SOT_ABS_X) {
        pending_x = scene_abs_to_px(e->value, SOT_ABS_MAX, scene.screen_w);
        pending_motion = true;
    } else if (e->type == SOT_EV_ABS && e->code == SOT_ABS_Y) {
        pending_y = scene_abs_to_px(e->value, SOT_ABS_MAX, scene.screen_h);
        pending_motion = true;
    } else if (e->type == SOT_EV_KEY && e->code >= SOT_BTN_LEFT && e->code <= SOT_BTN_MIDDLE) {
        flush_motion();                         /* el botón vale donde el puntero ya llegó */
        pointer_button(e->code, e->value != 0);
    } else if (e->type == SOT_EV_KEY && e->code < SOT_BTN_LEFT && e->value <= 2) {
        on_key(e->code, e->value);
    } else if (e->type == SOT_EV_REL && e->code == SOT_REL_WHEEL) {
        pointer_wheel((int32_t)e->value);
    }
    /* SOT_EV_SYN y lo demás: nada. Los movimientos seguidos se juntan y se
     * aplican una vez, antes de un botón o al vaciar el anillo. */
}

static void drain_input(void)
{
    sot_input_event_t e;
    while (sot_ring_read(&in, &e, sizeof e) == sizeof e) {
        on_input_event(&e);
    }
    flush_motion();
}

/* ------------------------------------------------------------------ */
/* Estado de Mercury                                                   */
/* ------------------------------------------------------------------ */

static void format_mercury(void)
{
    int n = 0;
    merc_text[0] = 0;
    if (!merc_valid) {
        append(merc_text, &n, sizeof merc_text, "Mercury: sin estado");
        return;
    }
    append(merc_text, &n, sizeof merc_text, "Mercury ");
    append(merc_text, &n, sizeof merc_text, deception() ? "deception" : "hardening");
    append(merc_text, &n, sizeof merc_text, "  ok ");
    append_u(merc_text, &n, sizeof merc_text, merc.accepted);
    append(merc_text, &n, sizeof merc_text, "  rech ");
    append_u(merc_text, &n, sizeof merc_text, merc.rejected);
    append(merc_text, &n, sizeof merc_text, "  shadow ");
    append_u(merc_text, &n, sizeof merc_text, merc.shadow_alerts);
}

static void refresh_mercury(void)
{
    sot_merc_status_t s;
    if (!mercury_status_vaddr) return;
    if (!sot_merc_status_read((const sot_merc_status_t *)mercury_status_vaddr, &s)) return;
    bool profile_changed = !merc_valid || s.profile != merc.profile;
    merc = s;
    merc_valid = true;
    format_mercury();
    if (profile_changed) {
        repaint_all();                          /* el color de los marcos depende del perfil */
    } else {
        repaint_bar();
    }
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

static void notify_clients(void)
{
    for (int i = 0; i < NCLIENTS; i++) {
        if (clients[i].present && wls_take_notify(&clients[i].wl)) {
            microkit_notify(clients[i].ch);
        }
    }
}

/* Un cliente puede dejar más pedidos de los que se atienden de una vez y no
 * volver a notificar. Se le dan unas tandas más, pocas: el presupuesto sigue
 * acotado y lo que quede espera a su próxima notificación. */
#define PUMP_ROUNDS 4

static void pump_client(client_t *c)
{
    wls_pump(&c->wl);
    for (int round = 1; round < PUMP_ROUNDS && wls_backlog(&c->wl); round++) {
        wls_pump(&c->wl);
    }
}

static void on_scanout_ready(void)
{
    fb = (gfx_surf_t){ (uint32_t *)fb_vaddr, gpu.w, gpu.h, gpu.w };
    sddf_dprintf("compositor: scanout %dx%d\n", gpu.w, gpu.h);
    scene.screen_w = gpu.w;
    scene.screen_h = gpu.h;
    scene_retile(&scene);
    refresh_mercury();
    apply_layout();
}

void init(void)
{
    sot_ring_attach(&in, (void *)input_ring_vaddr, L_INPUT_RING);
    scene_init(&scene, L_SCREEN_W, L_SCREEN_H);
    format_mercury();
    for (int i = 0; i < NCLIENTS; i++) {
        client_t *c = &clients[i];
        if (!*c->ctrl_p || !*c->shm_p) continue;      /* cliente ausente en este SDF */
        c->present = true;
        wls_init(&c->wl, (void *)*c->ctrl_p, L_WL_RING, SHM_SIZE, &wl_ops, c);
    }
    gpu_backend_init(&gpu);
}

void notified(microkit_channel ch)
{
    if (ch == CH_GPU) {
        if (gpu_backend_on_notify(&gpu)) {
            on_scanout_ready();
        }
    } else if (ch == CH_INPUT) {
        drain_input();
    } else if (ch == CH_MERCURY) {
        refresh_mercury();
    } else {
        for (int i = 0; i < NCLIENTS; i++) {
            if (clients[i].present && clients[i].ch == ch) {
                pump_client(&clients[i]);
            }
        }
    }
    notify_clients();
    gpu_backend_present(&gpu);
}
