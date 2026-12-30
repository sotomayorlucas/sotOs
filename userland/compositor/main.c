/* SPDX-License-Identifier: MIT
 * sotOs compositor · compositor Wayland por software, confiable, sobre Microkit.
 *
 * Qué es confiable acá y por qué:
 *  - La identidad de un cliente es el canal por el que llega su notificación.
 *    Lo fija el SDF (tabla de capacidades de seL4); el cliente no la elige.
 *  - El marco, el color y la etiqueta de cada ventana los dibuja este PD con
 *    datos de la tabla estática `clients[]` y de la página de estado de Mercury.
 *    Nada de lo que envía el cliente entra en esa zona: su título se muestra
 *    aparte, saneado y, para un sotBox, precedido de "dice:".
 *  - Los buffers de los clientes están mapeados en solo lectura. Antes de cada
 *    blit se valida (offset, w, h, stride) contra el tamaño de la región.
 *  - Las teclas llegan solo acá. Con Super apretada nunca se reenvían: son del
 *    compositor (Super+Esc es la tecla de atención segura).
 *
 * Límites de v0.1 (cada uno con su TODO):
 *  - Una superficie con rol xdg_toplevel por cliente.
 *  - Sin puntero, sin popups, sin subsuperficies, sin wl_output.
 *  - Mosaico fijo; no hay mover ni redimensionar.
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

#define CH_GPU 1
#define CH_INPUT 2
#define CH_MERCURY 4

enum { CLASS_OPERATOR = 0, CLASS_SOTBOX = 1 };

/* ---- símbolos que rellena el SDF ---- */
uintptr_t fb_vaddr;
uintptr_t input_ring_vaddr;
uintptr_t mercury_status_vaddr;
uintptr_t wl_term_ctrl_vaddr, wl_term_shm_vaddr;
uintptr_t wl_launcher_ctrl_vaddr, wl_launcher_shm_vaddr;
uintptr_t wl_mercui_ctrl_vaddr, wl_mercui_shm_vaddr;
uintptr_t wl_slot0_ctrl_vaddr, wl_slot0_shm_vaddr;

#define SHM_SIZE  0x400000u

/* ---- objetos de protocolo ---- */
enum { O_FREE = 0, O_REGISTRY, O_COMPOSITOR, O_SHM, O_POOL, O_BUFFER, O_SURFACE, O_WM_BASE,
       O_XDG_SURFACE, O_TOPLEVEL, O_SEAT, O_KEYBOARD, O_REGION };
#define MAX_OBJ 48

typedef struct obj {
    uint32_t id;
    uint8_t type;
    uint32_t off, w, h, stride;   /* O_BUFFER */
} obj_t;

typedef struct client {
    /* estático: de la tabla, nunca del cliente */
    const char *label;
    const char *kind;             /* "nativo", "lucAs", "nanoVM" */
    int klass;
    microkit_channel ch;
    uintptr_t *ctrl_p, *shm_p;
    /* dinámico */
    bool present, dead;
    const char *dead_reason;
    sot_duplex_t io;              /* tx: compositor->cliente; rx: cliente->compositor */
    const uint32_t *shm;
    obj_t obj[MAX_OBJ];
    uint32_t surface_id, xdg_surface_id, toplevel_id, keyboard_id;
    uint32_t pending_buf, frame_cb;
    bool has_buf;
    uint32_t b_off, b_w, b_h, b_stride;
    char title[48], app_id[32];
    bool overlay;
    int x, y, w, h;               /* rectángulo exterior asignado */
    int conf_w, conf_h;           /* último tamaño de contenido configurado */
    uint32_t serial;
} client_t;

#define NCLIENTS 4
static client_t clients[NCLIENTS] = {
    { .label = "sotos-term",   .kind = "nativo", .klass = CLASS_OPERATOR, .ch = 10,
      .ctrl_p = &wl_term_ctrl_vaddr, .shm_p = &wl_term_shm_vaddr },
    { .label = "slot0",        .kind = "lucAs",  .klass = CLASS_SOTBOX,   .ch = 20,
      .ctrl_p = &wl_slot0_ctrl_vaddr, .shm_p = &wl_slot0_shm_vaddr },
    { .label = "mercury-ui",   .kind = "nativo", .klass = CLASS_OPERATOR, .ch = 12,
      .ctrl_p = &wl_mercui_ctrl_vaddr, .shm_p = &wl_mercui_shm_vaddr },
    { .label = "sot-launcher", .kind = "nativo", .klass = CLASS_OPERATOR, .ch = 11,
      .ctrl_p = &wl_launcher_ctrl_vaddr, .shm_p = &wl_launcher_shm_vaddr },
};

#define BAR_H 24
#define BORDER 4
#define TITLE_H 20
#define LEFT_W 648

#define COL_BG        0x00101820u
#define COL_BAR       0x00182430u
#define COL_TEXT      0x00E6E6E6u
#define COL_DIM       0x00808890u
#define COL_OPERATOR  0x0022A090u
#define COL_HARDENING 0x00D08A20u
#define COL_DECEPTION 0x00B050C8u
#define COL_ALERT     0x00E03030u
#define COL_DEAD      0x00606060u

static gpu_backend_t gpu;
static gfx_surf_t fb;
static sot_ring_t in;
static sot_merc_status_t merc;
static bool merc_valid;
static int focus = -1, prev_focus = -1;
static bool overlay_visible;
static uint32_t mods, serial_ctr = 1, time_ctr;

/* ------------------------------------------------------------------ dibujo */

static uint32_t class_color(const client_t *c)
{
    if (c->dead) return COL_DEAD;
    if (c->klass == CLASS_OPERATOR) return COL_OPERATOR;
    return (merc_valid && merc.profile == SOT_PROFILE_DECEPTION) ? COL_DECEPTION : COL_HARDENING;
}

static uint32_t dim(uint32_t c)
{
    return ((c >> 1) & 0x007F7F7Fu);
}

static void sanitize(char *dst, const char *src, int cap)
{
    int n = 0;
    for (; src[n] && n < cap - 1; n++) dst[n] = (src[n] >= 32 && src[n] < 127) ? src[n] : '?';
    dst[n] = 0;
}

static void content_rect(const client_t *c, int *x, int *y, int *w, int *h)
{
    *x = c->x + BORDER; *y = c->y + TITLE_H;
    *w = c->w - 2 * BORDER; *h = c->h - TITLE_H - BORDER;
}

static void paint_client(client_t *c)
{
    if (!c->present || !c->toplevel_id || c->w <= 0) return;
    if (c->overlay && !overlay_visible) return;
    bool focused = (c == &clients[focus]) && focus >= 0;
    uint32_t col = class_color(c);
    uint32_t frame = focused ? col : dim(col);
    gfx_fill(&fb, c->x, c->y, c->w, c->h, frame);

    /* Etiqueta confiable: solo datos del compositor. */
    char lab[96];
    const char *who = c->klass == CLASS_OPERATOR ? "OPERADOR" : "SOTBOX";
    int n = 0;
    for (const char *s = who; *s; s++) lab[n++] = *s;
    lab[n++] = ' ';
    for (const char *s = c->label; *s; s++) lab[n++] = *s;
    if (c->klass == CLASS_SOTBOX) {
        const char *p = (merc_valid && merc.profile == SOT_PROFILE_DECEPTION) ? " | deception" : " | hardening";
        lab[n++] = ' '; lab[n++] = '|'; lab[n++] = ' ';
        for (const char *s = c->kind; *s; s++) lab[n++] = *s;
        for (const char *s = p; *s; s++) lab[n++] = *s;
    }
    lab[n] = 0;
    uint32_t tfg = focused ? 0x00FFFFFFu : 0x00C0C0C0u;
    int tx = gfx_text(&fb, c->x + BORDER + 2, c->y + 2, lab, tfg, GFX_TRANSPARENT);

    /* Lo que el cliente dice de sí mismo: aparte, saneado y marcado. */
    if (c->title[0] && !c->dead) {
        char t[48];
        sanitize(t, c->title, sizeof t);
        const char *pre = c->klass == CLASS_SOTBOX ? "  dice: " : "  - ";
        /* Legible pero distinto de la etiqueta confiable: oscuro sobre el marco con foco. */
        uint32_t claim = focused ? 0x00101010u : 0x00909090u;
        tx = gfx_text(&fb, tx, c->y + 2, pre, claim, GFX_TRANSPARENT);
        int room = (c->x + c->w - BORDER - tx) / GFX_CW;
        if (room > 0) {
            gfx_textn(&fb, tx, c->y + 2, t, room, claim, GFX_TRANSPARENT);
        }
    }

    int cx, cy, cw, ch;
    content_rect(c, &cx, &cy, &cw, &ch);
    gfx_fill(&fb, cx, cy, cw, ch, 0x00000000u);
    if (c->dead) {
        gfx_text(&fb, cx + 8, cy + 8, "cliente detenido por el compositor:", COL_TEXT, GFX_TRANSPARENT);
        gfx_text(&fb, cx + 8, cy + 28, c->dead_reason ? c->dead_reason : "error de protocolo", COL_ALERT, GFX_TRANSPARENT);
    } else if (c->has_buf) {
        /* (b_off, b_w, b_h, b_stride) ya se validaron contra SHM_SIZE al crear el buffer. */
        int bw = (int)c->b_w < cw ? (int)c->b_w : cw;
        int bh = (int)c->b_h < ch ? (int)c->b_h : ch;
        for (int j = 0; j < bh; j++) {
            const uint32_t *src = (const uint32_t *)((const uint8_t *)c->shm + c->b_off + (uint32_t)j * c->b_stride);
            uint32_t *dst = fb.px + (cy + j) * fb.stride + cx;
            for (int i = 0; i < bw; i++) dst[i] = src[i] & 0x00FFFFFFu;
        }
    }
    gpu_backend_damage(&gpu, c->x, c->y, c->w, c->h);
}

static void append(char *b, int *n, int cap, const char *s)
{
    while (*s && *n < cap - 1) b[(*n)++] = *s++;
    b[*n] = 0;
}

static void append_u(char *b, int *n, int cap, uint64_t v)
{
    char t[24]; int k = 0;
    do { t[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (k && *n < cap - 1) b[(*n)++] = t[--k];
    b[*n] = 0;
}

static void paint_bar(void)
{
    gfx_fill(&fb, 0, 0, fb.w, BAR_H, COL_BAR);
    int x = gfx_text(&fb, 8, 4, "sotOs Clementina", COL_TEXT, GFX_TRANSPARENT);
    x = gfx_text(&fb, x + 16, 4, "foco:", COL_DIM, GFX_TRANSPARENT);
    if (focus >= 0) {
        client_t *c = &clients[focus];
        gfx_fill(&fb, x + 6, 6, 12, 12, class_color(c));
        x = gfx_text(&fb, x + 24, 4, c->klass == CLASS_OPERATOR ? "OPERADOR " : "SOTBOX ", class_color(c), GFX_TRANSPARENT);
        gfx_text(&fb, x, 4, c->label, COL_TEXT, GFX_TRANSPARENT);
    } else {
        gfx_text(&fb, x + 8, 4, "ninguno", COL_DIM, GFX_TRANSPARENT);
    }
    char b[96]; int n = 0;
    if (merc_valid) {
        append(b, &n, sizeof b, "Mercury ");
        append(b, &n, sizeof b, merc.profile == SOT_PROFILE_DECEPTION ? "deception" : "hardening");
        append(b, &n, sizeof b, "  ok "); append_u(b, &n, sizeof b, merc.accepted);
        append(b, &n, sizeof b, "  rech "); append_u(b, &n, sizeof b, merc.rejected);
        append(b, &n, sizeof b, "  shadow "); append_u(b, &n, sizeof b, merc.shadow_alerts);
    } else {
        append(b, &n, sizeof b, "Mercury: sin estado");
    }
    const char *hint = "   Super+Esc operador";
    int w = (n + (int)strlen(hint)) * GFX_CW;
    uint32_t mc = !merc_valid ? COL_DIM : merc.shadow_alerts ? COL_ALERT
                : merc.profile == SOT_PROFILE_DECEPTION ? COL_DECEPTION : COL_HARDENING;
    int bx = gfx_text(&fb, fb.w - w - 8, 4, b, mc, GFX_TRANSPARENT);
    gfx_text(&fb, bx, 4, hint, COL_DIM, GFX_TRANSPARENT);
    gpu_backend_damage(&gpu, 0, 0, fb.w, BAR_H);
}

static void paint_all(void)
{
    if (!gpu.ready) return;
    gfx_fill(&fb, 0, BAR_H, fb.w, fb.h - BAR_H, COL_BG);
    gpu_backend_damage(&gpu, 0, 0, fb.w, fb.h);
    paint_bar();
    for (int i = 0; i < NCLIENTS; i++) if (!clients[i].overlay) paint_client(&clients[i]);
    for (int i = 0; i < NCLIENTS; i++) if (clients[i].overlay) paint_client(&clients[i]);
}

static void paint_one(client_t *c)
{
    if (!gpu.ready) return;
    paint_client(c);
    if (!c->overlay && overlay_visible)
        for (int i = 0; i < NCLIENTS; i++) if (clients[i].overlay) paint_client(&clients[i]);
}

/* --------------------------------------------------------------- protocolo */

static void notify_client(client_t *c)
{
    microkit_notify(c->ch);
}

static void ev(client_t *c, sot_wl_msg_t *m)
{
    if (!sot_wl_send(&c->io.tx, m)) {
        sot_ring_count_drop(&c->io.tx);
    }
}

static obj_t *obj_find(client_t *c, uint32_t id)
{
    if (!id) return 0;
    for (int i = 0; i < MAX_OBJ; i++) if (c->obj[i].type != O_FREE && c->obj[i].id == id) return &c->obj[i];
    return 0;
}

static obj_t *obj_new(client_t *c, uint32_t id, uint8_t type)
{
    if (!id || id >= 0xff000000u || obj_find(c, id)) return 0;
    for (int i = 0; i < MAX_OBJ; i++) if (c->obj[i].type == O_FREE) {
        c->obj[i] = (obj_t){ .id = id, .type = type };
        return &c->obj[i];
    }
    return 0;
}

static void obj_del(client_t *c, obj_t *o)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, 1, WL_DISPLAY_EV_DELETE_ID);
    sot_wl_u32(&m, o->id);
    ev(c, &m);
    o->type = O_FREE;
}

static void callback_done(client_t *c, uint32_t cb, uint32_t data)
{
    sot_wl_msg_t m;
    sot_wl_begin(&m, cb, WL_CALLBACK_EV_DONE);
    sot_wl_u32(&m, data);
    ev(c, &m);
    sot_wl_begin(&m, 1, WL_DISPLAY_EV_DELETE_ID);
    sot_wl_u32(&m, cb);
    ev(c, &m);
}

static void send_configure(client_t *c)
{
    int cx, cy, cw, ch;
    content_rect(c, &cx, &cy, &cw, &ch);
    if (cw <= 0 || ch <= 0) return;
    c->conf_w = cw; c->conf_h = ch;
    sot_wl_msg_t m;
    uint32_t states[1] = { XDG_TOPLEVEL_STATE_ACTIVATED };
    sot_wl_begin(&m, c->toplevel_id, XDG_TOPLEVEL_EV_CONFIGURE);
    sot_wl_u32(&m, (uint32_t)cw);
    sot_wl_u32(&m, (uint32_t)ch);
    sot_wl_array(&m, states, (c == &clients[focus] && focus >= 0) ? 4 : 0);
    ev(c, &m);
    c->serial = serial_ctr++;
    sot_wl_begin(&m, c->xdg_surface_id, XDG_SURFACE_EV_CONFIGURE);
    sot_wl_u32(&m, c->serial);
    ev(c, &m);
    notify_client(c);
}

static void kbd_enter(client_t *c, bool enter)
{
    if (!c->keyboard_id || !c->surface_id || c->dead) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, c->keyboard_id, enter ? WL_KEYBOARD_EV_ENTER : WL_KEYBOARD_EV_LEAVE);
    sot_wl_u32(&m, serial_ctr++);
    sot_wl_u32(&m, c->surface_id);
    if (enter) sot_wl_array(&m, 0, 0);
    ev(c, &m);
    if (enter) {
        sot_wl_begin(&m, c->keyboard_id, WL_KEYBOARD_EV_MODIFIERS);
        sot_wl_u32(&m, serial_ctr++);
        sot_wl_u32(&m, mods & ~SOT_MOD_SUPER);
        sot_wl_u32(&m, 0); sot_wl_u32(&m, 0); sot_wl_u32(&m, 0);
        ev(c, &m);
    }
    notify_client(c);
}

static bool focusable(int i)
{
    client_t *c = &clients[i];
    return c->present && c->toplevel_id && !c->dead && (!c->overlay || overlay_visible);
}

static void set_focus(int i)
{
    if (i == focus) return;
    int old = focus;
    if (old >= 0) kbd_enter(&clients[old], false);
    focus = i;
    if (i >= 0) kbd_enter(&clients[i], true);
    if (gpu.ready) {
        paint_bar();
        if (old >= 0) paint_one(&clients[old]);
        if (i >= 0) paint_one(&clients[i]);
    }
}

/* Mosaico fijo: el primero a la izquierda, el resto apilado a la derecha. */
static void relayout(void)
{
    if (!gpu.ready) return;   /* se llama de nuevo cuando el scanout queda listo */
    int tiled[NCLIENTS], n = 0;
    for (int i = 0; i < NCLIENTS; i++) {
        client_t *c = &clients[i];
        if (!c->present || !c->toplevel_id) continue;
        if (c->overlay) {
            int w = 520, h = 320;
            c->x = (gpu.w - w) / 2; c->y = (gpu.h - h) / 2; c->w = w; c->h = h;
        } else {
            tiled[n++] = i;
        }
    }
    int top = BAR_H, H = gpu.h - BAR_H;
    for (int k = 0; k < n; k++) {
        client_t *c = &clients[tiled[k]];
        if (n == 1) { c->x = 0; c->y = top; c->w = gpu.w; c->h = H; }
        else if (k == 0) { c->x = 0; c->y = top; c->w = LEFT_W; c->h = H; }
        else {
            int each = H / (n - 1);
            c->x = LEFT_W; c->w = gpu.w - LEFT_W;
            c->y = top + (k - 1) * each;
            c->h = (k == n - 1) ? H - (k - 1) * each : each;
        }
    }
    for (int i = 0; i < NCLIENTS; i++) {
        client_t *c = &clients[i];
        if (!c->present || !c->toplevel_id || c->dead) continue;
        int cx, cy, cw, ch;
        content_rect(c, &cx, &cy, &cw, &ch);
        if (cw != c->conf_w || ch != c->conf_h) send_configure(c);
    }
    paint_all();
}

static void kill_client(client_t *c, const char *why)
{
    sddf_dprintf("compositor: cliente %s detenido: %s\n", c->label, why);
    c->dead = true;
    c->dead_reason = why;
    c->has_buf = false;
    if (focus >= 0 && c == &clients[focus]) {
        int nf = -1;
        for (int i = 0; i < NCLIENTS; i++) if (focusable(i) && clients[i].klass == CLASS_OPERATOR) { nf = i; break; }
        set_focus(nf);
    }
    paint_one(c);
}

#define PROTO(cond, why) do { if (!(cond)) { kill_client(c, why); return; } } while (0)

/* wl_registry */
static void on_registry(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    sot_wl_msg_t r;
    PROTO(op == WL_REGISTRY_BIND, "wl_registry: opcode");
    char iface[32];
    uint32_t name = sot_wl_get_u32(&a);
    sot_wl_get_str(&a, iface, sizeof iface);
    (void)sot_wl_get_u32(&a);
    uint32_t nid = sot_wl_get_u32(&a);
    PROTO(!a.bad, "bind: mensaje corto");
    /* Se exige que nombre e interfaz coincidan (sotOs solo miraba el nombre). */
    uint8_t t = O_FREE;
    if (name == SOT_WL_G_COMPOSITOR && !strcmp(iface, "wl_compositor")) {
        t = O_COMPOSITOR;
    } else if (name == SOT_WL_G_SHM && !strcmp(iface, "wl_shm")) {
        t = O_SHM;
    } else if (name == SOT_WL_G_XDG_WM_BASE && !strcmp(iface, "xdg_wm_base")) {
        t = O_WM_BASE;
    } else if (name == SOT_WL_G_SEAT && !strcmp(iface, "wl_seat")) {
        t = O_SEAT;
    }
    PROTO(t != O_FREE, "bind: global o interfaz desconocidos");
    PROTO(obj_new(c, nid, t), "bind: id invalido");
    if (t == O_SHM) {
        sot_wl_begin(&r, nid, WL_SHM_EV_FORMAT); sot_wl_u32(&r, WL_SHM_FORMAT_ARGB8888); ev(c, &r);
        sot_wl_begin(&r, nid, WL_SHM_EV_FORMAT); sot_wl_u32(&r, WL_SHM_FORMAT_XRGB8888); ev(c, &r);
    } else if (t == O_SEAT) {
        sot_wl_begin(&r, nid, WL_SEAT_EV_CAPABILITIES); sot_wl_u32(&r, WL_SEAT_CAP_KEYBOARD); ev(c, &r);
        sot_wl_begin(&r, nid, WL_SEAT_EV_NAME); sot_wl_str(&r, "seat0"); ev(c, &r);
    }
}

/* wl_compositor */
static void on_compositor(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    uint32_t nid = sot_wl_get_u32(&a);
    PROTO(!a.bad, "wl_compositor: mensaje corto");
    if (op == WL_COMPOSITOR_CREATE_SURFACE) {
        /* TODO(clementina): más de una superficie por cliente (popups, subsuperficies). */
        PROTO(!c->surface_id, "v0.1 admite una sola superficie por cliente");
        PROTO(obj_new(c, nid, O_SURFACE), "create_surface: id invalido");
        c->surface_id = nid;
    } else if (op == WL_COMPOSITOR_CREATE_REGION) {
        PROTO(obj_new(c, nid, O_REGION), "create_region: id invalido");
    } else PROTO(0, "wl_compositor: opcode");
}

/* wl_region (se acepta y se ignora) */
static void on_region(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    if (op == 0) obj_del(c, o);                   /* destroy; add/subtract se ignoran */
}

/* wl_shm */
static void on_shm(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    PROTO(op == WL_SHM_CREATE_POOL, "wl_shm: opcode");
    uint32_t nid = sot_wl_get_u32(&a);
    uint32_t size = sot_wl_get_u32(&a);           /* sin fd: ver sot/wl.h */
    PROTO(!a.bad, "create_pool: mensaje corto");
    PROTO(size > 0 && size <= SHM_SIZE, "create_pool: tamano fuera de la region");
    obj_t *p = obj_new(c, nid, O_POOL);
    PROTO(p, "create_pool: id invalido");
    p->w = size;
}

/* wl_shm_pool */
static void on_shm_pool(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    if (op == WL_SHM_POOL_DESTROY) {
        obj_del(c, o);
        return;
    }
    if (op == WL_SHM_POOL_RESIZE) {
        uint32_t size = sot_wl_get_u32(&a);
        PROTO(!a.bad && size >= o->w && size <= SHM_SIZE, "resize: tamano fuera de la region");
        o->w = size;
        return;
    }
    PROTO(op == WL_SHM_POOL_CREATE_BUFFER, "wl_shm_pool: opcode");
    uint32_t nid = sot_wl_get_u32(&a), off = sot_wl_get_u32(&a), w = sot_wl_get_u32(&a),
             h = sot_wl_get_u32(&a), stride = sot_wl_get_u32(&a), fmt = sot_wl_get_u32(&a);
    PROTO(!a.bad, "create_buffer: mensaje corto");
    PROTO(fmt == WL_SHM_FORMAT_ARGB8888 || fmt == WL_SHM_FORMAT_XRGB8888, "create_buffer: formato");
    PROTO(w > 0 && h > 0 && w <= 4096 && h <= 4096, "create_buffer: dimensiones");
    PROTO(stride >= w * 4 && stride <= 16384 && (stride & 3) == 0 && (off & 3) == 0, "create_buffer: stride/offset");
    /* Todo en 64 bits: nada de esto puede desbordar. */
    PROTO((uint64_t)off + (uint64_t)stride * h <= (uint64_t)o->w, "create_buffer: fuera del pool");
    obj_t *b = obj_new(c, nid, O_BUFFER);
    PROTO(b, "create_buffer: id invalido");
    b->off = off; b->w = w; b->h = h; b->stride = stride;
}

/* wl_buffer */
static void on_buffer(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    PROTO(op == WL_BUFFER_DESTROY, "wl_buffer: opcode");
    if (c->pending_buf == o->id) c->pending_buf = 0;
    obj_del(c, o);
}

/* wl_surface */
static void on_surface(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    sot_wl_msg_t r;
    switch (op) {
    case WL_SURFACE_ATTACH: {
        uint32_t bid = sot_wl_get_u32(&a);
        PROTO(!a.bad, "attach: mensaje corto");
        if (bid) { obj_t *b = obj_find(c, bid); PROTO(b && b->type == O_BUFFER, "attach: no es un buffer"); }
        c->pending_buf = bid;
        break;
    }
    case WL_SURFACE_FRAME: {
        uint32_t nid = sot_wl_get_u32(&a);
        PROTO(!a.bad && nid, "frame: mensaje corto");
        c->frame_cb = nid;
        break;
    }
    case WL_SURFACE_COMMIT: {
        if (c->pending_buf) {
            obj_t *b = obj_find(c, c->pending_buf);
            if (b && b->type == O_BUFFER) {
                c->has_buf = true;
                c->b_off = b->off; c->b_w = b->w; c->b_h = b->h; c->b_stride = b->stride;
                sot_wl_begin(&r, b->id, WL_BUFFER_EV_RELEASE);   /* ya se copió al scanout */
                paint_one(c);
                ev(c, &r);
            }
        }
        if (c->frame_cb) { callback_done(c, c->frame_cb, time_ctr++); c->frame_cb = 0; }
        break;
    }
    case WL_SURFACE_DESTROY:
        c->surface_id = 0; c->has_buf = false;
        obj_del(c, o);
        break;
    default:
        PROTO(op <= WL_SURFACE_DAMAGE_BUFFER, "wl_surface: opcode");   /* damage y afines: se repinta entero */
    }
}

/* xdg_wm_base */
static void on_wm_base(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    if (op == XDG_WM_BASE_GET_XDG_SURFACE) {
        uint32_t nid = sot_wl_get_u32(&a), sid = sot_wl_get_u32(&a);
        PROTO(!a.bad && sid == c->surface_id && sid, "get_xdg_surface: superficie");
        PROTO(!c->xdg_surface_id && obj_new(c, nid, O_XDG_SURFACE), "get_xdg_surface: id");
        c->xdg_surface_id = nid;
    } else if (op == XDG_WM_BASE_DESTROY) {
        obj_del(c, o);
    } else PROTO(op == XDG_WM_BASE_PONG, "xdg_wm_base: sin popups en v0.1");
}

/* xdg_surface */
static void on_xdg_surface(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    if (op == XDG_SURFACE_GET_TOPLEVEL) {
        uint32_t nid = sot_wl_get_u32(&a);
        PROTO(!a.bad && !c->toplevel_id && obj_new(c, nid, O_TOPLEVEL), "get_toplevel: id");
        c->toplevel_id = nid;
        c->conf_w = c->conf_h = 0;
        relayout();
        if (focus < 0 && focusable((int)(c - clients))) set_focus((int)(c - clients));
    } else if (op == XDG_SURFACE_DESTROY) {
        c->xdg_surface_id = 0;
        obj_del(c, o);
    } else PROTO(op == XDG_SURFACE_ACK_CONFIGURE || op == XDG_SURFACE_SET_WINDOW_GEOMETRY, "xdg_surface: opcode");
}

/* xdg_toplevel */
static void on_toplevel(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    if (op == XDG_TOPLEVEL_SET_TITLE) {
        sot_wl_get_str(&a, c->title, sizeof c->title);
        PROTO(!a.bad, "set_title: mensaje corto");
        paint_one(c);
    } else if (op == XDG_TOPLEVEL_SET_APP_ID) {
        sot_wl_get_str(&a, c->app_id, sizeof c->app_id);
        PROTO(!a.bad, "set_app_id: mensaje corto");
        /* El rol de overlay solo se concede a clientes de operador. */
        bool ov = c->klass == CLASS_OPERATOR && !strcmp(c->app_id, "sot-launcher");
        if (ov != c->overlay) { c->overlay = ov; c->conf_w = 0; relayout(); }
    } else if (op == XDG_TOPLEVEL_DESTROY) {
        c->toplevel_id = 0;
        obj_del(c, o);
        relayout();
    }
}

/* wl_seat */
static void on_seat(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    sot_wl_msg_t r;
    if (op == WL_SEAT_GET_KEYBOARD) {
        uint32_t nid = sot_wl_get_u32(&a);
        PROTO(!a.bad && !c->keyboard_id && obj_new(c, nid, O_KEYBOARD), "get_keyboard: id");
        c->keyboard_id = nid;
        sot_wl_begin(&r, nid, WL_KEYBOARD_EV_KEYMAP);
        sot_wl_u32(&r, 0); sot_wl_u32(&r, 0);     /* NO_KEYMAP, sin fd, size 0 */
        ev(c, &r);
        if (focus >= 0 && c == &clients[focus]) kbd_enter(c, true);
    } else PROTO(op == WL_SEAT_RELEASE, "wl_seat: solo teclado en v0.1");
}

/* wl_keyboard */
static void on_keyboard(client_t *c, obj_t *o, uint32_t op, sot_wl_args_t a)
{
    PROTO(op == WL_KEYBOARD_RELEASE, "wl_keyboard: opcode");
    c->keyboard_id = 0;
    obj_del(c, o);
}

/* Despacho: wl_display se atiende acá; el resto, según el tipo del objeto. */
static void handle(client_t *c, sot_wl_msg_t *m)
{
    uint32_t oid = m->w[0], op = m->w[1] & 0xffffu;
    sot_wl_args_t a = sot_wl_args(m);
    sot_wl_msg_t r;

    if (oid == 1) {                                   /* wl_display */
        uint32_t nid = sot_wl_get_u32(&a);
        PROTO(!a.bad, "wl_display: mensaje corto");
        if (op == WL_DISPLAY_SYNC) {
            callback_done(c, nid, serial_ctr++);
        } else if (op == WL_DISPLAY_GET_REGISTRY) {
            PROTO(obj_new(c, nid, O_REGISTRY), "get_registry: id invalido");
            static const struct { uint32_t name; const char *iface; uint32_t ver; } g[] = {
                { SOT_WL_G_COMPOSITOR, "wl_compositor", 4 }, { SOT_WL_G_SHM, "wl_shm", 1 },
                { SOT_WL_G_XDG_WM_BASE, "xdg_wm_base", 1 }, { SOT_WL_G_SEAT, "wl_seat", 5 },
            };
            for (unsigned i = 0; i < sizeof g / sizeof g[0]; i++) {
                sot_wl_begin(&r, nid, WL_REGISTRY_EV_GLOBAL);
                sot_wl_u32(&r, g[i].name); sot_wl_str(&r, g[i].iface); sot_wl_u32(&r, g[i].ver);
                ev(c, &r);
            }
        } else PROTO(0, "wl_display: opcode desconocido");
        return;
    }

    obj_t *o = obj_find(c, oid);
    PROTO(o, "objeto inexistente");

    switch (o->type) {
    case O_REGISTRY:
        on_registry(c, o, op, a);
        break;
    case O_COMPOSITOR:
        on_compositor(c, o, op, a);
        break;
    case O_REGION:
        on_region(c, o, op, a);
        break;
    case O_SHM:
        on_shm(c, o, op, a);
        break;
    case O_POOL:
        on_shm_pool(c, o, op, a);
        break;
    case O_BUFFER:
        on_buffer(c, o, op, a);
        break;
    case O_SURFACE:
        on_surface(c, o, op, a);
        break;
    case O_WM_BASE:
        on_wm_base(c, o, op, a);
        break;
    case O_XDG_SURFACE:
        on_xdg_surface(c, o, op, a);
        break;
    case O_TOPLEVEL:
        on_toplevel(c, o, op, a);
        break;
    case O_SEAT:
        on_seat(c, o, op, a);
        break;
    case O_KEYBOARD:
        on_keyboard(c, o, op, a);
        break;
    default:
        PROTO(0, "objeto de tipo inesperado");
    }
}

static void pump_client(client_t *c)
{
    if (!c->present || c->dead) return;
    sot_wl_msg_t m;
    int budget = 256;   /* un cliente no puede retener al compositor */
    while (!c->dead && budget-- > 0) {
        int r = sot_wl_recv(&c->io.rx, &m);
        if (r == 0) break;
        if (r < 0) { kill_client(c, "encabezado de mensaje invalido"); break; }
        handle(c, &m);
    }
    if (!c->dead) notify_client(c);
}

/* ------------------------------------------------------------------ entrada */

static void toggle_overlay(void)
{
    int ov = -1;
    for (int i = 0; i < NCLIENTS; i++) if (clients[i].present && clients[i].overlay && clients[i].toplevel_id) ov = i;
    if (ov < 0) return;
    overlay_visible = !overlay_visible;
    if (overlay_visible) { prev_focus = focus; paint_all(); set_focus(ov); }
    else { int back = (prev_focus >= 0 && focusable(prev_focus)) ? prev_focus : -1; set_focus(back); paint_all(); }
}

static void on_key(uint16_t code, uint32_t value)
{
    uint32_t bit = 0;
    switch (code) {
    case SOT_KEY_LEFTSHIFT: case SOT_KEY_RIGHTSHIFT: bit = SOT_MOD_SHIFT; break;
    case SOT_KEY_LEFTCTRL: case SOT_KEY_RIGHTCTRL: bit = SOT_MOD_CTRL; break;
    case SOT_KEY_LEFTALT: case SOT_KEY_RIGHTALT: bit = SOT_MOD_ALT; break;
    case SOT_KEY_LEFTMETA: case SOT_KEY_RIGHTMETA: bit = SOT_MOD_SUPER; break;
    }
    client_t *fc = focus >= 0 ? &clients[focus] : 0;
    if (bit) {
        uint32_t old = mods;
        if (value) mods |= bit; else mods &= ~bit;
        if (bit != SOT_MOD_SUPER && mods != old && fc && fc->keyboard_id) {
            sot_wl_msg_t m;
            sot_wl_begin(&m, fc->keyboard_id, WL_KEYBOARD_EV_MODIFIERS);
            sot_wl_u32(&m, serial_ctr++); sot_wl_u32(&m, mods & ~SOT_MOD_SUPER);
            sot_wl_u32(&m, 0); sot_wl_u32(&m, 0); sot_wl_u32(&m, 0);
            ev(fc, &m);
            notify_client(fc);
        }
        return;
    }
    if (mods & SOT_MOD_SUPER) {                       /* teclas del compositor: nunca se reenvían */
        if (value != 1) return;
        if (code == SOT_KEY_ESC) {                    /* tecla de atención segura */
            if (overlay_visible) toggle_overlay();
            for (int i = 0; i < NCLIENTS; i++)
                if (focusable(i) && clients[i].klass == CLASS_OPERATOR && !clients[i].overlay) { set_focus(i); break; }
        } else if (code == SOT_KEY_TAB) {
            for (int k = 1; k <= NCLIENTS; k++) {
                int i = (focus + k + NCLIENTS) % NCLIENTS;
                if (focusable(i) && !clients[i].overlay) { set_focus(i); break; }
            }
        } else if (code == SOT_KEY_SPACE) {
            toggle_overlay();
        }
        return;
    }
    if (!fc || !fc->keyboard_id || fc->dead) return;
    sot_wl_msg_t m;
    sot_wl_begin(&m, fc->keyboard_id, WL_KEYBOARD_EV_KEY);
    sot_wl_u32(&m, serial_ctr++); sot_wl_u32(&m, time_ctr++);
    sot_wl_u32(&m, code); sot_wl_u32(&m, value ? 1 : 0);
    ev(fc, &m);
    notify_client(fc);
}

static void refresh_mercury(void)
{
    if (!mercury_status_vaddr) return;
    sot_merc_status_t s;
    if (!sot_merc_status_read((const sot_merc_status_t *)mercury_status_vaddr, &s)) return;
    bool profile_changed = !merc_valid || s.profile != merc.profile;
    merc = s; merc_valid = true;
    if (!gpu.ready) return;
    if (profile_changed) paint_all(); else paint_bar();
}

/* ------------------------------------------------------------------ Microkit */

void init(void)
{
    sot_ring_attach(&in, (void *)input_ring_vaddr, L_INPUT_RING);
    for (int i = 0; i < NCLIENTS; i++) {
        client_t *c = &clients[i];
        if (!*c->ctrl_p || !*c->shm_p) continue;      /* cliente ausente en este SDF */
        c->present = true;
        c->shm = (const uint32_t *)*c->shm_p;
        sot_duplex_open(&c->io, (void *)*c->ctrl_p, L_WL_RING, 1);
    }
    gpu_backend_init(&gpu);
}

void notified(microkit_channel ch)
{
    if (ch == CH_GPU) {
        if (gpu_backend_on_notify(&gpu)) {
            fb = (gfx_surf_t){ (uint32_t *)fb_vaddr, gpu.w, gpu.h, gpu.w };
            sddf_dprintf("compositor: scanout %dx%d\n", gpu.w, gpu.h);
            refresh_mercury();
            relayout();
        }
    } else if (ch == CH_INPUT) {
        sot_input_event_t e;
        while (sot_ring_read(&in, &e, sizeof e) == sizeof e)
            if (e.type == SOT_EV_KEY && e.value <= 2) on_key(e.code, e.value);
    } else if (ch == CH_MERCURY) {
        refresh_mercury();
    } else {
        for (int i = 0; i < NCLIENTS; i++) if (clients[i].ch == ch) pump_client(&clients[i]);
    }
    gpu_backend_present(&gpu);
}
