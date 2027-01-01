/* SPDX-License-Identifier: MIT
 * z-core · el mecanismo de Z Server: el servidor gráfico de sotOs, confiable,
 * por software, sobre Microkit.
 *
 * Hasta v1.0 esto era "el compositor" y decidía todo. Desde v1.1 hace lo que
 * solo él puede hacer, y la política (dónde va cada ventana, quién tiene el
 * foco) la decide otro PD, z-wm, que no ve un píxel:
 *
 *   clientes ──anillos sot/wl.h──► z-core ──eventos──► z-wm     (asíncrono:
 *   píxeles (solo lectura) ──────►   │    ◄──escena───          dos regiones de
 *   sot/zsurface.h ──────────────►   ▼                          un escritor y
 *                               el scanout                      una notificación)
 *
 * Las piezas son lógica pura y se prueban en el host:
 *   wl_server.c  protocolo Wayland de un cliente
 *   zsurface.c   de la página de un cliente a un buffer que se puede leer
 *   zscene.c     de la escena de z-wm a una vista que se puede usar
 *   scene.c      geometría: a qué le pega el puntero, recortes
 *   decor.c      todo lo que se dibuja: marcos, barra, contenido, cursor
 *   zcapture.c   la captura de pantalla que recibe quien la pide
 *   zclip.c      el portapapeles y su política
 *
 * Qué es confiable acá y por qué:
 *  - El dominio de confianza de un cliente (Z_TRUST_*) sale de la tabla
 *    estática `clients[]`, por el canal por el que llega: lo fija el SDF. Ni el
 *    cliente ni z-wm lo eligen, ni tienen dónde escribirlo.
 *  - El marco, el color y la etiqueta de cada ventana se dibujan acá, al
 *    componer, con esa tabla y con la página de estado de Mercury. z-wm propone
 *    rectángulos y un orden; no puede dibujar ni cambiar un marco.
 *  - Antes de leer un píxel de un cliente se copia y se valida su descripción
 *    del buffer (zsurface.c). Los buffers están mapeados en solo lectura.
 *  - Teclas y puntero llegan solo acá. Lo que es para la ventana con foco se le
 *    entrega sin despertar a z-wm. A z-wm le llega lo que es de política: un
 *    clic que no cae en el contenido con foco, un arrastre, un atajo.
 *  - z-core nunca espera a z-wm. Se queda con la última escena válida; si z-wm
 *    falla (es su hijo: le llega la falta) o deja de acusar eventos, lo reinicia
 *    y le vuelve a contar las ventanas con el lugar que tenían.
 *  - Super+Esc es de z-core: pone al operador al frente y con el foco sin
 *    preguntarle a nadie, y funciona con z-wm caído.
 *
 * Límites (cada uno con su TODO o en docs/ARCHITECTURE.md, sección 6):
 *  - z-wm decide el foco: si se lo compromete puede llevar las teclas a otra
 *    ventana. Se ve (el marco y la barra dicen quién tiene el foco, y los dibuja
 *    z-core) y Super+Esc lo deshace, pero no se impide.
 *  - Una ventana puede tapar el marco de otra. Lo que nunca se tapa es la barra.
 *  - Sin redimensionar por el operador, sin popups, sin subsuperficies.
 *  - Los eventos no llevan hora real: este PD no tiene reloj, solo un tic.
 */
#include <microkit.h>
#include <string.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include <sot/input.h>
#include <sot/wl.h>
#include <sot/mercury_status.h>
#include <sot/zsurface.h>
#include <sot/zwm.h>
#include <sot/trace.h>
#include "layout.h"
#include "gfx.h"
#include "gpu_backend.h"
#include "scene.h"
#include "decor.h"
#include "wl_server.h"
#include "zsurface.h"
#include "zscene.h"
#include "zcapture.h"
#include "zclip.h"
#include "z_wm_entry.h"         /* generado: dónde arranca z_wm.elf */

#define CH_GPU 1
#define CH_INPUT 2
#define CH_MERCURY 4
#define CH_WM 5
#define CH_TICK 6
#define CH_OPERATOR 7           /* sotsh_orch: un aviso sin datos, "reiniciá z_wm" (v1.5) */
#define WM_CHILD 0              /* el id de z-wm como hijo de este PD */

#define SHM_SIZE ((uint32_t)L_WL_SHM_SIZE)

/* El tic de z_tick es de 100 ms (su período en el SDF). */
#define WM_TIMEOUT_TICKS 20u    /* un evento sin acusar todo ese tiempo: z-wm está colgado */
#define WM_PING_TICKS 10u       /* cada cuánto se le pregunta si sigue ahí */

_Static_assert(WLS_MAX_SURFACES == Z_SURFACE_MAX, "una superficie de wl_server por lugar de la página");

/* ---- símbolos que rellena el SDF ---- */
uintptr_t fb_vaddr;
uintptr_t input_ring_vaddr;
uintptr_t mercury_status_vaddr;
uintptr_t wm_events_vaddr, wm_scene_vaddr;
uintptr_t trace_events_vaddr;      /* el registro de z_core para sotTrace (sot/trace.h); 0 si el SDF no lo tiene */
uintptr_t wl_term_ctrl_vaddr, wl_term_shm_vaddr, z_term_surf_vaddr, z_term_done_vaddr;
uintptr_t wl_launcher_ctrl_vaddr, wl_launcher_shm_vaddr, z_launcher_surf_vaddr, z_launcher_done_vaddr;
uintptr_t wl_mercui_ctrl_vaddr, wl_mercui_shm_vaddr, z_mercui_surf_vaddr, z_mercui_done_vaddr;
uintptr_t wl_slot0_ctrl_vaddr, wl_slot0_shm_vaddr, z_slot0_surf_vaddr, z_slot0_done_vaddr, z_slot0_cap_vaddr;
uintptr_t wl_slot1_ctrl_vaddr, wl_slot1_shm_vaddr, z_slot1_surf_vaddr, z_slot1_done_vaddr;
uintptr_t wl_slot1b_ctrl_vaddr, wl_slot1b_shm_vaddr, z_slot1b_surf_vaddr, z_slot1b_done_vaddr;
uintptr_t wl_slot1c_ctrl_vaddr, wl_slot1c_shm_vaddr, z_slot1c_surf_vaddr, z_slot1c_done_vaddr;
uintptr_t wl_slot2_ctrl_vaddr, wl_slot2_shm_vaddr, z_slot2_surf_vaddr, z_slot2_done_vaddr, z_slot2_cap_vaddr;
static uintptr_t no_capture;    /* para los clientes a los que el SDF no les da región de captura */

/* ------------------------------------------------------------------ */
/* Clientes: la tabla estática de la que sale toda identidad           */
/* ------------------------------------------------------------------ */

typedef struct client {
    /* estático: de esta tabla, nunca del cliente ni de z-wm */
    const char *label;
    const char *kind;               /* "nativo", "lucAs", "sotHyper" */
    uint32_t trust;                 /* Z_TRUST_* */
    bool governed;                  /* su red pasa por Mercury: el marco muestra el perfil */
    microkit_channel ch;            /* 10..19 operador, 20..29 sotBox */
    uintptr_t *ctrl_p, *shm_p, *surf_p, *done_p, *cap_p;
    int float_w, float_h;           /* 0: su primera ventana va al mosaico. Si no, flota y mide esto */
    /* dinámico */
    bool present;
    bool keyboard_inside;           /* ya se le mandó wl_keyboard.enter */
    wls_client_t wl;
    zs_snap_t snap[WLS_MAX_SURFACES];   /* el buffer validado de cada superficie: de acá se leen píxeles */
    bool snap_ok[WLS_MAX_SURFACES];
    uint32_t seen_capture, seen_offer, seen_paste;
    uint64_t rejected_buffers, captures;
} client_t;

#define NCLIENTS 8
static client_t clients[NCLIENTS] = {
    { .label = "sotos-term",   .kind = "nativo", .trust = Z_TRUST_OPERATOR, .ch = 10,
      .ctrl_p = &wl_term_ctrl_vaddr, .shm_p = &wl_term_shm_vaddr, .surf_p = &z_term_surf_vaddr, .done_p = &z_term_done_vaddr,
      .cap_p = &no_capture },
    { .label = "slot0",        .kind = "lucAs",  .trust = Z_TRUST_LUCAS, .ch = 20, .governed = true,
      .ctrl_p = &wl_slot0_ctrl_vaddr, .shm_p = &wl_slot0_shm_vaddr, .surf_p = &z_slot0_surf_vaddr, .done_p = &z_slot0_done_vaddr,
      .cap_p = &z_slot0_cap_vaddr },
    { .label = "mercury-ui",   .kind = "nativo", .trust = Z_TRUST_OPERATOR, .ch = 12,
      .ctrl_p = &wl_mercui_ctrl_vaddr, .shm_p = &wl_mercui_shm_vaddr, .surf_p = &z_mercui_surf_vaddr, .done_p = &z_mercui_done_vaddr,
      .cap_p = &no_capture },
    { .label = "sot-launcher", .kind = "nativo", .trust = Z_TRUST_OPERATOR, .ch = 11,
      .ctrl_p = &wl_launcher_ctrl_vaddr, .shm_p = &wl_launcher_shm_vaddr, .surf_p = &z_launcher_surf_vaddr,
      .done_p = &z_launcher_done_vaddr, .cap_p = &no_capture },
    /* El slot 1 es una nanoVM: quien llega por este canal es su VMM, con las ventanas de
     * un cliente Wayland del invitado. */
    { .label = "slot1",        .kind = "sotHyper", .trust = Z_TRUST_SOTHYPER, .ch = 21, .governed = true,
      .ctrl_p = &wl_slot1_ctrl_vaddr, .shm_p = &wl_slot1_shm_vaddr, .surf_p = &z_slot1_surf_vaddr, .done_p = &z_slot1_done_vaddr,
      .cap_p = &no_capture },
    /* El slot 2 es otro proceso sobre LucAs (la estación remota DNP3). Va después del 1
     * para que las ventanas que ya había conserven su lugar. */
    { .label = "slot2",        .kind = "lucAs",  .trust = Z_TRUST_LUCAS, .ch = 22, .governed = true,
      .ctrl_p = &wl_slot2_ctrl_vaddr, .shm_p = &wl_slot2_shm_vaddr, .surf_p = &z_slot2_surf_vaddr, .done_p = &z_slot2_done_vaddr,
      .cap_p = &z_slot2_cap_vaddr },
    /* Los otros dos clientes Wayland de la nanoVM del slot 1: mismo VMM, canales y regiones
     * propios. Que uno se equivoque de protocolo no detiene a los otros. */
    { .label = "slot1",        .kind = "sotHyper", .trust = Z_TRUST_SOTHYPER, .ch = 23, .governed = true,
      .ctrl_p = &wl_slot1b_ctrl_vaddr, .shm_p = &wl_slot1b_shm_vaddr, .surf_p = &z_slot1b_surf_vaddr,
      .done_p = &z_slot1b_done_vaddr, .cap_p = &no_capture, .float_w = 600, .float_h = 360 },
    { .label = "slot1",        .kind = "sotHyper", .trust = Z_TRUST_SOTHYPER, .ch = 24, .governed = true,
      .ctrl_p = &wl_slot1c_ctrl_vaddr, .shm_p = &wl_slot1c_shm_vaddr, .surf_p = &z_slot1c_surf_vaddr,
      .done_p = &z_slot1c_done_vaddr, .cap_p = &no_capture, .float_w = 400, .float_h = 300 },
};

/* Lo que z_core deja anotado para sotTrace (sot/trace.h): qué hizo con un cliente que no es de
 * confianza, y cuándo reinició a z_wm. Es una página que solo z_core escribe; sot_trace la lee.
 * Anotar no espera a nadie: si nadie la lee, los eventos viejos se pisan. */
static sot_mev_log_t *trace_log;

static void trace_note(uint8_t kind, const client_t *c, uint32_t n, uint16_t other)
{
    sot_mev_t e;
    if (!trace_log) return;
    memset(&e, 0, sizeof e);
    e.kind = kind;
    e.slot = SOT_TRACE_NO_SLOT;
    e.conn = 0xffff;
    e.field = other;
    e.len = n;
    if (c) {
        e.conn = (uint16_t)(c - clients);
        e.status = (uint16_t)c->trust;
        if (!strncmp(c->label, "slot", 4) && c->label[4] >= '0' && c->label[4] <= '9') {
            e.slot = (uint8_t)(c->label[4] - '0');
        }
    }
    sot_mev_put(trace_log, &e);
}

/* Una ventana es (cliente, superficie): su lugar en la vista sale de los dos. */
_Static_assert(NCLIENTS * WLS_MAX_SURFACES <= SCENE_MAX_WIN, "la vista no tiene lugar para todas las ventanas");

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
static scene_t scene;               /* la VISTA: la última escena válida de z-wm, ya validada */
static sot_merc_status_t merc;
static bool merc_valid;
static char merc_text[96];
static char clip_text[96];

static int keyboard_focus = -1;     /* ventana a la que se le avisó el foco */
static uint32_t mods;

static bool pointer_seen;           /* el cursor no se dibuja hasta el primer evento */
static int pointer_x, pointer_y;
static int pending_x, pending_y;    /* posición acumulada hasta el próximo SYN */
static bool pending_motion;
static int pointer_inside = -1;     /* ventana a la que se le mandó wl_pointer.enter */
static int pointer_grab = -1;       /* ventana que recibió una pulsación y espera soltarla */
static uint32_t grab_buttons;       /* botones entregados a pointer_grab, por bit */
static bool wm_grab;                /* la pulsación en curso es de z-wm: los movimientos le llegan a él */

static zclip_t clip;

/* Lo que z-core sabe de cada superficie de cara a z-wm. */
static uint32_t gid_of[SCENE_MAX_WIN];      /* su identificador opaco vigente; 0: no existe */
static uint32_t wm_flags[SCENE_MAX_WIN];    /* lo que z-wm anotó de ella: se le devuelve si se lo reinicia */
static uint32_t gid_generation;
static int overlay_win = -1;                /* la ventana a la que se le concedió el rol de overlay */

/* El enlace con z-wm. */
static struct {
    sot_ring_t events;
    uint32_t epoch;                 /* cuál arranque de z-wm */
    uint32_t sent, acked;           /* último evento escrito, último que z-wm acusó */
    uint32_t scene_seq;             /* la escena que ya se aplicó */
    bool have_scene;                /* ya hubo una de este arranque */
    uint32_t waiting;               /* tics con eventos sin acusar */
    uint32_t since_ping;
    bool resync;                    /* hay que volver a contarle todo */
    bool dirty;                     /* se escribió algo: avisarle */
    int told_w, told_h;             /* la pantalla que conoce */
    uint32_t attention;             /* evento del último Super+Esc que z-wm todavía no atendió; 0: ninguno */
    uint32_t workspace;
    uint64_t restarts, faults, hangs, lost, scenes, scenes_in_flux, entries_rejected, fastpath;
} wm;

/* ------------------------------------------------------------------ */
/* Dibujo                                                              */
/* ------------------------------------------------------------------ */

static bool deception(void)
{
    return merc_valid && merc.profile == SOT_PROFILE_DECEPTION;
}

/* El color del borde de confianza: del dominio, y del perfil de Mercury para lo gobernado. */
static uint32_t trust_color(const client_t *c, bool as_seen_by_guest)
{
    if (c->wl.dead) return DECOR_COL_DEAD;
    if (c->trust == Z_TRUST_OPERATOR) return DECOR_COL_OPERATOR;
    if (c->trust == Z_TRUST_DECEPTION) return DECOR_COL_DECEPTION;
    return (c->governed && deception() && !as_seen_by_guest) ? DECOR_COL_DECEPTION : DECOR_COL_HARDENING;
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

/* Junta lo que decor necesita para una ventana. `detail` es de quien llama.
 * `as_seen_by_guest`: para una captura que va a un invitado, que no tiene que
 * enterarse por su propio marco de que el perfil es deception. */
static void describe_window(int id, decor_win_t *w, char *detail, int detail_cap, bool as_seen_by_guest)
{
    client_t *c = win_client(id);
    int slot = win_slot(id);
    const wls_surface_t *s = &c->wl.surf[slot];
    const zs_snap_t *buf = &c->snap[slot];
    bool sotbox = c->trust != Z_TRUST_OPERATOR;
    int n = 0;
    detail[0] = 0;
    if (sotbox) {
        append(detail, &n, detail_cap, c->kind);
        append(detail, &n, detail_cap, " | ");
        append(detail, &n, detail_cap, !c->governed ? "sin red" : deception() && !as_seen_by_guest ? "deception" : "hardening");
    }
    *w = (decor_win_t){
        .outer = scene.win[id].outer,
        .who = sotbox ? "SOTBOX" : "OPERADOR",
        .label = c->label,
        .detail = sotbox ? detail : NULL,
        .color = trust_color(c, as_seen_by_guest),
        .focused = id == scene.focus,
        .dead = c->wl.dead,
        .dead_reason = c->wl.dead_reason,
        .claim_prefix = sotbox ? "  dice: " : "  - ",
        .title = s->title,
        .shm = (const uint32_t *)*c->shm_p,
        .shm_size = SHM_SIZE,
        /* Los píxeles se leen según la copia validada de zsurface.c, nunca según la página. */
        .has_buf = s->has_buf && c->snap_ok[slot],
        .b_off = buf->offset,
        .b_w = buf->width,
        .b_h = buf->height,
        .b_stride = buf->stride,
    };
}

static void format_clipboard(void)
{
    int n = 0;
    clip_text[0] = 0;
    if (clip.pending == ZCLIP_NOBODY) return;
    append(clip_text, &n, sizeof clip_text, "PORTAPAPELES: ");
    append(clip_text, &n, sizeof clip_text, clients[clip.pending].label);
    append(clip_text, &n, sizeof clip_text, " pide lo de ");
    append(clip_text, &n, sizeof clip_text, clip.owner == ZCLIP_NOBODY ? "?" : clients[clip.owner].label);
    append(clip_text, &n, sizeof clip_text, "  Super+Enter lo deja");
}

static void describe_bar(decor_bar_t *b)
{
    *b = (decor_bar_t){ .status = merc_text, .status_color = DECOR_COL_DIM };
    if (merc_valid) {
        b->status_color = merc.shadow_alerts ? DECOR_COL_ALERT : deception() ? DECOR_COL_DECEPTION
                                                                             : DECOR_COL_HARDENING;
    }
    if (clip.pending != ZCLIP_NOBODY) {         /* un pedido que espera al operador tapa el estado */
        b->status = clip_text;
        b->status_color = DECOR_COL_ALERT;
    }
    if (scene.focus >= 0) {
        client_t *c = win_client(scene.focus);
        b->focus_who = c->trust == Z_TRUST_OPERATOR ? "OPERADOR" : "SOTBOX";
        b->focus_label = c->label;
        b->focus_color = trust_color(c, false);
    }
}

/* Recompone un rectángulo de la pantalla: fondo, ventanas de abajo hacia
 * arriba con su borde de confianza, barra y cursor, todo recortado a `r`. Es
 * el único camino por el que se escribe el scanout. */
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
            describe_window(id, &w, detail, sizeof detail, false);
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

/* Pone de acuerdo lo que se le dijo a los clientes con el foco de la vista. */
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
}

/* ------------------------------------------------------------------ */
/* z-wm: eventos, escena, y qué pasa si no contesta                    */
/* ------------------------------------------------------------------ */

/* Escribe un evento para z-wm. No espera nada. Si no entra, z-wm quedó atrás:
 * se anota y, cuando haya lugar, se le cuenta todo de nuevo. */
static uint32_t wm_put(z_wm_event_t e)
{
    e.seq = wm.sent + 1;
    e.epoch = wm.epoch;
    if (!sot_ring_put_rec(&wm.events, &e, sizeof e)) {
        wm.lost++;
        wm.resync = true;
        return 0;
    }
    wm.sent = e.seq;
    wm.dirty = true;
    return e.seq;
}

static bool client_has_other_window(const client_t *c, int except)
{
    for (int slot = 0; slot < WLS_MAX_SURFACES; slot++) {
        int id = win_id(c, slot);
        if (id != except && gid_of[id] != 0) return true;
    }
    return false;
}

/* Le cuenta a z-wm una superficie. Si ya está en la vista va con el lugar que tiene. */
static void wm_tell_surface(int id, int z_index)
{
    const client_t *c = win_client(id);
    z_wm_event_t e = { .type = Z_EV_SURFACE, .trust_domain = (uint16_t)c->trust, .gid = gid_of[id], .order = (uint32_t)id };
    if (scene.win[id].used) {
        scene_rect_t r = scene.win[id].outer;
        e.flags = Z_SURF_RESTORE | (scene.focus == id ? Z_SURF_FOCUS : 0);
        e.x = r.x;
        e.y = r.y;
        e.w = r.w;
        e.h = r.h;
        e.z_order = (uint32_t)z_index;
        e.wm_flags = wm_flags[id];
    } else if (client_has_other_window(c, id)) {
        e.a = Z_ROLE_FLOATING;                  /* la primera ventana de un cliente entra al mosaico; las demás flotan */
    } else if (c->float_w) {
        e.a = Z_ROLE_FLOATING;                  /* salvo que su fila diga que flota, y cuánto mide */
        e.w = c->float_w;
        e.h = c->float_h;
    } else {
        e.a = Z_ROLE_TILED;
    }
    wm_put(e);
}

/* Le cuenta todo a z-wm desde cero: al arrancar, después de reiniciarlo, o si quedó atrás. */
static void wm_resync(void)
{
    uint32_t need = (3u * SCENE_MAX_WIN + 2u) * (uint32_t)(sizeof(z_wm_event_t) + 4u);
    if (sot_ring_space(&wm.events) < need) return;      /* cuando z-wm vacíe el anillo */
    bool same_screen = wm.told_w == scene.screen_w && wm.told_h == scene.screen_h;
    wm.resync = false;
    wm.epoch++;
    wm.have_scene = false;
    wm.attention = 0;
    wm.told_w = scene.screen_w;
    wm.told_h = scene.screen_h;
    if (!same_screen) {                                 /* otra pantalla: los lugares de antes no sirven */
        for (int id = 0; id < SCENE_MAX_WIN; id++) {
            zsc_remove(&scene, id);
        }
    }
    wm_put((z_wm_event_t){ .type = Z_EV_RESET, .a = (uint32_t)scene.screen_w, .b = (uint32_t)scene.screen_h, .z_order = wm.workspace });
    for (int i = 0; i < scene.nz; i++) {
        wm_tell_surface(scene.z[i], i);
    }
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (gid_of[id] == 0) continue;
        if (!scene.win[id].used) {
            wm_tell_surface(id, 0);
        }
        if (win_client(id)->wl.dead) {
            wm_put((z_wm_event_t){ .type = Z_EV_DEAD, .gid = gid_of[id] });
        }
    }
    if (overlay_win >= 0) {
        wm_put((z_wm_event_t){ .type = Z_EV_ROLE, .gid = gid_of[overlay_win], .a = Z_ROLE_OVERLAY });
    }
}

/* Primera ventana del operador que puede tener el foco (no el overlay). */
static int operator_window(const scene_t *v)
{
    int hidden = -1;
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        const client_t *c = win_client(id);
        if (!v->win[id].used || c->trust != Z_TRUST_OPERATOR || c->wl.dead || id == overlay_win) continue;
        if (v->win[id].visible) return id;
        if (hidden < 0) {
            hidden = id;
        }
    }
    return hidden;
}

/* La tecla de atención segura, sobre una vista: el operador queda a la vista,
 * arriba y con el foco, y el overlay se cierra. No depende de z-wm. */
static void attention_on(scene_t *v)
{
    if (overlay_win >= 0 && v->win[overlay_win].used) {
        v->win[overlay_win].visible = false;
    }
    int op = operator_window(v);
    if (op < 0) return;
    v->win[op].visible = true;
    scene_attention(v, op);
}

/* Le configura el tamaño a cada ventana cuyo contenido cambió de medida. */
static void configure_windows(void)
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
}

/* Pasa a usar una vista nueva y repinta lo que cambió. */
static void view_commit(const scene_t *next)
{
    scene_rect_t dirty = { 0, 0, 0, 0 };
    bool reordered = next->nz != scene.nz;
    for (int i = 0; !reordered && i < scene.nz; i++) {
        reordered = scene.z[i] != next->z[i];
    }
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        const scene_win_t *was = &scene.win[id];
        const scene_win_t *is = &next->win[id];
        bool shown_before = was->used && was->visible;
        bool shown_now = is->used && is->visible;
        bool moved = was->outer.x != is->outer.x || was->outer.y != is->outer.y || was->outer.w != is->outer.w || was->outer.h != is->outer.h;
        if (shown_before == shown_now && !(shown_now && moved)) continue;
        if (shown_before) {
            dirty = scene_rect_union(dirty, was->outer);
        }
        if (shown_now) {
            dirty = scene_rect_union(dirty, is->outer);
        }
    }
    int w = scene.screen_w;
    int h = scene.screen_h;
    scene = *next;
    scene.screen_w = w;
    scene.screen_h = h;
    for (int id = 0; id < SCENE_MAX_WIN; id++) {
        if (scene.win[id].used && !scene.win[id].visible) {
            forget_window(id);
        }
    }
    configure_windows();
    if (reordered) {
        repaint_all();
    } else if (dirty.w > 0) {
        repaint(dirty);
    }
    sync_focus();
    pointer_retarget(false);
}

/* z-wm avisó (o pasó un tic): si publicó una escena nueva, se la valida y se la adopta. */
static void wm_scene_poll(void)
{
    static z_scene_t mine;
    static scene_t next;
    zsc_result_t result;
    if (!wm_scene_vaddr) return;
    if (!zsc_read((const z_scene_t *)wm_scene_vaddr, &mine)) {
        wm.scenes_in_flux++;
        return;
    }
    if (mine.epoch != wm.epoch || (wm.have_scene && mine.seq == wm.scene_seq)) return;     /* de otro arranque, o ya vista */
    if ((int32_t)(mine.acked_event - wm.acked) > 0 && (int32_t)(wm.sent - mine.acked_event) >= 0) {
        wm.acked = mine.acked_event;        /* su latido: solo vale si acusa algo que se le mandó */
        wm.waiting = 0;
    }
    if (!wm.have_scene) {
        sddf_dprintf("z_core: z_wm listo (arranque %u, %u superficies)\n", wm.epoch, mine.count);
    }
    wm.have_scene = true;
    wm.scene_seq = mine.seq;
    wm.workspace = mine.workspace;
    wm.scenes++;
    next = scene;
    zsc_apply(&next, &mine, gid_of, wm_flags, &result);
    wm.entries_rejected += result.rejected;
    for (int id = 0; id < SCENE_MAX_WIN; id++) {        /* lo que es de z-core: un cliente detenido no tiene el foco */
        if (next.win[id].used && win_client(id)->wl.dead) {
            next.win[id].focusable = false;
            if (next.focus == id) {
                next.focus = -1;
            }
        }
    }
    if (wm.attention != 0 && (int32_t)(mine.attention_ack - wm.attention) >= 0) {
        wm.attention = 0;                   /* z-wm ya se puso al día con el último Super+Esc */
    }
    if (wm.attention != 0) {
        attention_on(&next);                /* hasta entonces manda z-core */
    }
    view_commit(&next);
}

/* z-wm falló o no contesta: se lo reinicia. Las ventanas, sus buffers y la
 * pantalla son de z-core y no se tocan. */
static void wm_restart(const char *why, uint8_t kind)
{
    microkit_pd_stop(WM_CHILD);
    microkit_pd_restart(WM_CHILD, Z_WM_ENTRY);
    wm.restarts++;
    wm.acked = wm.sent;
    wm.waiting = 0;
    wm.since_ping = 0;
    wm.resync = true;
    wm_grab = false;
    sddf_dprintf("z_core: z_wm %s: reiniciado (#%lu); se sigue componiendo con la ultima escena valida\n", why, wm.restarts);
    trace_note(kind, NULL, (uint32_t)wm.restarts, 0xffff);
}

static void wm_tick(void)
{
    if (wm.resync) {
        wm_resync();
    }
    if (wm.sent != wm.acked) {
        if (++wm.waiting > WM_TIMEOUT_TICKS) {
            wm.hangs++;
            wm_restart("no contesta", SOT_MEV_Z_WM_HANG);
        }
    } else {
        wm.waiting = 0;
    }
    if (++wm.since_ping >= WM_PING_TICKS) {
        wm.since_ping = 0;
        wm_put((z_wm_event_t){ .type = Z_EV_PING });
    }
    wm_scene_poll();
}

/* z-wm es hijo de este PD: sus faltas llegan acá. No se le contesta: se lo reinicia. */
seL4_Bool fault(microkit_child child, microkit_msginfo msginfo, microkit_msginfo *reply_msginfo)
{
    (void)msginfo;
    (void)reply_msginfo;
    if (child == WM_CHILD) {
        wm.faults++;
        wm_restart("falto", SOT_MEV_Z_WM_FAULT);
        gpu_backend_present(&gpu);
    }
    return seL4_False;
}

/* ------------------------------------------------------------------ */
/* Puntero: qué es del cliente y qué es de z-wm                        */
/* ------------------------------------------------------------------ */

static void pointer_move(int x, int y)
{
    scene_rect_t old_cursor = decor_cursor_rect(pointer_x, pointer_y);
    bool first = !pointer_seen;
    pointer_seen = true;
    pointer_x = x;
    pointer_y = y;
    /* Con una pulsación de z-wm en curso (un arrastre, si él lo decide) el movimiento es
     * suyo. Si viene atrasado no se le acumula: el próximo movimiento trae la posición. */
    if (wm_grab && sot_ring_space(&wm.events) > Z_WM_RING / 4u) {
        wm_put((z_wm_event_t){ .type = Z_EV_MOTION, .x = x, .y = y });
    }
    pointer_retarget(true);
    if (!first) {
        repaint(old_cursor);
    }
    repaint(decor_cursor_rect(x, y));
}

static uint32_t zone_for_wm(scene_zone_t zone)
{
    return zone == SCENE_ZONE_TITLE ? Z_ZONE_TITLE : zone == SCENE_ZONE_BORDER ? Z_ZONE_BORDER
           : zone == SCENE_ZONE_CONTENT ? Z_ZONE_CONTENT : Z_ZONE_NONE;
}

/* Botón izquierdo. Si cae en el contenido de la ventana con foco es de su
 * cliente y z-wm no se entera (el camino rápido). Todo lo demás es política:
 * cambiar el foco, subir una ventana, arrastrarla. Ese clic no se le entrega a
 * ningún cliente. */
static void left_press(void)
{
    scene_zone_t zone;
    int hit = scene_hit(&scene, pointer_x, pointer_y, &zone);
    if (zone == SCENE_ZONE_BAR) return;
    if (hit >= 0 && hit == scene.focus && zone == SCENE_ZONE_CONTENT && scene.win[hit].focusable) {
        pointer_grab = hit;
        wm.fastpath++;
    } else {
        wm_grab = true;
        wm_put((z_wm_event_t){ .type = Z_EV_PRESS, .gid = hit >= 0 ? gid_of[hit] : 0, .a = zone_for_wm(zone), .x = pointer_x,
                               .y = pointer_y });
    }
    pointer_retarget(false);
}

static void pointer_button(uint16_t code, bool pressed)
{
    uint32_t bit = 1u << (code - SOT_BTN_LEFT);
    if (pressed && code == SOT_BTN_LEFT) {
        left_press();
    }
    if (pressed && pointer_grab < 0 && !wm_grab) {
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
    if (!pressed && code == SOT_BTN_LEFT && wm_grab) {
        wm_grab = false;
        wm_put((z_wm_event_t){ .type = Z_EV_RELEASE, .x = pointer_x, .y = pointer_y });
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

/* ------------------------------------------------------------------ */
/* Superficies: del cliente a la pantalla                              */
/* ------------------------------------------------------------------ */

/* El cliente confirmó contenido: se copia y valida su descripción del buffer
 * (zsurface.c). Lo que quede en `snap` es lo único que se usa para leer píxeles. */
static void refresh_surface(client_t *c, int slot)
{
    const z_client_ctrl_t *page = (const z_client_ctrl_t *)*c->surf_p;
    z_client_done_t *done = (z_client_done_t *)*c->done_p;
    zs_snap_t snap;
    int place = zs_find(page, c->wl.surf[slot].surface_id, SHM_SIZE, &snap);
    if (place < 0) {
        uint64_t n = c->wl.surf[slot].has_buf ? ++c->rejected_buffers : 0;
        if (n != 0 && (n & (n - 1)) == 0) {             /* se dice la vez 1, 2, 4, 8... */
            sddf_dprintf("z_core: %s describio un buffer que no vale (#%lu): no se lee ni un pixel suyo\n", c->label, c->rejected_buffers);
        }
        c->snap_ok[slot] = false;
        return;
    }
    c->snap[slot] = snap;
    c->snap_ok[slot] = true;
    if (done) {
        done->surface[place].locked_buf_idx = snap.active_buf_idx;
        __atomic_store_n(&done->surface[place].frame_done_seq, snap.commit_seq, __ATOMIC_RELEASE);
    }
}

static void on_toplevel_created(void *ctx, int slot)
{
    client_t *c = ctx;
    int id = win_id(c, slot);
    gid_of[id] = (++gid_generation << 8) | (uint32_t)(id + 1);
    wm_flags[id] = 0;
    c->snap_ok[slot] = false;
    wm_tell_surface(id, 0);                 /* dónde va lo decide z-wm: aparece cuando llegue su escena */
}

static void on_toplevel_destroyed(void *ctx, int slot)
{
    client_t *c = ctx;
    int id = win_id(c, slot);
    scene_rect_t old = scene.win[id].outer;
    bool shown = scene.win[id].used && scene.win[id].visible;
    forget_window(id);
    zsc_remove(&scene, id);                 /* deja de verse ya: no espera a z-wm */
    wm_put((z_wm_event_t){ .type = Z_EV_GONE, .gid = gid_of[id] });
    gid_of[id] = 0;
    c->snap_ok[slot] = false;
    if (overlay_win == id) {
        overlay_win = -1;
    }
    if (shown) {
        repaint(old);
    }
    sync_focus();
}

static void on_content_changed(void *ctx, int slot)
{
    client_t *c = ctx;
    refresh_surface(c, slot);
    repaint_window(win_id(c, slot));
}

/* El rol de overlay (el lanzador) solo se concede a clientes del operador. Lo
 * concede z-core; z-wm lo ubica. */
static void on_app_id_changed(void *ctx, int slot)
{
    client_t *c = ctx;
    int id = win_id(c, slot);
    bool overlay = c->trust == Z_TRUST_OPERATOR && !strcmp(c->wl.surf[slot].app_id, "sot-launcher");
    if (gid_of[id] == 0 || overlay == (overlay_win == id)) return;
    overlay_win = overlay ? id : -1;
    wm_put((z_wm_event_t){ .type = Z_EV_ROLE, .gid = gid_of[id], .a = overlay ? Z_ROLE_OVERLAY : Z_ROLE_TILED });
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
    sddf_dprintf("z_core: cliente %s detenido: %s\n", c->label, c->wl.dead_reason);
    for (int slot = 0; slot < WLS_MAX_SURFACES; slot++) {
        int id = win_id(c, slot);
        if (gid_of[id] == 0) continue;
        wm_put((z_wm_event_t){ .type = Z_EV_DEAD, .gid = gid_of[id] });
        if (!scene.win[id].used) continue;
        scene.win[id].focusable = false;
        forget_window(id);
        if (scene.focus == id) {
            scene.focus = -1;               /* z-wm propondrá otro; mientras tanto, nadie */
        }
        repaint_window(id);
    }
    zclip_forget(&clip, (int)(c - clients));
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
/* Captura de pantalla y portapapeles: lo que pide un cliente          */
/* ------------------------------------------------------------------ */

#define LOAD(field) __atomic_load_n(&(field), __ATOMIC_ACQUIRE)

/* Una captura. El operador recibiría la pantalla; cualquier otro recibe el
 * cuadro que zcapture.c arma para él. No hay "permiso denegado". */
static void serve_capture(client_t *c, uint32_t request)
{
    static zcap_win_t wins[SCENE_MAX_WIN];
    static char details[SCENE_MAX_WIN][48];
    z_client_done_t *done = (z_client_done_t *)*c->done_p;
    gfx_surf_t out = { (uint32_t *)*c->cap_p, fb.w, fb.h, fb.w };
    bool guest = c->trust != Z_TRUST_OPERATOR;
    unsigned hidden = 0;
    bool fits = *c->cap_p && gpu.ready && (uint64_t)fb.w * (uint64_t)fb.h * 4u <= L_Z_CAP_SIZE;
    if (fits) {
        decor_bar_t bar;
        int n = 0;
        for (int i = 0; i < scene.nz; i++) {
            int id = scene.z[i];
            describe_window(id, &wins[n].look, details[n], sizeof details[n], guest);
            wins[n].look.focused = guest ? win_client(id) == c : wins[n].look.focused;
            wins[n].client = id / WLS_MAX_SURFACES;
            wins[n].visible = scene.win[id].visible;
            n++;
        }
        describe_bar(&bar);
        hidden = zcapture_render(&out, wins, n, c->trust, (int)(c - clients), &bar);
    }
    done->capture_width = fits ? (uint32_t)fb.w : 0;
    done->capture_height = fits ? (uint32_t)fb.h : 0;
    done->capture_stride = fits ? (uint32_t)fb.w * 4u : 0;
    __atomic_store_n(&done->capture_done_seq, request, __ATOMIC_RELEASE);
    c->captures++;
    sddf_dprintf("z_core: captura pedida por %s (dominio %u): %s, %u ventanas ajenas fuera del cuadro (#%lu)\n", c->label, c->trust,
                 !fits ? "sin region donde dejarla" : guest ? "se entrego el cuadro senuelo" : "se entrego la pantalla", hidden, c->captures);
    if (fits && guest) {
        trace_note(SOT_MEV_Z_DECOY_CAPTURE, c, hidden, 0xffff);
    }
}

static void serve_paste(client_t *c, uint32_t request)
{
    z_client_done_t *done = (z_client_done_t *)*c->done_p;
    uint8_t data[Z_CLIP_MAX];
    int waiting_before = clip.pending;
    uint32_t len = zclip_request(&clip, (int)(c - clients), c->trust, data);
    memcpy(done->clip, data, len);
    done->clip_len = len;
    __atomic_store_n(&done->clip_done_seq, request, __ATOMIC_RELEASE);
    if (clip.pending != waiting_before) {
        sddf_dprintf("z_core: portapapeles: %s (dominio %u) pide lo que copio %s (dominio %u): bloqueado, espera al operador\n", c->label,
                     c->trust, clients[clip.owner].label, clip.owner_domain);
        format_clipboard();
        repaint_bar();
        trace_note(SOT_MEV_Z_CLIP_BLOCKED, c, 0, (uint16_t)clip.owner);
    }
}

/* Lo que el cliente pidió por su página, además de sus mensajes. */
static void client_requests(client_t *c)
{
    const z_client_ctrl_t *page = (const z_client_ctrl_t *)*c->surf_p;
    if (!page || !*c->done_p || c->wl.dead || LOAD(page->magic) != Z_SURFACE_MAGIC) return;
    uint32_t capture = LOAD(page->capture_req_seq);
    uint32_t offer = LOAD(page->clip_offer_seq);
    uint32_t paste = LOAD(page->clip_req_seq);
    bool served = false;
    if (offer != c->seen_offer) {
        uint8_t data[Z_CLIP_MAX];
        uint32_t len = LOAD(page->clip_offer_len);
        len = len < Z_CLIP_MAX ? len : Z_CLIP_MAX;
        memcpy(data, page->clip_offer, len);        /* a memoria propia: después no se vuelve a mirar */
        c->seen_offer = offer;
        bool was_pending = clip.pending != ZCLIP_NOBODY;
        zclip_offer(&clip, (int)(c - clients), c->trust, data, len);
        if (was_pending) {
            format_clipboard();
            repaint_bar();
        }
    }
    if (paste != c->seen_paste) {
        c->seen_paste = paste;
        serve_paste(c, paste);
        served = true;
    }
    if (capture != c->seen_capture) {
        c->seen_capture = capture;
        serve_capture(c, capture);
        served = true;
    }
    if (served) {
        c->wl.notify = true;
    }
}

/* El operador contesta un pedido de portapapeles entre dominios. Solo por teclado. */
static void clipboard_answer(bool allow)
{
    int who = clip.pending;
    if (!(allow ? zclip_authorize(&clip) : zclip_deny(&clip))) return;
    sddf_dprintf("z_core: portapapeles: el operador %s el pedido de %s\n", allow ? "autorizo" : "nego", clients[who].label);
    if (allow) {
        trace_note(SOT_MEV_Z_CLIP_ALLOWED, &clients[who], 0, 0xffff);
    }
    format_clipboard();
    repaint_bar();
}

/* ------------------------------------------------------------------ */
/* Teclado                                                             */
/* ------------------------------------------------------------------ */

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

static void shortcut(uint32_t key, uint32_t argument)
{
    wm_put((z_wm_event_t){ .type = Z_EV_SHORTCUT, .a = key, .b = argument });
}

/* Teclas de Z Server: con Super apretada nada llega a un cliente. */
static void on_super_key(uint16_t code)
{
    if (code == SOT_KEY_ESC) {
        /* Tecla de atención segura. Es de z-core: el operador queda al frente y con el foco
         * ahora, esté z-wm como esté. A z-wm se le avisa para que su estado lo refleje; hasta
         * que lo acuse, toda escena suya se corrige con esto mismo. */
        uint32_t seq = wm_put((z_wm_event_t){ .type = Z_EV_SHORTCUT, .a = Z_KEY_ATTENTION });
        wm.attention = seq ? seq : wm.attention;
        static scene_t next;
        next = scene;
        attention_on(&next);
        view_commit(&next);
    } else if (code == SOT_KEY_TAB) {
        shortcut(Z_KEY_NEXT, 0);
    } else if (code == SOT_KEY_SPACE) {
        shortcut(Z_KEY_OVERLAY, 0);
    } else if (code >= SOT_KEY_1 && code < SOT_KEY_1 + 4) {
        shortcut(mods & SOT_MOD_SHIFT ? Z_KEY_SEND : Z_KEY_WORKSPACE, (uint32_t)(code - SOT_KEY_1));
    } else if (code == SOT_KEY_L) {
        shortcut(Z_KEY_LAYOUT, 0);          /* Z Server v2: z-core no sabe qué es un mosaico; pasa la tecla */
    } else if (code == SOT_KEY_M) {
        shortcut(Z_KEY_MASTER, 0);
    } else if (code == SOT_KEY_T) {
        shortcut(Z_KEY_TILE, 0);
    } else if (code == SOT_KEY_LEFT || code == SOT_KEY_RIGHT || code == SOT_KEY_UP || code == SOT_KEY_DOWN) {
        uint32_t dir = code == SOT_KEY_LEFT ? Z_DIR_LEFT : code == SOT_KEY_RIGHT ? Z_DIR_RIGHT : code == SOT_KEY_UP ? Z_DIR_UP : Z_DIR_DOWN;
        if (mods & SOT_MOD_SHIFT) {
            shortcut(Z_KEY_RESIZE, dir);
        } else if (dir <= Z_DIR_RIGHT) {
            shortcut(Z_KEY_SPLIT, dir);
        }
    } else if (code == SOT_KEY_ENTER) {
        clipboard_answer(true);
    } else if (code == SOT_KEY_BACKSPACE) {
        clipboard_answer(false);
    } else if (code == SOT_KEY_F11 || code == SOT_KEY_F12) {
        /* GANCHO DE PRUEBA: hace fallar (F11) o colgarse (F12) a z-wm, de verdad. Solo lo
         * alcanza el teclado del operador; queda dicho por el serie. */
        sddf_dprintf("z_core: GANCHO DE PRUEBA: se le pide a z_wm que %s\n", code == SOT_KEY_F11 ? "falle" : "se cuelgue");
        wm_put((z_wm_event_t){ .type = Z_EV_TEST, .a = code == SOT_KEY_F11 ? Z_TEST_CRASH : Z_TEST_HANG });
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
    if (keyboard_focus >= 0) {              /* camino rápido: a la ventana con foco, sin z-wm */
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
        repaint_all();                          /* el color de los bordes depende del perfil */
    } else {
        repaint_bar();
    }
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

static void notify_everyone(void)
{
    for (int i = 0; i < NCLIENTS; i++) {
        if (clients[i].present && wls_take_notify(&clients[i].wl)) {
            microkit_notify(clients[i].ch);
        }
    }
    if (wm.dirty) {
        wm.dirty = false;
        microkit_notify(CH_WM);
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
    client_requests(c);
}

static void on_scanout_ready(void)
{
    fb = (gfx_surf_t){ (uint32_t *)fb_vaddr, gpu.w, gpu.h, gpu.w };
    sddf_dprintf("z_core: scanout %dx%d\n", gpu.w, gpu.h);
    scene.screen_w = gpu.w;
    scene.screen_h = gpu.h;
    if (wm.told_w != gpu.w || wm.told_h != gpu.h) {
        wm.resync = true;
        wm_resync();
    }
    refresh_mercury();
    configure_windows();
    repaint_all();
}

void init(void)
{
    if (trace_events_vaddr) {
        trace_log = (sot_mev_log_t *)trace_events_vaddr;
        sot_mev_init(trace_log, L_EVENTS_SIZE);
    }
    sot_ring_attach(&in, (void *)input_ring_vaddr, L_INPUT_RING);
    scene_init(&scene, L_SCREEN_W, L_SCREEN_H);
    zclip_init(&clip);
    format_mercury();
    for (int i = 0; i < NCLIENTS; i++) {
        client_t *c = &clients[i];
        if (!*c->ctrl_p || !*c->shm_p || !*c->surf_p || !*c->done_p) continue;      /* cliente ausente en este SDF */
        c->present = true;
        wls_init(&c->wl, (void *)*c->ctrl_p, L_WL_RING, SHM_SIZE, &wl_ops, c);
        z_client_done_t *done = (z_client_done_t *)*c->done_p;
        done->magic = Z_SURFACE_MAGIC;
        done->version = Z_SURFACE_VERSION;
    }
    sot_ring_init(&wm.events, (void *)wm_events_vaddr, Z_WM_RING);
    wm.resync = true;
    wm_resync();
    gpu_backend_init(&gpu);
    notify_everyone();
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
    } else if (ch == CH_WM) {
        if (wm.resync) {
            wm_resync();                        /* z-wm acaba de arrancar, o vació el anillo */
        }
        wm_scene_poll();
    } else if (ch == CH_OPERATOR) {
        /* `zwm restart` en sotsh, o el panel web a través de sotsh. Es una notificación: el operador no
         * le manda a z-core ni un byte. */
        wm_restart("a pedido del operador", SOT_MEV_Z_WM_RESTART);
    } else if (ch == CH_TICK) {
        wm_tick();
    } else {
        for (int i = 0; i < NCLIENTS; i++) {
            if (clients[i].present && clients[i].ch == ch) {
                pump_client(&clients[i]);
            }
        }
    }
    notify_everyone();
    gpu_backend_present(&gpu);
}
