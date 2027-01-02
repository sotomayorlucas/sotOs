/* SPDX-License-Identifier: MIT
 * mercury-ui · monitor en vivo de la frontera.
 *
 * Solo mira. Sus únicas regiones compartidas con Mercury están mapeadas en
 * solo lectura (página de estado y las dos bitácoras de eventos), y sus
 * canales hacia mercury_gate y mercury_shadow solo sirven para que le avisen
 * que hay algo nuevo. No puede cambiar un perfil ni pedir nada: eso es de
 * sotsh. Si este PD se compromete, lo que se pierde es una pantalla.
 */
#include <microkit.h>
#include <string.h>
#include <sot/ctl.h>
#include <sot/mercury_status.h>
#include <sot/mercury_events.h>
#include "layout.h"
#include "wlc.h"

#define CH_COMPOSITOR 1
#define CH_GATE 2
#define CH_SHADOW 3

/* setvar_vaddr en el SDF */
uintptr_t wl_ctrl_vaddr, wl_shm_vaddr, z_surf_vaddr, z_done_vaddr, status_vaddr, gate_events_vaddr, shadow_events_vaddr;

#define COL_BG      0x000C1016u
#define COL_TEXT    0x00D8D8D8u
#define COL_DIM     0x00707880u
#define COL_OK      0x0048B860u
#define COL_REJECT  0x00E0A030u
#define COL_ALERT   0x00FF5050u
#define COL_DECOY   0x00B060C8u

#define SUMMARY_H 66            /* alto del resumen: tres renglones de contadores */

/* ------------------------------------------------------------------ */
/* Historial de líneas (lo último que pasó, ya formateado)             */
/* ------------------------------------------------------------------ */

#define HISTORY 64
#define LINE_MAX 100

typedef struct line {
    uint32_t color;
    char text[LINE_MAX];
} line_t;

static line_t history[HISTORY];
static uint32_t history_count;

static wlc_t window;
static uint64_t gate_cursor, shadow_cursor;
static uint32_t gate_cap, shadow_cap;
static bool dirty;

static uint32_t event_color(uint8_t kind)
{
    if (kind >= SOT_MEV_SHADOW_I) return COL_ALERT;
    switch (kind) {
    case SOT_MEV_ACCEPT:
    case SOT_MEV_EGRESS_OK:
        return COL_OK;
    case SOT_MEV_REJECT:
    case SOT_MEV_FRAMING:
    case SOT_MEV_ATTENUATED:
    case SOT_MEV_EGRESS_REJECT:
        return COL_REJECT;
    case SOT_MEV_DECOY:
    case SOT_MEV_DECOY_READ:
    case SOT_MEV_DECOY_WRITE:
        return COL_DECOY;
    default:
        return COL_DIM;
    }
}

static void history_add(const char *source, const sot_mev_t *e)
{
    line_t *l = &history[history_count++ % HISTORY];
    l->color = event_color(e->kind);
    int n = 0;
    while (source[n]) {
        l->text[n] = source[n];
        n++;
    }
    sot_mev_fmt(e, l->text + n, LINE_MAX - n);
    dirty = true;
}

/* Copia a `history` todo lo que apareció en una bitácora desde la última vez. */
static void drain(uintptr_t log_vaddr, uint32_t cap, uint64_t *cursor, const char *source)
{
    if (!log_vaddr) return;
    const sot_mev_log_t *log = (const sot_mev_log_t *)log_vaddr;
    sot_mev_t e;
    while (sot_mev_next(log, cap, cursor, &e)) {
        history_add(source, &e);
    }
}

/* ------------------------------------------------------------------ */
/* Dibujo                                                              */
/* ------------------------------------------------------------------ */

static int put_number(gfx_surf_t *s, int x, int y, const char *label, uint64_t v, uint32_t color)
{
    char digits[24];
    int n = 0;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    x = gfx_text(s, x, y, label, COL_DIM, GFX_TRANSPARENT);
    while (n) {
        gfx_char(s, x, y, (unsigned char)digits[--n], color, GFX_TRANSPARENT);
        x += GFX_CW;
    }
    return x + 2 * GFX_CW;
}

/* Con las mismas palabras que usa `mercury attenuate` en sotsh, y nada más: así entran las de
 * los seis slots en un renglón, estén como estén (hasta v1.2 se aclaraba "solo lectura" y "nada
 * pasa", y con seis slots ya no cabía). */
static const char *attenuation_name(uint32_t mask)
{
    switch (mask) {
    case SOT_ATT_READ | SOT_ATT_WRITE: return "rw";
    case SOT_ATT_READ:                 return "ro";
    case SOT_ATT_WRITE:                return "wo";
    default:                           return "none";
    }
}

static void draw_summary(gfx_surf_t *s)
{
    sot_merc_status_t st;
    if (!sot_merc_status_read((const sot_merc_status_t *)status_vaddr, &st)) {
        gfx_text(s, 8, 6, "Mercury: sin estado todavia", COL_DIM, GFX_TRANSPARENT);
        return;
    }
    bool deception = st.profile == SOT_PROFILE_DECEPTION;
    int x = gfx_text(s, 8, 6, "perfil ", COL_DIM, GFX_TRANSPARENT);
    x = gfx_text(s, x, 6, deception ? "DECEPTION" : "HARDENING", deception ? COL_DECOY : COL_REJECT, GFX_TRANSPARENT);
    x = gfx_text(s, x, 6, "   atenuacion slot", COL_DIM, GFX_TRANSPARENT);
    /* Una por slot. El número de slots viene de otro PD: se acota al de la página. */
    uint32_t nslots = st.nslots < SOT_MERC_STATUS_SLOTS_MAX ? st.nslots : SOT_MERC_STATUS_SLOTS_MAX;
    for (uint32_t i = 0; i < nslots; i++) {
        char label[] = "  0 ";             /* corto: los seis slots entran en el renglon */
        label[2] = (char)('0' + i);
        if (sot_merc_slot_attenuation(&st, i) == SOT_MERC_SLOT_ABSENT) continue;
        x = gfx_text(s, x, 6, label, COL_DIM, GFX_TRANSPARENT);
        x = gfx_text(s, x, 6, attenuation_name(sot_merc_slot_attenuation(&st, i)), COL_TEXT, GFX_TRANSPARENT);
    }

    x = 8;
    x = put_number(s, x, 26, "aceptados ", st.accepted, COL_OK);
    x = put_number(s, x, 26, "rechazados ", st.rejected, COL_REJECT);
    x = put_number(s, x, 26, "atenuados ", st.attenuated, COL_REJECT);
    x = put_number(s, x, 26, "senuelos ", st.decoyed, COL_DECOY);
    put_number(s, x, 26, "shadow ", st.shadow_alerts, st.shadow_alerts ? COL_ALERT : COL_DIM);

    /* Los señuelos de deception, por clase y por slot. */
    x = 8;
    x = put_number(s, x, 46, "senuelos: excep. ", st.decoy_exceptions, COL_DECOY);
    x = put_number(s, x, 46, "lect. ", st.decoy_reads, COL_DECOY);
    x = put_number(s, x, 46, "escr. ", st.decoy_writes, COL_DECOY);
    x = gfx_text(s, x, 46, "slot ", COL_DIM, GFX_TRANSPARENT);
    for (uint32_t i = 0; i < nslots; i++) {
        char label[] = "0: ";
        label[0] = (char)('0' + i);
        if (sot_merc_slot_attenuation(&st, i) == SOT_MERC_SLOT_ABSENT) continue;
        x = put_number(s, x, 46, label, sot_merc_slot_decoyed(&st, i), COL_TEXT);
    }
}

static void draw(void)
{
    if (!window.configured) return;
    gfx_surf_t *s = &window.surf;
    gfx_fill(s, 0, 0, s->w, s->h, COL_BG);
    draw_summary(s);
    gfx_fill(s, 0, SUMMARY_H, s->w, 1, COL_DIM);

    int rows = (s->h - SUMMARY_H - 6) / GFX_CH;
    int cols = (s->w - 16) / GFX_CW;
    uint32_t shown = history_count < (uint32_t)rows ? history_count : (uint32_t)rows;
    for (uint32_t i = 0; i < shown; i++) {
        const line_t *l = &history[(history_count - shown + i) % HISTORY];
        gfx_textn(s, 8, SUMMARY_H + 6 + (int)i * GFX_CH, l->text, cols, l->color, GFX_TRANSPARENT);
    }
    if (history_count == 0) {
        gfx_text(s, 8, SUMMARY_H + 6, "(esperando trafico en la frontera)", COL_DIM, GFX_TRANSPARENT);
    }
    dirty = false;
    wlc_commit(&window);
}

/* ------------------------------------------------------------------ */
/* Puntos de entrada de Microkit                                       */
/* ------------------------------------------------------------------ */

void init(void)
{
    gate_cap = (uint32_t)((L_EVENTS_SIZE - sizeof(sot_mev_log_t)) / sizeof(sot_mev_t));
    shadow_cap = gate_cap;
    wlc_init(&window, (void *)wl_ctrl_vaddr, L_WL_RING, (void *)wl_shm_vaddr, 0x400000, CH_COMPOSITOR,
             "frontera en vivo", "mercury-ui");
    wlc_attach_z(&window, (void *)z_surf_vaddr, (const void *)z_done_vaddr);
}

void notified(microkit_channel ch)
{
    if (ch == CH_COMPOSITOR) {
        unsigned events = wlc_dispatch(&window);
        if (events & WLC_EV_CONFIGURED) dirty = true;
        wlc_key_t key;
        while (wlc_next_key(&window, &key)) {
            /* sin interacción: es un monitor */
        }
    }
    drain(gate_events_vaddr, gate_cap, &gate_cursor, "gate   ");
    drain(shadow_events_vaddr, shadow_cap, &shadow_cursor, "shadow ");
    if (ch == CH_GATE || ch == CH_SHADOW) dirty = true;      /* los contadores cambiaron */
    if (dirty) draw();
}
