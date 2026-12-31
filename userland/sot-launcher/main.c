/* SPDX-License-Identifier: MIT
 * sot-launcher · lanzador de teclado para perfiles y sotBoxes.
 *
 * Es una interfaz, no una autoridad. No tiene canales de control hacia Mercury
 * ni hacia los slots: lo único que puede hacer es mandarle a sotsh_orch una
 * línea de comando (SOT_CTL_EXEC). sotsh la ejecuta con SUS capacidades y la
 * deja escrita en la terminal del operador, así que nada de lo que se hace
 * desde acá queda fuera de la vista.
 *
 * Super+Space lo muestra y lo oculta (lo decide el compositor, que solo le
 * concede el rol de overlay a clientes de operador). Flechas o el número de la
 * opción para elegir, Enter para ejecutar; o un clic sobre la opción.
 */
#include <microkit.h>
#include <string.h>
#include <sot/ring.h>
#include <sot/ctl.h>
#include <sot/input.h>
#include "layout.h"
#include "wlc.h"

#define CH_COMPOSITOR 1
#define CH_ORCH 2

/* setvar_vaddr en el SDF */
uintptr_t wl_ctrl_vaddr, wl_shm_vaddr, z_surf_vaddr, z_done_vaddr, ctl_vaddr;

typedef struct action {
    const char *label;
    const char *command;      /* línea de sotsh */
} action_t;

/* El perfil es de toda la frontera; la atenuación y el ciclo de vida son por
 * slot: el 0 es un proceso sobre LucAs (Modbus), el 1 una nanoVM de sotHyper y
 * el 2 otro proceso sobre LucAs (DNP3). Las filas del slot 2 van después de las
 * que ya había: las teclas 1 a 9 siguen eligiendo lo mismo. */
static const action_t actions[] = {
    { "Perfil HARDENING   (rechazar y cortar)",        "mercury profile hardening" },
    { "Perfil DECEPTION   (contestar con senuelo)",    "mercury profile deception" },
    { "Slots: estado de todos",                        "slots" },
    { "Slot 0 (LucAs): lectura y escritura",           "mercury attenuate slot0 rw" },
    { "Slot 0 (LucAs): solo lectura",                  "mercury attenuate slot0 ro" },
    { "Slot 1 (nanoVM): lectura y escritura",          "mercury attenuate slot1 rw" },
    { "Slot 1 (nanoVM): solo lectura",                 "mercury attenuate slot1 ro" },
    { "Slot 0 (LucAs): reiniciar",                     "slot 0 start" },
    { "Slot 1 (nanoVM): reiniciar",                    "slot 1 start" },
    { "Slot 0 (LucAs): detener",                       "slot 0 stop" },
    { "Slot 1 (nanoVM): detener",                      "slot 1 stop" },
    { "Slot 2 (LucAs, DNP3): lectura y control",       "mercury attenuate slot2 rw" },
    { "Slot 2 (LucAs, DNP3): solo lectura",            "mercury attenuate slot2 ro" },
    { "Slot 2 (LucAs, DNP3): reiniciar",               "slot 2 start" },
    { "Shadow Twin: estado (audita los slots 0 y 2)",  "shadow status" },
};
#define NACTIONS ((int)(sizeof actions / sizeof actions[0]))
#define NSHORTCUTS 9            /* las teclas 1..9 eligen las primeras; el resto, con flechas o clic */

static wlc_t window;
static sot_duplex_t orch;
static int selected;
static const char *last_sent;
static uint32_t seq;

static void run_selected(void)
{
    const char *cmd = actions[selected].command;
    uint8_t rec[sizeof(sot_ctl_req_t) + 64];
    sot_ctl_req_t q = { .op = SOT_CTL_EXEC, .seq = ++seq };
    uint32_t len = (uint32_t)strlen(cmd);
    memcpy(rec, &q, sizeof q);
    memcpy(rec + sizeof q, cmd, len);
    if (sot_ring_put_rec(&orch.tx, rec, (uint32_t)sizeof q + len)) {
        last_sent = cmd;
        microkit_notify(CH_ORCH);
    }
}

#define ROW_TOP 32
#define ROW_STEP 18

static void draw(void)
{
    if (!window.configured) return;
    gfx_surf_t *s = &window.surf;
    gfx_fill(s, 0, 0, s->w, s->h, 0x00141C24u);
    gfx_text(s, 12, 8, "sot-launcher", 0x00FFFFFFu, GFX_TRANSPARENT);
    gfx_text(s, 124, 8, "flechas, numero o clic; Enter ejecuta", 0x00707880u, GFX_TRANSPARENT);
    for (int i = 0; i < NACTIONS; i++) {
        int y = ROW_TOP + i * ROW_STEP;
        bool sel = i == selected;
        if (sel) {
            gfx_fill(s, 8, y - 1, s->w - 16, ROW_STEP, 0x0022A090u);
        }
        if (i < NSHORTCUTS) {
            gfx_char(s, 14, y, (unsigned char)('1' + i), sel ? 0x00FFFFFFu : 0x0022A090u, GFX_TRANSPARENT);
        }
        gfx_text(s, 34, y, actions[i].label, sel ? 0x00FFFFFFu : 0x00D0D0D0u, GFX_TRANSPARENT);
    }
    int y = ROW_TOP + NACTIONS * ROW_STEP + 4;
    if (last_sent) {
        int x = gfx_text(s, 12, y, "enviado a sotsh: ", 0x00707880u, GFX_TRANSPARENT);
        gfx_text(s, x, y, last_sent, 0x00D0A030u, GFX_TRANSPARENT);
    }
    gfx_text(s, 12, s->h - 22, "Super+Space cierra. La salida queda en la terminal.", 0x00707880u, GFX_TRANSPARENT);
    wlc_commit(&window);
}

static bool on_key(uint32_t code)
{
    if (code == SOT_KEY_UP) {
        selected = (selected + NACTIONS - 1) % NACTIONS;
    } else if (code == SOT_KEY_DOWN || code == SOT_KEY_TAB) {
        selected = (selected + 1) % NACTIONS;
    } else if (code == SOT_KEY_ENTER) {
        run_selected();
    } else if (code >= 2 && code < 2 + (uint32_t)NSHORTCUTS) {   /* teclas 1..9 de evdev */
        selected = (int)code - 2;
        run_selected();
    } else {
        return false;
    }
    return true;
}

/* Un clic sobre una fila la elige y la ejecuta. */
static bool on_click(const wlc_click_t *click)
{
    int row = (click->y - (ROW_TOP - 1)) / ROW_STEP;
    if (!click->pressed || click->button != SOT_BTN_LEFT) return false;
    if (click->y < ROW_TOP - 1 || row >= NACTIONS) return false;
    selected = row;
    run_selected();
    return true;
}

void init(void)
{
    sot_duplex_open(&orch, (void *)ctl_vaddr, L_CTL_RING, 0);
    wlc_init(&window, (void *)wl_ctrl_vaddr, L_WL_RING, (void *)wl_shm_vaddr, 0x400000, CH_COMPOSITOR,
             "lanzador", "sot-launcher");
    wlc_attach_z(&window, (void *)z_surf_vaddr, (const void *)z_done_vaddr);
}

void notified(microkit_channel ch)
{
    if (ch != CH_COMPOSITOR) return;
    unsigned events = wlc_dispatch(&window);
    bool redraw = (events & WLC_EV_CONFIGURED) != 0;
    wlc_key_t key;
    while (wlc_next_key(&window, &key)) {
        if (key.state && on_key(key.code)) {
            redraw = true;
        }
    }
    wlc_click_t click;
    while (wlc_next_click(&window, &click)) {
        if (on_click(&click)) {
            redraw = true;
        }
    }
    if (redraw) {
        draw();
    }
}
