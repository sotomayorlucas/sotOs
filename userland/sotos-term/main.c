/* SPDX-License-Identifier: MIT
 * sotos-term · emulador de terminal Wayland del operador.
 *
 * No tiene ninguna autoridad sobre el sistema: sus únicos canales son el
 * compositor (ventana y teclas) y sotsh_orch (bytes de ida y vuelta). El
 * análisis de secuencias de escape vive acá, lejos de las capacidades de
 * control: una secuencia maliciosa en la salida puede, como mucho, ensuciar
 * esta ventana.
 */
#include <microkit.h>
#include <sddf/util/printf.h>
#include <sot/ring.h>
#include "layout.h"
#include "wlc.h"
#include "vt.h"
#include "keymap.h"

#define CH_COMPOSITOR 1
#define CH_SHELL 2

uintptr_t wl_ctrl_vaddr, wl_shm_vaddr, z_surf_vaddr, z_done_vaddr, pty_vaddr;

static wlc_t wl;
static vt_t vt;
static sot_duplex_t pty;   /* tx: teclas -> shell; rx: salida del shell */

static void redraw(void)
{
    if (!wl.configured) return;
    vt_render(&vt, &wl.surf, wl.focused);
    vt.dirty = false;
    wlc_commit(&wl);
}

static void pump_shell(void)
{
    char buf[512];
    uint32_t n;
    bool any = false;
    while ((n = sot_ring_read(&pty.rx, buf, sizeof buf)) > 0) { vt_feed(&vt, buf, (int)n); any = true; }
    if (any) microkit_notify(CH_SHELL);   /* hay lugar de nuevo en el anillo */
}

void init(void)
{
    sot_duplex_open(&pty, (void *)pty_vaddr, L_PTY_RING, 1);
    vt_init(&vt, 80, 24);
    wlc_init(&wl, (void *)wl_ctrl_vaddr, L_WL_RING, (void *)wl_shm_vaddr, 0x400000, CH_COMPOSITOR, "sotsh", "sotos-term");
    wlc_attach_z(&wl, (void *)z_surf_vaddr, (const void *)z_done_vaddr);
}

void notified(microkit_channel ch)
{
    if (ch == CH_COMPOSITOR) {
        unsigned e = wlc_dispatch(&wl);
        if (e & WLC_EV_CONFIGURED) {
            vt_resize(&vt, wl.surf.w / GFX_CW, wl.surf.h / GFX_CH);
            pump_shell();
        }
        if (e & WLC_EV_KEY) {
            wlc_key_t k;
            bool sent = false;
            while (wlc_next_key(&wl, &k)) {
                if (!k.state) continue;
                char b[8];
                int n = keymap_bytes(k.code, k.mods, b);
                if (n > 0 && sot_ring_write(&pty.tx, b, (uint32_t)n)) sent = true;
            }
            if (sent) microkit_notify(CH_SHELL);
        }
        if (e) vt.dirty = true;
    } else if (ch == CH_SHELL) {
        pump_shell();
    }
    if (vt.dirty) redraw();
}
