/* SPDX-License-Identifier: MIT
 * z-wm · el PD de la política de ventanas de Z Server.
 *
 * Todo lo que decide está en wm.c. Este archivo lo une a z-core: lee eventos de
 * un anillo que escribe z-core, publica una escena en una página que escribe
 * solo este PD, y avisa. No tiene más memoria compartida ni más canal que esos
 * (tests/check_sdf.py): ni píxeles, ni teclas, ni la pantalla.
 *
 * Es hijo de z-core, que es quien lo reinicia si falla o deja de contestar.
 * init() puede correr más de una vez sobre la misma memoria: por eso deja todo
 * en su estado inicial sin contar con que los datos estén en cero.
 */
#include <microkit.h>
#include <string.h>
#include <sot/ring.h>
#include <sot/zwm.h>
#include "wm.h"

#define CH_CORE 1

/* setvar en el SDF */
uintptr_t events_vaddr, scene_vaddr;

static sot_ring_t events;
static wm_t wm;

/* GANCHO DE PRUEBA (Z_EV_TEST): una falta de verdad, y un cuelgue de verdad. */
static volatile uintptr_t nowhere = 8;      /* una dirección que este PD no tiene mapeada */

static void test_crash(void)
{
    *(volatile uint32_t *)nowhere = 1;
}

static void test_hang(void)
{
    for (;;) {
    }
}

static void pump(void)
{
    static z_scene_t scene;
    z_wm_event_t e;
    bool any = false;
    int n;
    while ((n = sot_ring_get_rec(&events, &e, sizeof e)) != 0) {
        if (n != (int)sizeof e) continue;           /* un registro que no es un evento */
        wm_action_t action = wm_event(&wm, &e);
        any = true;
        if (action == WM_TEST_CRASH) {
            test_crash();
        } else if (action == WM_TEST_HANG) {
            test_hang();
        }
    }
    if (!any || !wm.synced) return;
    wm_scene(&wm, &scene);
    wm_publish((z_scene_t *)scene_vaddr, &scene);
    microkit_notify(CH_CORE);
}

void init(void)
{
    wm_init(&wm);
    sot_ring_attach(&events, (void *)events_vaddr, Z_WM_RING);
    microkit_notify(CH_CORE);           /* "estoy": z-core contesta con el estado entero */
    pump();
}

void notified(microkit_channel ch)
{
    (void)ch;
    pump();
}
