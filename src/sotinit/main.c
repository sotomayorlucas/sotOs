/* sotOs · sotinit · Path D process · service launcher.
 *
 * argv[0] = "sotOs-sotinit"
 * argv[1] = listen EP slot
 * argv[2] = procd listen EP slot (PR 3 · 0 if procd was not configured)
 *
 * PR 1 · scaffold (banner + idle yield · cascade smoke).
 * PR 2 · directory scan + INI parser + unit registry population.
 * PR 3 · procd OP_SPAWN client + per-service activation.
 * PR 4+ · After= topo sort + listen loop + restart policy.
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §3.
 */

#include <stdio.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <sotinit/unit.h>

/* PR 3 · launcher.c side · the procd listen EP captured from argv[2].
 * Defined here (not in launcher.c) so the launcher TU can be linked into
 * the future sotinit-unit test ELF without dragging the main entry point
 * along.  launcher.c declares it `extern`. */
seL4_CPtr g_procd_listen_ep = 0;

extern int sotinit_activate_service(unit_t *u);

int main(int argc, char *argv[]) {
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    g_procd_listen_ep   = (argc > 2) ? (seL4_CPtr)atol(argv[2]) : 0;
    printf("[sotinit] alive · ep=%lu procd_ep=%lu\n",
           (unsigned long)listen_ep, (unsigned long)g_procd_listen_ep);

    /* PR 2 · scan + parse the bundled demo unit fragments into the
     * registry.  Returns the count of loaded units · printed as part
     * of the "[sotinit] loaded N units" banner from inside scan(). */
    sotinit_scan_units("/etc/systemd/system");

    /* PR 4 · resolve activation order via Kahn's topological sort over
     * the After= dependency DAG.  On cycle, sotinit_topo_sort still
     * returns a full permutation (acyclic prefix + remaining units in
     * definition order) so we can always drive activation · degraded
     * but progresses (spec §4.5).  The "fell back · cycle" diagnostic
     * is printed once when rc < 0 so operators can investigate. */
    uint32_t order[SOTINIT_MAX_UNITS];
    uint32_t order_n = 0;
    int topo_rc = sotinit_topo_sort(order, &order_n);
    if (topo_rc < 0) {
        printf("[sotinit] activation order fell back · cycle\n");
    }

    /* PR 3 · activate every .service in state=LOADED via procd OP_SPAWN.
     * Targets stay in LOADED (no ExecStart to fire); timers wait for PR 7+.
     * Activation order now respects After= via the topo-sorted walk above. */
    uint32_t active = 0;
    for (uint32_t i = 0; i < order_n; i++) {
        unit_t *u = sotinit_unit_by_index(order[i]);
        if (!u) continue;
        if (u->kind == UNIT_KIND_SERVICE && u->state == UNIT_STATE_LOADED) {
            if (sotinit_activate_service(u) == 0) active++;
        }
    }
    printf("[sotinit] %u services activated\n", active);

    while (1) seL4_Yield();
    return 0;
}
