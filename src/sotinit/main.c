/* sotOs · sotinit · Path D process · service launcher.
 *
 * argv[0] = "sotOs-sotinit"
 * argv[1] = listen EP slot
 *
 * PR 1 · scaffold (banner + idle yield · cascade smoke).
 * PR 2 · directory scan + INI parser + unit registry population.
 * PR 3+ · procd OP_SPAWN client + activation order + listen loop.
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §3.
 */

#include <stdio.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <sotinit/unit.h>

int main(int argc, char *argv[]) {
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    printf("[sotinit] alive · ep=%lu\n", (unsigned long)listen_ep);

    /* PR 2 · scan + parse the bundled demo unit fragments into the
     * registry.  Returns the count of loaded units · printed as part
     * of the "[sotinit] loaded N units" banner from inside scan(). */
    sotinit_scan_units("/etc/systemd/system");

    while (1) seL4_Yield();
    return 0;
}
