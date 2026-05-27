/* sotOs · sotinit · Path D process · service launcher (scaffold).
 *
 * argv[0] = "sotOs-sotinit"
 * argv[1] = listen EP slot
 *
 * PR 1 of 11 · scaffold only.  Banner + idle yield · enough to verify the
 * root cascade can configure + spawn the ELF and that argv pickup of the
 * listen EP slot works end to end before PR 2 lands the unit parser.
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §3.
 */

#include <stdio.h>
#include <stdlib.h>
#include <sel4/sel4.h>

int main(int argc, char *argv[]) {
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    printf("[sotinit] alive · ep=%lu\n", (unsigned long)listen_ep);
    while (1) seL4_Yield();
    return 0;
}
