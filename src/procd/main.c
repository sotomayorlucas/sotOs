/* sotOs · procd · process server.
 *
 * Path D process spawned by root. Owns the authoritative composition
 * of every sotOs process (TCB+CSpace+VSpace+tier+functor) and acts as
 * the policy gate for tier/functor mutations from Sentinel.
 *
 * This is PR 1 of 15 · scaffold only. Banner + sleep. Subsequent PRs
 * add the proto, SHM, event ring, and migrate spawn/fork/execve from
 * orch into here.
 *
 * argv[0] = "sotOs-procd"
 * argv[1] = procd listen EP slot in procd's CSpace (clients seL4_Call here)
 *
 * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md
 */

#include <stdio.h>
#include <stdlib.h>
#include <sel4/sel4.h>

int main(int argc, char *argv[]) {
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;

    printf("[procd] alive · ep=%lu\n", (unsigned long)listen_ep);

    /* PR1: no dispatcher yet · go idle so root can verify procd booted. */
    while (1) {
        seL4_Yield();
    }
    return 0;
}
