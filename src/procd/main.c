/* sotOs · procd · process server.
 *
 * Path D process spawned by root. Owns the authoritative composition
 * of every sotOs process (TCB+CSpace+VSpace+tier+functor) and acts as
 * the policy gate for tier/functor mutations from Sentinel.
 *
 * argv[0] = "sotOs-procd"
 * argv[1] = procd listen EP slot in procd's CSpace
 *
 * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md
 */

#include <stdio.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <procd/proto.h>
#include <procd/proc.h>
#include <procd/shm.h>
#include <procd/events.h>
#include <procd/functor.h>

int main(int argc, char *argv[]) {
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;

    printf("[procd] alive · ep=%lu\n", (unsigned long)listen_ep);
    printf("[procd] abi v%u · sizeof(proc_t)=%zu thread_t=%zu req=%zu reply=%zu event=%zu\n",
           (unsigned)PROCD_ABI_VERSION,
           sizeof(proc_t), sizeof(thread_t),
           sizeof(procd_request_t), sizeof(procd_reply_t),
           sizeof(procd_event_t));

    while (1) seL4_Yield();
    return 0;
}
