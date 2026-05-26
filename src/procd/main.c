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

extern void *procd_shm_init(void);

int main(int argc, char *argv[]) {
    seL4_CPtr listen_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;

    printf("[procd] alive · ep=%lu\n", (unsigned long)listen_ep);
    printf("[procd] abi v%u · sizeof(proc_t)=%zu thread_t=%zu req=%zu reply=%zu event=%zu\n",
           (unsigned)PROCD_ABI_VERSION,
           sizeof(proc_t), sizeof(thread_t),
           sizeof(procd_request_t), sizeof(procd_reply_t),
           sizeof(procd_event_t));

    /* PR 3 · bring up the SHM region + slot tables in our own address
     * space.  The region is a static .bss buffer for now; PR 4 promotes
     * it to a frame-backed mapping shared RO with subscribers. */
    void *shm = procd_shm_init();
    procd_shm_header_t *h = (procd_shm_header_t *)shm;
    printf("[procd] shm ready · base=%p magic=0x%lx abi=%u table_n=%u\n",
           shm, (unsigned long)h->magic, h->abi_version, h->table_n);

    while (1) seL4_Yield();
    return 0;
}
