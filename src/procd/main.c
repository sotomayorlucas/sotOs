/* sotOs · procd · process server.
 *
 * Path D process spawned by root. Owns the authoritative composition
 * of every sotOs process (TCB+CSpace+VSpace+tier+functor) and acts as
 * the policy gate for tier/functor mutations from Sentinel.
 *
 * argv[0] = "sotOs-procd"
 * argv[1] = procd listen EP slot in procd's CSpace
 * argv[2] = (optional) PR 4 · notification slot in procd's CSpace; if
 *           present, procd seL4_Signals on it after publishing each
 *           event so subscribers (orch first) can wake up + drain.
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
    seL4_CPtr ev_ntf    = (argc > 2) ? (seL4_CPtr)atol(argv[2]) : 0;

    printf("[procd] alive · ep=%lu ntf=%lu\n",
           (unsigned long)listen_ep, (unsigned long)ev_ntf);
    printf("[procd] abi v%u · sizeof(proc_t)=%zu thread_t=%zu req=%zu reply=%zu event=%zu\n",
           (unsigned)PROCD_ABI_VERSION,
           sizeof(proc_t), sizeof(thread_t),
           sizeof(procd_request_t), sizeof(procd_reply_t),
           sizeof(procd_event_t));

    /* PR 3 · bring up the SHM region + slot tables in our own address
     * space.  The region is a static .bss buffer for now; PR 4 keeps
     * it that way (NTF-only fallback per the plan).  PR 5 promotes it
     * to a frame-backed mapping shared RO with subscribers as part of
     * the OP_SPAWN migration. */
    void *shm = procd_shm_init();
    procd_shm_header_t *h = (procd_shm_header_t *)shm;
    printf("[procd] shm ready · base=%p magic=0x%lx abi=%u table_n=%u\n",
           shm, (unsigned long)h->magic, h->abi_version, h->table_n);

    /* PR 4 smoke marker: publish one event so subscribers can verify
     * the channel.  Today we only have the NTF half wired into orch
     * (NTF-only fallback); the actual ring drain on the orch side
     * lands in PR 5 once SHM is mapped cross-vspace. */
    procd_event_ring_t *ring = procd_shm_ring();
    if (ring) {
        procd_event_publish(ring, PROCD_EV_PROC_BORN, 0, 0xC0FFEE);
        printf("[procd] event channel marker published · kind=0x10 slot=0 extra=0xC0FFEE\n");
        if (ev_ntf) {
            seL4_Signal(ev_ntf);
            printf("[procd] signaled subscriber NTF · slot=%lu\n",
                   (unsigned long)ev_ntf);
        }
    } else {
        printf("[procd] event ring unavailable · marker not published\n");
    }

    while (1) seL4_Yield();
    return 0;
}
