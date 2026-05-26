/* sotOs · procd · SHM region initialization.
 *
 * PR 3: the 1 MiB region is a static .bss buffer.  Visible only to procd
 *       itself · sufficient for header dump + slot allocator unit tests.
 * PR 4: ring + ring accessor live alongside the slot tables in the same
 *       static buffer; orch only gets the notification half (NTF-only
 *       fallback, per the implementation plan).  Cross-vspace SHM
 *       mapping is deferred to PR 5 alongside the OP_SPAWN migration.
 *
 * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md §5.2 / §5.5.
 */
#include <stdint.h>
#include <procd/proc.h>
#include <procd/shm.h>
#include <procd/events.h>

static uint8_t g_shm_buf[PROCD_SHM_BYTES] __attribute__((aligned(4096)));

extern void procd_table_init(void *shm_base);

void *procd_shm_init(void) {
    procd_table_init(g_shm_buf);

    /* Initialize the event ring at hdr->evring_ofs (set by procd_table_init). */
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_shm_buf;
    procd_event_ring_t *ring =
        (procd_event_ring_t *)(g_shm_buf + hdr->evring_ofs);
    procd_event_ring_init(ring);

    return g_shm_buf;
}

procd_event_ring_t *procd_shm_ring(void) {
    procd_shm_header_t *hdr = (procd_shm_header_t *)g_shm_buf;
    if (hdr->magic != PROCD_SHM_MAGIC) return (procd_event_ring_t *)0;
    return (procd_event_ring_t *)(g_shm_buf + hdr->evring_ofs);
}
