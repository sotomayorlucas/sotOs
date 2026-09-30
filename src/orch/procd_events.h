#ifndef ORCH_PROCD_EVENTS_H
#define ORCH_PROCD_EVENTS_H

#include <stdbool.h>
#include <sotapi/sotapi.h>

/* Bind root-delegated notification and read-only SHM at bootstrap. Zero/NULL
 * retains notification-only fallback. Borrows the mapping for orch's lifetime;
 * does not map, unmap or alter the syscall readers' view. Rebinding invalidates
 * only the resolved ring, preserving the existing consumer cursor/counters. */
void orch_procd_events_bind(sot_cap_t notification, void *shm);

/* Non-blocking poll at the existing main-loop location. One notification
 * drains at most 16 records, journals each, mirrors its current process state
 * if WAL is ready, then attempts a best-effort exit notice to init_ep.
 * Does not guarantee delivery or reconstruct an event-time process snapshot.
 * See README.md for backlog, shared-memory and mirror limitations. */
void orch_procd_events_poll(sot_cap_t init_ep, bool wal_ready);

#endif
