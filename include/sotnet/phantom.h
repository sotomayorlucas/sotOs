#ifndef SOTNET_PHANTOM_H
#define SOTNET_PHANTOM_H
#include <stdint.h>
void phantom_record_redirect(uint32_t pid, uint32_t dst_ip_be,
                              uint16_t dst_port_be, uint32_t len);
uint32_t phantom_get_redirects(void);
uint32_t phantom_get_bytes(void);
/* STAR Tier-2 · PER-PID-PHANTOM-COUNTER · per-sotbox phantom redirect count.
 * pid is fake_pid (slot+1), valid range 1..ORCH_STATUS_MAX_ENTRIES.
 * Out-of-range pids (e.g. the synthetic pid=99 boot trigger) return 0. */
uint32_t phantom_get_redirects_pid(uint32_t pid);

/* PR 6 · WAL replay-applies for SOTNET_PHANTOM records.  Bumps the
 * total + per-pid counters without firing the synthetic boot trigger
 * or the orch-event IPC · pure counter restoration so a cold-boot
 * `sotinfo` reflects pre-reboot redirect counts.  src_slot is the
 * fake_pid stored in the WAL record (lucas writes procd_slot when
 * bound, else fake_pid). */
void phantom_replay_bump(uint32_t src_slot, uint32_t bytes);
#endif
