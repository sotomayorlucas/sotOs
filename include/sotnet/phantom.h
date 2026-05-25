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
#endif
