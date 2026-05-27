/* sotOs · sotcron · wire protocol · ABI v1.
 *
 * sotcron is a Path D process spawned by root · sibling of sotinit / procd ·
 * cron-like scheduler for systemd-style .timer units.  PR 7 ships the ELF
 * scaffold + TSC calibration + idle polling loop; subsequent PRs wire the
 * OnCalendar / OnUnitActiveSec parsers and the SOTINIT_OP_ACTIVATE fire
 * dispatch.
 *
 * Operators talk to sotcron via the SOTCRON_OP_* wire protocol once PR 9
 * lands.  PR 7 only emits diagnostic banners on stdout.
 *
 * Spec: docs/superpowers/specs/2026-05-27-init-cron-scheduler-design.md §4.
 */
#ifndef SOTCRON_PROTO_H
#define SOTCRON_PROTO_H

#include <stdint.h>

typedef enum {
    SOTCRON_OP_LIST     = 0x01,
    SOTCRON_OP_FIRE_NOW = 0x02,
} sotcron_op_t;

typedef struct {
    uint32_t op;
    char     name[64];
} sotcron_request_t;

typedef struct {
    int32_t  result;
    uint32_t timer_count;
    uint64_t next_fire_tsc;
} sotcron_reply_t;

#endif
