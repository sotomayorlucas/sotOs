/* sotOs · procd · event ring kinds + publish/consume API.
 *
 * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md §5.3 / §8.3.
 */
#ifndef PROCD_EVENTS_H
#define PROCD_EVENTS_H

#include <stdint.h>

typedef enum {
    /* Lifecycle */
    PROCD_EV_PROC_BORN          = 0x10,
    PROCD_EV_PROC_EXITED        = 0x11,
    PROCD_EV_PROC_REAPED        = 0x12,
    PROCD_EV_THREAD_BORN        = 0x13,
    PROCD_EV_THREAD_EXITED      = 0x14,
    PROCD_EV_SIGCHLD            = 0x15,
    PROCD_EV_EXEC_OK            = 0x16,

    /* Tier / functor mutation */
    PROCD_EV_TIER_CHANGED       = 0x20,
    PROCD_EV_FUNCTOR_REBOUND    = 0x21,
    PROCD_EV_PHANTOM_FORK       = 0x22,
    PROCD_EV_DENIED_TIER3       = 0x23,

    /* Recoverable errors */
    PROCD_EV_TABLE_FULL         = 0x30,
    PROCD_EV_KMEM_EXHAUSTED     = 0x31,
    PROCD_EV_BADGE_REJECT       = 0x32,
    PROCD_EV_CLONE_FLAG_ENOSYS  = 0x33,
    PROCD_EV_EXEC_FAIL          = 0x34,

    /* System */
    PROCD_EV_RING_OVERFLOW      = 0x40,
    PROCD_EV_CONSUMER_LAG       = 0x41,
} procd_event_kind_t;

typedef struct {
    uint64_t seq;
    uint32_t kind;
    uint32_t slot;
    uint32_t extra32;
    uint32_t _pad;
} procd_event_t;

_Static_assert(sizeof(procd_event_t) == 24, "procd_event_t size must be 24");

#endif /* PROCD_EVENTS_H */
