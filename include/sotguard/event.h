/*
 * sotOs · sotGuard · event bus header (G1 placeholder).
 *
 * This is a defensive STUB shipped with the policy-engine unit (G2).
 * The full event-bus implementation lands as sibling unit G1, which
 * supplies:
 *   - the canonical sotguard_event_t layout,
 *   - the SG_EV_* type constants,
 *   - the sotguard_emit() producer entry-point,
 *   - the sotguard_recent() consumer accessor.
 *
 * This file declares the minimum surface the policy engine needs to
 * compile standalone (snake_case POD struct + extern function decls).
 * When G1 merges its real header, the duplicate will be replaced
 * cleanly; until then the engine compiles + links into sotos-sotguard
 * as a static library without pulling any external symbol (consumers
 * of sotos-sotguard would link to nothing yet, since the unit is not
 * wired to any executable per spec).
 *
 * Layout convention: every field uses fixed-width types; 32-bit pid
 * matches the existing LUCAS pid convention (uint32_t in handlers_proc).
 * timestamp is monotonic nanoseconds since boot (caller-supplied).
 */
#ifndef SOTGUARD_EVENT_H
#define SOTGUARD_EVENT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SOTGUARD_EVENT_PATH_MAX 64

/* Event type tags.  G1 will widen this enum; the engine switches on
 * a subset (FS_READ / FS_WRITE / NET_CONNECT / HONEY_READ).  Any
 * unknown type is ignored by the policy engine. */
typedef enum {
    SG_EV_NONE        = 0,
    SG_EV_FS_READ     = 1,
    SG_EV_FS_WRITE    = 2,
    SG_EV_NET_CONNECT = 3,
    SG_EV_HONEY_READ  = 4,
    SG_EV_PROC_EXIT   = 5,
} sotguard_event_type_t;

/* Canonical event POD.  Producers fill this and call sotguard_emit().
 * Consumers (engine, audit) read the ring snapshot via sotguard_recent().
 *
 * `path` is best-effort: NUL-terminated copy of the relevant path (file
 * read/write) or destination (net connect, rendered as "addr:port" by
 * the producer).  Empty string when not applicable.
 *
 * `aux` is type-specific:
 *   - FS_READ/FS_WRITE: byte count.
 *   - NET_CONNECT:      1 = non-local (RFC1918/loopback bit cleared), 0 = local.
 *   - HONEY_READ:       honey-file id.
 */
typedef struct {
    uint32_t pid;
    uint32_t type;            /* sotguard_event_type_t */
    uint64_t timestamp;       /* monotonic ns since boot */
    uint64_t aux;
    char     path[SOTGUARD_EVENT_PATH_MAX];
} sotguard_event_t;

/* Producer entry-point (provided by G1's event_bus.c).  Declared here
 * so the engine can reference it without link errors.  G2 does not
 * call this directly; declared for completeness of the public surface. */
void sotguard_emit(const sotguard_event_t *ev);

/* Consumer accessor (provided by G1).  Returns up to `cap` recent
 * events into `out`, newest first; returns the number written.
 * G2 does not call this directly. */
size_t sotguard_recent(sotguard_event_t *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* SOTGUARD_EVENT_H */
