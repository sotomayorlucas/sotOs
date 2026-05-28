#ifndef LUCAS_SENTINEL_H
#define LUCAS_SENTINEL_H

#include <stdint.h>

struct lucas_state;
void sentinel_on_write(struct lucas_state *st, uint64_t fd, uint64_t bytes);

/* Spec B · shared sync-event forwarder + reply-tier applier.  Extern so the
 * cred/unlink/exec emitters (PR 3-5 · handlers_fs.c, src/orch/execve.c) can
 * forward their own kinds and apply the authoritative reply tier. */
int  sentinel_forward_sync(struct lucas_state *st, int kind, uint64_t magnitude);
void sentinel_apply_reply_tier(struct lucas_state *st, int target);

#endif
