#pragma once

#include <stddef.h>

/* Borrow the shared staging region, mapping its 28 MiB lazily on first use.
 * Returns NULL on allocation failure or requests above that capacity. The
 * region is owned by the orchestrator for its lifetime; callers must not free
 * it. This is shared storage, not a reservation: another user can overwrite it.
 * Program resolution, execve, and the dynamic interpreter must consume their
 * bytes before reusing the region. No locking or per-session ownership. */
void *orch_spawn_stage(size_t bytes);
