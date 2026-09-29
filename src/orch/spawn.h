#pragma once

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

struct lucas_state;

/* Spawn copies image segments and argv/env strings before returning. A
 * successful spawn owns resources until normal reap; no launcher may destroy
 * them a second time. Environment/heavy setters apply to the next spawn. */
int sotbox_spawn_into(struct lucas_state *state,
    const void *elf,
    unsigned long size,
    const char *const argv[],
    int tier,
    uint64_t pledge,
    bool trusted);
void sotbox_spawn_set_envp_next(const char *const envp[]);
void sotbox_request_heavy_next(void);
void sotbox_require_heavy_next(void);
void sotbox_arena_trace(int on);

/* Borrow the shared staging region, mapping its 28 MiB lazily on first use.
 * Returns NULL on allocation failure or requests above that capacity. The
 * region is owned by the orchestrator for its lifetime; callers must not free
 * it. This is shared storage, not a reservation: another user can overwrite it.
 * Program resolution, execve, and the dynamic interpreter must consume their
 * bytes before reusing the region. No locking or per-session ownership. */
void *orch_spawn_stage(size_t bytes);
