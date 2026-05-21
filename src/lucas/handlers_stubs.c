/*
 * Temporary ENOSYS-returning stubs for all 10 L1 handlers.
 * Each real implementation lands in a later task and removes the
 * stub here.
 *
 * Names prefixed with lucas_ to avoid conflicts with libc stubs.
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#define STUB(name) \
    int64_t lucas_##name(lucas_state_t *st, uint64_t a0, uint64_t a1, uint64_t a2, \
                         uint64_t a3, uint64_t a4, uint64_t a5) { \
        (void)st;(void)a0;(void)a1;(void)a2;(void)a3;(void)a4;(void)a5; \
        return -(int64_t)LX_ENOSYS; \
    }

STUB(sys_write)
STUB(sys_read)
STUB(sys_exit)
STUB(sys_exit_group)
STUB(sys_brk)
STUB(sys_mmap)
STUB(sys_arch_prctl)
STUB(sys_uname)
STUB(sys_getpid)
STUB(sys_sched_yield)
