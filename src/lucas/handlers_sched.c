/*
 * sotOs · LUCAS · scheduler-family handlers.
 *
 * L11-α-4 · close the third ENOSYS gap for CPython hello-world.
 *
 * Currently houses sched_getaffinity only · single-CPU model: the
 * client always sees exactly bit 0 set in its CPU mask (cpu_count() == 1).
 * Real multi-CPU affinity is deferred until LUCAS has SMP-aware scheduling
 * (post-L11).
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <lucas/syscalls.h>

#include <stdio.h>
#include <stdint.h>
#include <string.h>

extern int lucas_copy_to_client(lucas_state_t *st, uintptr_t client_vaddr,
                                 const void *src_buf, size_t size);

/* sched_getaffinity(pid, cpusetsize, mask):
 *   - write 0x01 (bit 0) into the first 8 bytes of mask
 *   - return the number of bytes written (one cpu_set_t word = 8)
 * Linux semantics: rax = number of bytes actually copied (must be a
 * multiple of sizeof(long); glibc/musl expect >= 8 on x86_64). */
int64_t lucas_sys_sched_getaffinity(lucas_state_t *st,
                                     uint64_t pid, uint64_t cpusetsize,
                                     uint64_t mask_vaddr,
                                     uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)pid; (void)_a3; (void)_a4; (void)_a5;

    if (cpusetsize < sizeof(uint64_t)) return -(int64_t)LX_EINVAL;
    if (mask_vaddr == 0)               return -(int64_t)LX_EFAULT;

    uint64_t one_cpu = 0x1ULL;  /* bit 0 = CPU 0 (the only CPU we model) */
    if (lucas_copy_to_client(st, mask_vaddr, &one_cpu, sizeof(one_cpu)) != 0)
        return -(int64_t)LX_EFAULT;

    printf("[lucas] sched_getaffinity(pid=%lu, size=%lu) → mask=0x01 (single CPU)\n",
           (unsigned long)pid, (unsigned long)cpusetsize);
    return (int64_t)sizeof(uint64_t);  /* 8 bytes written */
}
