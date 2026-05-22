/*
 * sotOs · LUCAS · memory handlers · brk, mmap.
 *
 * L1 scope: brk grows a contiguous heap region; mmap supports only
 * MAP_ANONYMOUS|MAP_PRIVATE (added in T18).
 *
 * obsd-γ: guard pages + ASLR jitter in lucas_sys_mmap (spec §12.7.3).
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>
#include <sotos/random.h>

#include <sel4utils/mapping.h>
#include <sel4utils/vspace.h>
#include <vspace/vspace.h>
#include <vka/object.h>
#include <stdio.h>

#define LUCAS_BRK_BASE  0x10000000UL    /* fixed location for heap */

int64_t lucas_sys_brk(lucas_state_t *st, uint64_t new_brk,
                       uint64_t _a1, uint64_t _a2, uint64_t _a3,
                       uint64_t _a4, uint64_t _a5) {
    (void)_a1; (void)_a2; (void)_a3; (void)_a4; (void)_a5;

    /* Initialize brk on first call. */
    if (st->brk_base == 0) {
        st->brk_base = LUCAS_BRK_BASE;
        st->brk_top  = LUCAS_BRK_BASE;
    }

    if (new_brk == 0) {
        /* Query · return current brk_top. */
        return (int64_t)st->brk_top;
    }
    if (new_brk < st->brk_base) {
        return (int64_t)st->brk_top;  /* Linux semantics: refuse, return current */
    }
    if (new_brk == st->brk_top) {
        return (int64_t)st->brk_top;
    }

    if (new_brk > st->brk_top) {
        /* Grow. Map pages from brk_top up to round(new_brk, page). */
        uintptr_t cur_top   = (st->brk_top + 4095) & ~4095UL;
        uintptr_t target_top = (new_brk + 4095) & ~4095UL;
        size_t bytes_needed = target_top - cur_top;

        if (bytes_needed > 0) {
            /* L2 fix: use vspace API (with reservation) so the mapping is
             * registered in vspace_t metadata, allowing copy_from/to_client
             * to find frame caps via vspace_get_cap. */
            size_t pages = bytes_needed / 4096;
            reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs,
                                                          (void *)cur_top,
                                                          bytes_needed,
                                                          seL4_ReadWrite, 1);
            if (res.res == NULL) {
                printf("[lucas] sys_brk: vspace_reserve_range_at failed\n");
                return (int64_t)st->brk_top;
            }
            int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                                 (void *)cur_top,
                                                 pages, 12, res);
            if (err) {
                printf("[lucas] sys_brk: vspace_new_pages_at_vaddr failed (err=%d)\n", err);
                vspace_free_reservation(&st->client_vspace_abs, res);
                return (int64_t)st->brk_top;
            }
        }
    } else {
        /* Shrink not supported in L1 (we leak pages until L2 munmap). */
    }

    st->brk_top = new_brk;
    return (int64_t)st->brk_top;
}

int64_t lucas_sys_mmap(lucas_state_t *st, uint64_t addr, uint64_t length,
                       uint64_t prot, uint64_t flags, uint64_t fd, uint64_t offset) {
    (void)offset;

    /* L1: only MAP_ANONYMOUS|MAP_PRIVATE. */
    if (!(flags & LX_MAP_ANONYMOUS)) {
        printf("[lucas] sys_mmap: non-anonymous (flags=0x%lx) not supported\n",
               (unsigned long)flags);
        return -(int64_t)LX_ENOSYS;
    }
    if (!(flags & LX_MAP_PRIVATE)) {
        return -(int64_t)LX_EINVAL;
    }
    if (fd != (uint64_t)-1 && !(flags & LX_MAP_ANONYMOUS)) {
        return -(int64_t)LX_EINVAL;
    }
    if (length == 0) return -(int64_t)LX_EINVAL;

    size_t pages = (length + 4095) / 4096;

    /* Pick vaddr. */
    uintptr_t chosen_vaddr;
    uint32_t  jitter_pages = 0;
    if ((flags & LX_MAP_FIXED) && addr != 0) {
        /* MAP_FIXED must honour the requested address verbatim;
         * guard-page logic does NOT apply to this branch. */
        chosen_vaddr = addr & ~4095UL;
    } else {
        if (st->mmap_high_water == 0) {
            st->mmap_high_water = LUCAS_MMAP_BASE;
        }
        /* obsd-γ (§12.7.3): jitter base by 0-15 pages before each
         * allocation so successive mmaps don't land on predictable
         * addresses (ASLR).  arc4random is seeded at orch BOOTSTRAP
         * (obsd-β). */
        jitter_pages = sotos_arc4random_uniform(16);
        chosen_vaddr = st->mmap_high_water + (uintptr_t)jitter_pages * 4096;

        /* Round the end of the mapped region up to a page boundary. */
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;

        /* obsd-γ: leave a 1-page guard gap so any overrun past `end`
         * hits an unmapped page and page-faults rather than silently
         * corrupting the next allocation. */
        st->mmap_high_water = end + 4096;
    }

    /* Rights from prot. */
    seL4_CapRights_t rights = seL4_ReadWrite;
    if (prot == LX_PROT_READ) rights = seL4_CanRead;

    /* L2 fix: use vspace_reserve_range_at + vspace_new_pages_at_vaddr
     * (rather than sel4utils_map_page_leaky) so the mapping is registered
     * in the vspace_t metadata · this is what vspace_get_cap relies on
     * for the companion to be able to read/write client buffers via
     * dup_and_map.  sel4utils_map_page_leaky was "leaky" in the sense
     * that it bypassed this bookkeeping. */
    reservation_t res = vspace_reserve_range_at(&st->client_vspace_abs,
                                                  (void *)chosen_vaddr,
                                                  pages * 4096,
                                                  rights, 1 /*cacheable*/);
    if (res.res == NULL) {
        printf("[lucas] sys_mmap: vspace_reserve_range_at failed at 0x%lx (pages=%zu)\n",
               (unsigned long)chosen_vaddr, pages);
        return -(int64_t)LX_ENOMEM;
    }
    int err = vspace_new_pages_at_vaddr(&st->client_vspace_abs,
                                         (void *)chosen_vaddr,
                                         pages, 12 /*page_bits*/, res);
    if (err) {
        printf("[lucas] sys_mmap: vspace_new_pages_at_vaddr failed (err=%d)\n", err);
        vspace_free_reservation(&st->client_vspace_abs, res);
        return -(int64_t)LX_ENOMEM;
    }

    /* obsd-γ: log every successful anonymous mmap for visibility.
     * guard@ is the first byte of the unmapped guard page past the
     * allocation's end.  Sentinel composition point: a VMFault on
     * the guard page is the signal sotFS-θ uses for the overrun-
     * detector rule (wired in L6-Phase-B, A3). */
    {
        uintptr_t end = (chosen_vaddr + length + 0xFFFUL) & ~0xFFFUL;
        printf("[mmap] pid=%d obsd-γ vaddr=0x%lx len=%lu guard@0x%lx (jitter=%u pages)\n",
               st->fake_pid,
               (unsigned long)chosen_vaddr,
               (unsigned long)length,
               (unsigned long)end,
               jitter_pages);
    }

    return (int64_t)chosen_vaddr;
}

/* === L2 munmap stub ===================================================== */

int64_t lucas_sys_munmap(lucas_state_t *st, uint64_t addr, uint64_t length,
                         uint64_t _a2, uint64_t _a3, uint64_t _a4, uint64_t _a5) {
    (void)st; (void)addr; (void)length; (void)_a2; (void)_a3; (void)_a4; (void)_a5;
    /* L2 leaks the pages (no munmap of frame caps · L3 work to track).
     * Return success so callers don't abort. */
    return 0;
}
