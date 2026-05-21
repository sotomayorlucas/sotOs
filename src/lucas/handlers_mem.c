/*
 * sotOs · LUCAS · memory handlers · brk, mmap.
 *
 * L1 scope: brk grows a contiguous heap region; mmap supports only
 * MAP_ANONYMOUS|MAP_PRIVATE (added in T18).
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#include <sel4utils/mapping.h>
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
            /* Allocate and map pages using sel4utils_map_page_leaky (proven pattern
             * from client_setup.c). This is leaky (doesn't track objects) but sufficient
             * for L1 where brk only grows. */
            size_t pages = bytes_needed / 4096;
            for (size_t i = 0; i < pages; i++) {
                uintptr_t page_vaddr = cur_top + (i * 4096);
                vka_object_t frame_obj;
                int err = vka_alloc_frame(st->vka, 12, &frame_obj);
                if (err) {
                    printf("[lucas] sys_brk: frame alloc failed (err=%d, page %zu/%zu)\n",
                           err, i, pages);
                    return (int64_t)st->brk_top;
                }

                err = sel4utils_map_page_leaky(st->vka, st->client_vspace,
                                               frame_obj.cptr,
                                               (void *)page_vaddr,
                                               seL4_ReadWrite, 1);
                if (err) {
                    printf("[lucas] sys_brk: map page failed (err=%d, page %zu/%zu, vaddr=0x%lx)\n",
                           err, i, pages, (unsigned long)page_vaddr);
                    return (int64_t)st->brk_top;
                }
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
    if ((flags & LX_MAP_FIXED) && addr != 0) {
        chosen_vaddr = addr & ~4095UL;
    } else {
        if (st->mmap_high_water == 0) {
            st->mmap_high_water = LUCAS_MMAP_BASE;
        }
        chosen_vaddr = st->mmap_high_water;
        st->mmap_high_water += pages * 4096;
    }

    /* Rights from prot. */
    seL4_CapRights_t rights = seL4_ReadWrite;
    if (prot == LX_PROT_READ) rights = seL4_CanRead;

    /* Allocate + map each page. Use the SAME helper signature that
     * lucas_sys_brk uses in this same file. */
    for (size_t i = 0; i < pages; ++i) {
        uintptr_t this_vaddr = chosen_vaddr + i * 4096;
        vka_object_t frame;
        int err = vka_alloc_frame(st->vka, 12, &frame);
        if (err) {
            printf("[lucas] sys_mmap: vka_alloc_frame failed (err=%d) at page %zu\n",
                   err, i);
            return -(int64_t)LX_ENOMEM;
        }
        /* Use the exact signature of sel4utils_map_page_leaky that
         * lucas_sys_brk uses · copy/paste the brk pattern. */
        err = sel4utils_map_page_leaky(st->vka,
                                        st->client_vspace,
                                        frame.cptr,
                                        (void *)this_vaddr,
                                        rights, 1);
        if (err) {
            printf("[lucas] sys_mmap: map_page failed (err=%d) at vaddr 0x%lx\n",
                   err, (unsigned long)this_vaddr);
            return -(int64_t)LX_ENOMEM;
        }
    }

    return (int64_t)chosen_vaddr;
}
