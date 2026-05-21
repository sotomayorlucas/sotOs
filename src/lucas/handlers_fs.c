/*
 * sotOs · LUCAS · fs handlers · lucas_sys_write, lucas_sys_read.
 *
 * L1 only handles fd in {1, 2} for write (stdout/stderr → serial)
 * and fd == 0 for read (always returns 0 / EOF). No real fd table yet.
 *
 * NOTE: sel4utils_copy_from_vspace does not exist in this version of
 * seL4_libs. We use the manual fallback (Option B):
 *   1. vspace_get_cap(&st->client_vspace_abs, page_vaddr) → frame cap
 *   2. sel4utils_dup_and_map(vka, parent_vspace, cap, seL4_PageBits) → local ptr
 *   3. memcpy the relevant bytes
 *   4. sel4utils_unmap_dup to release the temporary mapping
 *
 * This is done one 4 KiB page at a time, spanning the exact byte range
 * [buf_vaddr, buf_vaddr + count).
 */

#include "handlers.h"
#include "state.h"
#include <lucas/linux_abi.h>

#include <sel4utils/vspace.h>
#include <sel4utils/mapping.h>
#include <vspace/vspace.h>
#include <sel4/sel4.h>
#include <stdio.h>
#include <string.h>

/* Output one byte to the serial console. seL4 debug build provides
 * seL4_DebugPutChar. */
static void serial_putc(char c)
{
#ifdef CONFIG_PRINTING
    seL4_DebugPutChar(c);
#else
    (void)c;
#endif
}

int64_t lucas_sys_write(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                        uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)_a3; (void)_a4; (void)_a5;

    if (fd != 1 && fd != 2) {
        return -(int64_t)LX_EBADF;
    }
    if (count == 0) {
        return 0;
    }

    const size_t page_sz = (size_t)1 << seL4_PageBits; /* 4096 */
    size_t total_written = 0;

    while (total_written < (size_t)count) {
        uintptr_t cur_vaddr  = buf_vaddr + total_written;
        uintptr_t page_base  = cur_vaddr & ~(page_sz - 1);
        size_t    page_off   = cur_vaddr - page_base;
        size_t    remaining  = (size_t)count - total_written;
        size_t    this_chunk = remaining < (page_sz - page_off)
                               ? remaining : (page_sz - page_off);

        /* Step 1: look up the frame cap in the client's vspace. */
        seL4_CPtr frame_cap = vspace_get_cap(&st->client_vspace_abs,
                                              (void *)page_base);
        if (frame_cap == seL4_CapNull) {
            ZF_LOGE("[lucas] sys_write: vspace_get_cap failed for vaddr 0x%lx",
                    (unsigned long)page_base);
            return -(int64_t)LX_EFAULT;
        }

        /* Step 2: duplicate + map the frame into our (parent) vspace. */
        void *mapped = sel4utils_dup_and_map(st->vka, st->parent_vspace,
                                              frame_cap, seL4_PageBits);
        if (mapped == NULL) {
            ZF_LOGE("[lucas] sys_write: sel4utils_dup_and_map failed");
            return -(int64_t)LX_EFAULT;
        }

        /* Step 3: emit bytes to serial. */
        const char *src = (const char *)mapped + page_off;
        for (size_t i = 0; i < this_chunk; ++i) {
            serial_putc(src[i]);
        }

        /* Step 4: unmap (and free the duplicated cap). */
        sel4utils_unmap_dup(st->vka, st->parent_vspace, mapped, seL4_PageBits);

        total_written += this_chunk;
    }

    return (int64_t)total_written;
}

int64_t lucas_sys_read(lucas_state_t *st, uint64_t fd, uint64_t buf_vaddr,
                       uint64_t count, uint64_t _a3, uint64_t _a4, uint64_t _a5)
{
    (void)st; (void)buf_vaddr; (void)count;
    (void)_a3; (void)_a4; (void)_a5;

    if (fd != 0) {
        return -(int64_t)LX_EBADF;
    }
    /* L1: stdin is always EOF. */
    return 0;
}
