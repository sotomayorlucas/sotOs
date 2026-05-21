/*
 * sotOs · LUCAS L1 · ELF segment mapping into client vspace.
 *
 * Uses sel4utils_elf_load (seL4_libs libsel4utils) which handles page
 * reservation, frame allocation, and data copy via the loader vspace.
 *
 * API divergence from plan: plan referenced sel4utils_copy_data_to_vspace
 * and vspace_new_pages_at_vaddr(vspace, vaddr, n, bits, rights) – neither
 * exists with those signatures.  Replaced with sel4utils_elf_load which is
 * the canonical high-level loader and already handles BSS zeroing.
 */

#include "elf_loader.h"
#include "state.h"

#include <sel4utils/elf.h>
#include <sel4utils/vspace.h>
#include <vspace/vspace.h>
#include <elf/elf.h>
#include <stdio.h>

int lucas_elf_load_into_client(struct lucas_state *st, const void *elf_bytes,
                                size_t elf_size)
{
    elf_t elf;
    int err = elf_newFile(elf_bytes, elf_size, &elf);
    if (err) {
        printf("[lucas]   elf_newFile failed (err=%d)\n", err);
        return err;
    }

    int num_regions = sel4utils_elf_num_regions(&elf);
    printf("[lucas]   sel4utils_elf_load: %d PT_LOAD region(s)\n", num_regions);

    void *entry = sel4utils_elf_load(&st->client_vspace_abs,
                                      st->parent_vspace,
                                      st->vka,
                                      st->vka,
                                      &elf);
    if (entry == NULL) {
        printf("[lucas]   sel4utils_elf_load failed\n");
        return -1;
    }

    printf("[lucas]   sel4utils_elf_load ok · entry=%p\n", entry);
    return 0;
}
