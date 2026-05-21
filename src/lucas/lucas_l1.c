/*
 * sotOs · LUCAS L1 entry implementation.
 *
 * Phase 1: receive host env + ELF bytes from root.
 * Phase 2: validate ELF, walk PT_LOAD segments (Task 6-7).
 * Phase 3: allocate client vspace, map segments, set up stack (Task 8-9).
 * Phase 4: allocate client TCB, fault EP, configure (Task 10).
 * Phase 5: enter fault loop until client exits (Tasks 11-21).
 */

#include "lucas_l1.h"
#include "state.h"
#include "elf_loader.h"

#include <stdio.h>
#include <string.h>

static bool log_pt_load(const lucas_elf64_phdr_t *ph,
                         const void *segment_data,
                         void *user) {
    (void)segment_data; (void)user;
    printf("[lucas]   PT_LOAD vaddr=0x%lx filesz=0x%lx memsz=0x%lx flags=%c%c%c\n",
           (unsigned long)ph->p_vaddr,
           (unsigned long)ph->p_filesz,
           (unsigned long)ph->p_memsz,
           (ph->p_flags & LUCAS_PF_R) ? 'R' : '-',
           (ph->p_flags & LUCAS_PF_W) ? 'W' : '-',
           (ph->p_flags & LUCAS_PF_X) ? 'X' : '-');
    return true;
}

int lucas_run_l1(simple_t *simple,
                 vka_t *vka,
                 vspace_t *parent_vspace,
                 const void *elf_bytes,
                 unsigned long elf_size)
{
    lucas_state_t st;
    memset(&st, 0, sizeof(st));
    st.simple        = simple;
    st.vka           = vka;
    st.parent_vspace = parent_vspace;

    printf("[lucas] L1 starting · elf=%p size=%lu · environment borrowed from root\n",
           elf_bytes, elf_size);

    if (!lucas_elf_validate(elf_bytes, elf_size)) {
        printf("[lucas] ELF validation failed · aborting client\n");
        return -1;
    }
    st.entry_point = lucas_elf_entry(elf_bytes);

    lucas_elf_walk_pt_load(elf_bytes, log_pt_load, NULL);

    /* TODO Tasks 7-21:
     *   - allocate client vspace (Task 8)
     *   - map PT_LOAD segments (Task 8)
     *   - set up stack (Task 9)
     *   - configure client TCB + fault EP (Task 10)
     *   - run fault loop (Tasks 11-19)
     */
    printf("[lucas] L1 stub returning · client loading deferred to Task 7+\n");
    return 0;
}
