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
#include "stack_setup.h"
#include "client_setup.h"
#include "fault_loop.h"

#include <lucas/vfs.h>
#include <sel4utils/vspace.h>
#include <vka/object.h>
#include <stdio.h>
#include <string.h>

/* Slot allocator supplied by the orchestrator (sotbox_table.c).
 * The lucas library is always statically linked into orch, so these
 * symbols resolve at link time from src/orch/sotbox_table.c. */
extern int  sotbox_alloc_slot(lucas_state_t *st);
extern void sotbox_free_slot(int slot);

int create_client_vspace(lucas_state_t *st) {
    /* Allocate VSpace root (PML4 on x86_64). */
    vka_object_t vspace_root_obj;
    int err = vka_alloc_vspace_root(st->vka, &vspace_root_obj);
    if (err) {
        printf("[lucas] vka_alloc_vspace_root failed (err=%d)\n", err);
        return err;
    }
    st->client_vspace = vspace_root_obj.cptr;

    /* Assign an ASID to the PML4 so the kernel marks it as valid.
     * seL4_X86_ASIDPool_Assign sets capPML4IsMapped=1 which is required
     * by isValidNativeRoot() before any page can be mapped into this vspace.
     * process.c skips this for x86_64 (it configures ASID via TCBSetSpace),
     * but we need it here because we map pages before creating a TCB. */
    seL4_CPtr asid_pool = simple_get_init_cap(st->simple,
                                              seL4_CapInitThreadASIDPool);
    seL4_Error asid_err = seL4_X86_ASIDPool_Assign(asid_pool, st->client_vspace);
    if (asid_err != seL4_NoError) {
        printf("[lucas] seL4_X86_ASIDPool_Assign failed (err=%d)\n", (int)asid_err);
        return (int)asid_err;
    }

    err = sel4utils_get_vspace(st->parent_vspace,
                               &st->client_vspace_abs,
                               &st->client_vspace_data,
                               st->vka,
                               st->client_vspace,
                               NULL, NULL);
    if (err) {
        printf("[lucas] sel4utils_get_vspace failed (err=%d)\n", err);
        return err;
    }

    printf("[lucas] client vspace ready (cptr=%lu)\n",
           (unsigned long)st->client_vspace);
    return 0;
}

int lucas_run_l1(simple_t *simple,
                 vka_t *vka,
                 vspace_t *parent_vspace,
                 const void *elf_bytes,
                 unsigned long elf_size,
                 const char *const argv[])
{
    lucas_state_t st;
    memset(&st, 0, sizeof(st));
    st.simple        = simple;
    st.vka           = vka;
    st.parent_vspace = parent_vspace;

    int slot = sotbox_alloc_slot(&st);
    if (slot < 0) {
        printf("[lucas] sotbox_alloc_slot failed · table full\n");
        return -1;
    }
    st.slot_index = slot;
    printf("[lucas] sotbox slot=%d allocated\n", slot);

    printf("[lucas] L1 starting · elf=%p size=%lu · environment borrowed from root\n",
           elf_bytes, elf_size);

    if (!lucas_elf_validate(elf_bytes, elf_size)) {
        printf("[lucas] ELF validation failed · aborting client\n");
        return -1;
    }
    st.entry_point = lucas_elf_entry(elf_bytes);

    if (create_client_vspace(&st) != 0) {
        printf("[lucas] client vspace setup failed · halting\n");
        return -1;
    }

    if (lucas_elf_load_into_client(&st, elf_bytes, elf_size) != 0) {
        printf("[lucas] segment mapping failed · halting\n");
        return -1;
    }
    printf("[lucas] all segments mapped · entry=0x%lx\n",
           (unsigned long)st.entry_point);

    static const char *envp[] = { "PATH=/bin:/usr/bin", "TERM=xterm", NULL };
    if (lucas_stack_setup(&st, argv, envp) != 0) {
        printf("[lucas] stack setup failed · halting\n");
        return -1;
    }

    if (lucas_client_setup(&st) != 0) {
        printf("[lucas] client TCB setup failed · halting\n");
        return -1;
    }

    /* Install default VFS mounts (T2-T4 backends). */
    vfs_install_defaults(&st);

    /* Pre-install stdin/stdout/stderr in the fd table.  Their is_std
     * flag short-circuits the read/write handlers to the stdio path
     * (write goes straight to seL4_DebugPutChar). */
    for (int i = 0; i < 3; ++i) {
        st.fds[i].kind   = LUCAS_FD_STDIO;
        st.fds[i].is_std = true;
        st.fds[i].mount  = NULL;
        st.fds[i].handle = NULL;
        st.fds[i].cursor = 0;
        st.fds[i].flags  = 0;
        st.fds[i].pipe   = NULL;
    }

    if (lucas_client_resume(&st) != 0) {
        printf("[lucas] client resume failed · halting\n");
        return -1;
    }

    lucas_fault_loop(&st);
    printf("[lucas] L1 demo complete · final state code=%d\n", st.exit_code);
    sotbox_free_slot(st.slot_index);
    printf("[lucas] sotbox slot=%d freed\n", st.slot_index);
    return st.exit_code;
}
