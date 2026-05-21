/*
 * sotOs root task · bootstrap utilities
 *
 * El root task recibe el bootinfo de seL4 y desde ahí establece:
 *   - allocator de caps (allocman)
 *   - allocator de virtual memory (vka)
 *   - abstracción simple del bootinfo (simple-default)
 *   - spawning de procesos hijos (sto server, test client)
 *
 * El objetivo de este header es exponer una API mínima para que main.c
 * orqueste el bring-up sin tocar las internals de las libs.
 */

#ifndef SOTOS_ROOT_BOOTSTRAP_H
#define SOTOS_ROOT_BOOTSTRAP_H

#include <sel4/sel4.h>
#include <vka/vka.h>
#include <simple/simple.h>
#include <allocman/allocman.h>
#include <sel4utils/process.h>
#include <vspace/vspace.h>

typedef struct sotos_env {
    simple_t              simple;
    vka_t                 vka;
    allocman_t           *allocman;
    seL4_BootInfo        *boot_info;
    vspace_t              vspace;
    sel4utils_alloc_data_t vspace_data;
} sotos_env_t;

/* Initialize the root task environment from bootinfo. */
int sotos_bootstrap(sotos_env_t *env);

/* Spawn a child process from an ELF embedded in the CPIO archive.
 *
 * Mints a fresh endpoint, badges it with `badge`, copies the badged cap
 * into the child's CSpace at slot SOTOS_CHILD_SESSION_SLOT (well-known),
 * and starts the process with a single string-formatted argv carrying
 * the slot index.
 *
 * Returns the unbadged endpoint cap in the root's CSpace on success, 0
 * on failure. The badged cap given to the child is derived from this. */
seL4_CPtr sotos_spawn_child(sotos_env_t *env, const char *elf_name,
                            const char *child_name, seL4_Word badge);

/* Well-known CSpace slot where children find their session endpoint cap.
 * Children read this from argv[1] (interpreted as decimal CPtr). */
#define SOTOS_CHILD_SESSION_SLOT 1

#endif /* SOTOS_ROOT_BOOTSTRAP_H */
