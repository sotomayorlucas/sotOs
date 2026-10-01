/*
 * sotOs root task · bootstrap utilities
 *
 * El root task recibe el bootinfo de seL4 y desde ahí establece:
 *   - allocator de caps (allocman)
 *   - allocator de virtual memory (vka)
 *   - abstracción simple del bootinfo (simple-default)
 *   - spawning de procesos hijos (sto server, test client)
 */

#ifndef SOTOS_ROOT_BOOTSTRAP_H
#define SOTOS_ROOT_BOOTSTRAP_H

#include <sotapi/sotapi.h>
#include <vka/vka.h>
#include <simple/simple.h>
#include <allocman/allocman.h>
#include <sotutils/process.h>
#include <vspace/vspace.h>
#include <sot/mem.h>

#define SOTOS_SPAWN_MAX_PAGES 32768
#define SOTOS_SPAWN_SCRATCH_VA 0x700000010000ULL

typedef struct sotos_env {
    simple_t              simple;
    vka_t                 vka;
    allocman_t           *allocman;
    sot_BootInfo        *boot_info;
    vspace_t              vspace;
    sotutils_alloc_data_t vspace_data;
    sot_mem_t             native;   /* libsot's share of the CNode and the pool (see sotk_root.c) */
} sotos_env_t;

/* libsot process spawning (replaces process_config_* + sotutils_configure_process_custom / sotutils_spawn_process_v).  `out` is a bridge
 * for the sotutils_* mint/copy helpers; cs_bits is the child's CNode size (12 = the old default). */
int sotos_proc_configure(sotos_env_t *env, sotutils_process_t *out, const char *elf_name, unsigned cs_bits);
/* Split `pages` off root's libsot untyped into the child's CNode at slot dst_idx (orch's libsot share, orch/proto.h). */
int sotos_give_native_untyped(sotos_env_t *env, sotutils_process_t *proc, uint64_t dst_idx, uint64_t pages);
int sotos_proc_launch(sotos_env_t *env, sotutils_process_t *proc, int argc, char **argv, int resume);

/* Initialize the root task environment from bootinfo. */
int sotos_bootstrap(sotos_env_t *env);

/* Spawn a child process from an ELF embedded in the CPIO archive.
 *
 * If `ep` is 0, allocates a fresh endpoint and mints it into the child
 * with `badge`. Returns the root's CPtr to that new endpoint (the server
 * pattern: the spawned process owns the listening side).
 *
 * If `ep` is non-zero, mints a badged copy of the given endpoint into the
 * child (the client pattern: a peer connects to an existing server's EP).
 * Returns `ep` unchanged on success.
 *
 * In both modes:
 *   - The child finds the cap in its own CSpace at the slot index passed
 *     via argv[1] (decimal string).
 *   - The badge applied is `badge`; this is what the server's
 *     sot_Recv(&badge) surfaces — i.e. the kernel-enforced caller ID.
 *
 * Returns 0 on failure. */
sot_cap_t sotos_spawn_child(sotos_env_t *env, const char *elf_name,
                            const char *child_name,
                            sot_cap_t ep, sot_word_t badge);

/* Variant of sotos_spawn_child that bumps the child's CNode size so caps
 * can be delegated into it, and EXPOSES the process_t struct so the
 * caller can copy untypeds via sotutils_copy_cap_to_process. */
int sotos_spawn_orch(sotos_env_t *env, const char *elf_name,
                      const char *child_name,
                      sotutils_process_t *out_proc,
                      sot_cap_t *out_ep, sot_word_t badge);

#endif /* SOTOS_ROOT_BOOTSTRAP_H */
