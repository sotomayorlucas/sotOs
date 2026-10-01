/*
 * sotOs root task · bootstrap utilities
 *
 * The root task owns the memory pool and the kernel's authority; from there it builds the system: it carves capabilities for the
 * services it starts (sotos_ep_new, sotos_give), spawns them (sotos_proc_configure / sotos_proc_launch) and hands orch its share.
 * Everything runs on libsot (sot/mem.h, sot/spawn.h, sot/cspace.h).
 */

#ifndef SOTOS_ROOT_BOOTSTRAP_H
#define SOTOS_ROOT_BOOTSTRAP_H

#include <stdbool.h>
#include <stdint.h>
#include <sotapi/sotapi.h>
#include <sot/mem.h>
#include <sot/spawn.h>
#include <sot/cspace.h>

#define SOTOS_SPAWN_MAX_PAGES 32768
#define SOTOS_SPAWN_SCRATCH_VA 0x700000010000ULL

/* A block of memory (or the right to name device memory) root holds and delegates to orch. */
typedef struct {
    uint64_t slot;              /* in root's CNode */
    uint64_t paddr;
    uint8_t  bits;              /* log2 of its size in bytes */
    bool     device;
} root_ut_t;
#define ROOT_MAX_UT 32

typedef struct sotos_env {
    uint32_t  tsc_mhz;          /* the kernel's TSC calibration, 0 if absent */
    unsigned  nuts;
    root_ut_t uts[ROOT_MAX_UT]; /* what root hands out: RAM untypeds, then the right to name device memory */
    sot_mem_t native;           /* root's share of its CNode and of the memory pool */
} sotos_env_t;

/* A process root is building: configured, not yet launched. `np` is its libsot descriptor (its CNode, VSpace, TCB, next free slot). */
typedef struct sotos_proc {
    sot_proc_t *np;
    unsigned    cs_bits;        /* log2 of its CNode size */
} sotos_proc_t;

/* Initialize the root task environment. */
int sotos_bootstrap(sotos_env_t *env);

/* A new endpoint / notification in a fresh slot of root's CNode. 0, or -1. */
int sotos_ep_new(sotos_env_t *env, uint64_t *slot);
int sotos_ntf_new(sotos_env_t *env, uint64_t *slot);

/* A derived copy of `src` carrying `badge` (0 = unbadged), in a fresh slot of root's own CNode. 0, or -1. */
int sotos_cap_mint(sotos_env_t *env, uint64_t src, uint64_t badge, uint64_t *dst);

/* Give the child a capability of root's: its slot in the child's CNode, or 0. badge 0 = unbadged, SOT_KEEP_BADGE = the source's. */
sot_cap_t sotos_give(sotos_proc_t *proc, uint64_t src, uint64_t badge);

/* The child's CNode with room for `1 << cs_bits` slots; its image loaded from the CPIO archive. */
int sotos_proc_configure(sotos_env_t *env, sotos_proc_t *out, const char *elf_name, unsigned cs_bits);
/* Split `pages` off root's libsot untyped into the child's CNode at slot dst_idx (orch's libsot share, orch/proto.h). */
int sotos_give_native_untyped(sotos_env_t *env, sotos_proc_t *proc, uint64_t dst_idx, uint64_t pages);
int sotos_proc_launch(sotos_env_t *env, sotos_proc_t *proc, int argc, char **argv, int resume);

/* Spawn a child from an ELF embedded in the CPIO archive.
 *
 * If `ep` is 0, allocates a fresh endpoint and gives it to the child with `badge`. Returns root's slot of that endpoint (the server
 * pattern: the spawned process owns the listening side).
 * If `ep` is non-zero, gives the child a badged copy of it (the client pattern). Returns `ep` unchanged.
 * The child finds the capability at the slot passed in argv[1] (decimal). Returns 0 on failure. */
sot_cap_t sotos_spawn_child(sotos_env_t *env, const char *elf_name, const char *child_name, sot_cap_t ep, sot_word_t badge);

/* Spawn orch: a large CNode so delegated capabilities fit; `out_proc` is left configured and launched so the caller can keep
 * delegating into its CNode. */
int sotos_spawn_orch(sotos_env_t *env, const char *elf_name, const char *child_name, sotos_proc_t *out_proc, sot_cap_t *out_ep, sot_word_t badge);

#endif /* SOTOS_ROOT_BOOTSTRAP_H */
