#include "bootstrap.h"

#include <sel4platsupport/bootinfo.h>
#include <simple-default/simple-default.h>
#include <allocman/bootstrap.h>
#include <allocman/vka.h>
#include <vka/capops.h>
#include <sel4utils/vspace.h>
#include <sel4utils/process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ALLOCATOR_STATIC_POOL_SIZE (1 << 20)
static char allocator_mem_pool[ALLOCATOR_STATIC_POOL_SIZE];

int sotos_bootstrap(sotos_env_t *env)
{
    env->boot_info = platsupport_get_bootinfo();
    if (!env->boot_info) {
        printf("[root] platsupport_get_bootinfo failed\n");
        return -1;
    }

    simple_default_init_bootinfo(&env->simple, env->boot_info);

    env->allocman = bootstrap_use_current_simple(
        &env->simple,
        ALLOCATOR_STATIC_POOL_SIZE,
        allocator_mem_pool);
    if (!env->allocman) {
        printf("[root] allocator bootstrap failed\n");
        return -1;
    }

    allocman_make_vka(&env->vka, env->allocman);

    /* Bootstrap a vspace abstraction over the root task's address space.
     * sel4utils_spawn_process_v needs a parent vspace for ELF loading. */
    int err = sel4utils_bootstrap_vspace_with_bootinfo_leaky(
        &env->vspace, &env->vspace_data,
        simple_get_pd(&env->simple),
        &env->vka, env->boot_info);
    if (err) {
        printf("[root] vspace bootstrap failed (err=%d)\n", err);
        return -1;
    }

    printf("[root] bootstrap OK · root task environment ready\n");
    return 0;
}

seL4_CPtr sotos_spawn_child(sotos_env_t *env, const char *elf_name,
                            const char *child_name, seL4_Word badge)
{
    (void)child_name;  /* used only for log readability */

    /* Allocate a fresh endpoint for this session. */
    vka_object_t ep_obj;
    int err = vka_alloc_endpoint(&env->vka, &ep_obj);
    if (err) {
        printf("[root] spawn(%s): vka_alloc_endpoint failed (err=%d)\n",
               elf_name, err);
        return 0;
    }

    /* Configure the child. sel4utils_configure_process is the simple
     * variant: it creates a fresh cspace/vspace and loads the named ELF
     * from the embedded CPIO archive. */
    sel4utils_process_t process;
    err = sel4utils_configure_process(&process, &env->vka, &env->vspace,
                                       elf_name);
    if (err) {
        printf("[root] spawn(%s): configure_process failed (err=%d)\n",
               elf_name, err);
        /* TODO(lucas): cleanup ep_obj */
        return 0;
    }

    /* Mint a badged copy of the session endpoint into the child's CSpace
     * at the well-known slot. The badge is what the server's seL4_Recv
     * will surface — this is how OnlyOwnerMutates is enforced by the
     * kernel. */
    cspacepath_t ep_path;
    vka_cspace_make_path(&env->vka, ep_obj.cptr, &ep_path);
    seL4_CPtr child_slot = sel4utils_mint_cap_to_process(
        &process, ep_path,
        seL4_AllRights,
        badge);
    if (child_slot == 0) {
        printf("[root] spawn(%s): mint_cap_to_process failed\n", elf_name);
        return 0;
    }

    /* Pass the slot index as argv[1] so the child knows where its session
     * cap landed. */
    char slot_str[32];
    snprintf(slot_str, sizeof(slot_str), "%lu", (unsigned long)child_slot);
    char *argv[] = { (char *)elf_name, slot_str };

    err = sel4utils_spawn_process_v(&process, &env->vka, &env->vspace,
                                     2, argv, 1 /* resume */);
    if (err) {
        printf("[root] spawn(%s): spawn_process_v failed (err=%d)\n",
               elf_name, err);
        return 0;
    }

    printf("[root] spawned %s (badge=%lu, child_slot=%lu)\n",
           elf_name, (unsigned long)badge, (unsigned long)child_slot);
    return ep_obj.cptr;
}
