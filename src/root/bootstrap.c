#include "bootstrap.h"

#include <sel4platsupport/bootinfo.h>
#include <simple-default/simple-default.h>
#include <allocman/bootstrap.h>
#include <allocman/vka.h>
#include <vka/capops.h>
#include <stdio.h>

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
    printf("[root] bootstrap OK · root task environment ready\n");
    return 0;
}

seL4_CPtr sotos_spawn_child(sotos_env_t *env, const char *elf_name,
                            const char *child_name, seL4_Word badge)
{
    /* TODO(lucas): full process spawning via sel4utils_configure_process_custom
     * + sel4utils_spawn_process_v. Por ahora retornamos 0 para que el linker
     * resuelva y el scaffold compile; el bring-up de procesos hijos es la
     * próxima iteración. */
    (void)env; (void)elf_name; (void)child_name; (void)badge;
    printf("[root] sotos_spawn_child(%s) · STUB\n", elf_name);
    return 0;
}
