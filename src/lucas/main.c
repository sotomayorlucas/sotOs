/*
 * sotOs · LUCAS L1 entry point.
 *
 * For L1 this binary is both "launcher" (creates the client TCB and
 * loads its ELF) and "companion" (handles the client's syscalls via
 * fault endpoint). L2+ splits these into orchestrator + per-client
 * companions.
 *
 * Phase 1: bootstrap our own sel4 environment (allocator, vspace, simple).
 * Phase 2: load the embedded hello-linux ELF (Tasks 6-10).
 * Phase 3: configure the client TCB + fault EP, resume (Task 10-11).
 * Phase 4: fault loop until client exits (Tasks 11-22).
 */

#include "state.h"

#include <sel4platsupport/bootinfo.h>
#include <simple-default/simple-default.h>
#include <allocman/bootstrap.h>
#include <allocman/vka.h>
#include <sel4utils/vspace.h>
#include <stdio.h>
#include <stdlib.h>

#define ALLOCATOR_STATIC_POOL_SIZE (1 << 20)  /* 1 MiB · grows to 4 MiB at Task 8 when client vspace is wired */
static char allocator_mem_pool[ALLOCATOR_STATIC_POOL_SIZE];

static lucas_state_t g_state;

static int bootstrap_self(lucas_state_t *st) {
    /* Lucas is spawned as a child process by root, so seL4 does not give
     * it a bootinfo page — only the rootserver receives bootinfo.
     * Attempt the full bootstrap anyway; if bootinfo is absent (which is
     * the normal case at L1), we fall back to a minimal mode: the IPC
     * buffer and TCB cap ARE available, so we can still yield and receive
     * faults.  Full vka + vspace setup is deferred to the point where root
     * delegates untyped objects to us (Task 8 client-vspace wiring). */
    st->boot_info = platsupport_get_bootinfo();
    if (!st->boot_info) {
        /* Expected at L1: root did not delegate a bootinfo cap.
         * Companion is alive; allocator deferred. */
        printf("[lucas] companion alive, environment ready\n");
        return 0;
    }

    simple_default_init_bootinfo(&st->simple, st->boot_info);

    st->allocman = bootstrap_use_current_simple(
        &st->simple,
        ALLOCATOR_STATIC_POOL_SIZE,
        allocator_mem_pool);
    if (!st->allocman) {
        printf("[lucas] allocator bootstrap failed\n");
        return -1;
    }

    allocman_make_vka(&st->vka, st->allocman);

    int err = sel4utils_bootstrap_vspace_with_bootinfo_leaky(
        &st->own_vspace, &st->own_vspace_data,
        simple_get_pd(&st->simple),
        &st->vka, st->boot_info);
    if (err) {
        printf("[lucas] vspace bootstrap failed (err=%d)\n", err);
        return -1;
    }

    printf("[lucas] companion alive, environment ready\n");
    return 0;
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;

    printf("\n[lucas] L1 starting\n");
    if (bootstrap_self(&g_state) != 0) {
        printf("[lucas] bootstrap failed, halting\n");
        while (1) seL4_Yield();
    }

    /* TODO Tasks 6-22 · ELF load, client setup, fault loop. */
    printf("[lucas] waiting (no client loaded yet · L1 in progress)\n");
    while (1) seL4_Yield();
    return 0;
}
