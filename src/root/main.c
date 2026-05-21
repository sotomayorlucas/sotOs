/*
 * sotOs · root task entry point
 *
 * Se ejecuta primero después del kernel. Su job:
 *   1. Bootstrap del environment (allocators, simple, vspace).
 *   2. Spawn del STO server con un endpoint nuevo.
 *   3. Spawn del test client con un cap minted del MISMO endpoint del
 *      server pero badged distinto (cada cliente = badge único).
 *   4. Esperar.
 *
 * The CPIO archive with child ELFs (sotOs-sto, sotOs-sto_hello,
 * sotOs-sto_conflict, sotOs-sto_attacker) is bundled into this binary
 * by src/root/CMakeLists.txt via MakeCPIO from seL4_tools. sel4utils
 * resolves the elf_name parameter against that embedded archive.
 */

#include "bootstrap.h"
#include <stdio.h>
#include <sel4/sel4.h>

#define BADGE_STO_SERVER  0x1000  /* the server's listen endpoint badge */
#define BADGE_HELLO       0xA001  /* sto_hello session badge */
#define BADGE_CAP_REVOKE  0xA002  /* sto_cap_revoke session badge */

static sotos_env_t env;

int main(void)
{
    printf("\n=================================\n");
    printf("  sotOs · root task starting\n");
    printf("=================================\n");

    if (sotos_bootstrap(&env) != 0) {
        printf("[root] bootstrap failed, halting\n");
        return -1;
    }

    /* Pattern: server first, allocating its listen endpoint. Then for each
     * client, mint a badged copy of THAT endpoint into the child. This way
     * the kernel surfaces a distinct caller identity to seL4_Recv per
     * client (the OnlyOwnerMutates invariant from the TLA+ spec). */
    seL4_CPtr server_ep = sotos_spawn_child(&env, "sotOs-sto",
                                             "sto-server",
                                             0 /* allocate */, BADGE_STO_SERVER);
    if (server_ep == 0) {
        printf("[root] could not spawn STO server · halting\n");
        while (1) seL4_Yield();
    }

    /* L1: spawn LUCAS companion first so it gets the untyped slot it needs
     * (embedding lucas in the CPIO grew the root image by ~280 KiB, leaving
     * room for only one client besides the STO server on 512 MiB QEMU).
     * Swap the order back to hello-first once the memory budget is expanded
     * (e.g. strip lucas or raise QEMU -m). */
    seL4_CPtr lucas_ep = sotos_spawn_child(&env, "sotOs-lucas",
                                            "lucas-l1",
                                            server_ep /* reuse */,
                                            0xCA51);
    if (lucas_ep == 0) {
        printf("[root] could not spawn sotOs-lucas · continuing\n");
    }

    /* Default demo configuration: spawn the two functional tests.
     * Their `· OK` log in serial validates the system end-to-end.
     * NOTE: with lucas in the CPIO these may fail due to untyped budget;
     * that is expected at L1 stage. */
    seL4_CPtr hello_ep = sotos_spawn_child(&env, "sotOs-sto_hello",
                                            "test-hello",
                                            server_ep /* reuse */, BADGE_HELLO);
    if (hello_ep == 0) {
        printf("[root] could not spawn hello client · continuing\n");
    }

    seL4_CPtr revoke_ep = sotos_spawn_child(&env, "sotOs-sto_cap_revoke",
                                             "test-cap-revoke",
                                             server_ep /* reuse */,
                                             BADGE_CAP_REVOKE);
    if (revoke_ep == 0) {
        printf("[root] could not spawn cap_revoke client · continuing\n");
    }

    /* To run a benchmark instead, comment out the two spawns above and
     * uncomment ONE of these (the untyped budget only fits ~2 clients
     * besides the server):
     *
     *   sotos_spawn_child(&env, "sotOs-bench_baseline",  "bench", server_ep, 0xB001);
     *   sotos_spawn_child(&env, "sotOs-bench_sto_ops",   "bench", server_ep, 0xB002);
     *   sotos_spawn_child(&env, "sotOs-bench_throughput","bench", server_ep, 0xB003);
     *   sotos_spawn_child(&env, "sotOs-bench_sweep_cost","bench", server_ep, 0xB004);
     *
     * Capture the JSON between ===BENCH-JSON-BEGIN=== and ===BENCH-JSON-END===
     * markers in the serial output. See scripts/bench.sh for the procedure
     * and docs/eval/ for result templates. */

    /* sotOs-sto_conflict and sotOs-sto_attacker are present in the CPIO
     * but require TWO badged session caps each; the current spawner mints
     * one per child. They halt at argc check until the spawner is extended
     * to support multi-session children (deepen-3 wiring iteration). */

    printf("[root] entering wait loop\n");
    while (1) {
        seL4_Yield();
    }
    return 0;
}
