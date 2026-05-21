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
#include "../lucas/lucas_l1.h"
#include <cpio/cpio.h>
#include <stdio.h>
#include <sel4/sel4.h>
#include <orch/proto.h>

#define BADGE_STO_SERVER  0x1000  /* the server's listen endpoint badge */
#define BADGE_HELLO       0xA001  /* sto_hello session badge */
#define BADGE_CAP_REVOKE  0xA002  /* sto_cap_revoke session badge */

static sotos_env_t env;

extern char _cpio_archive[];
extern char _cpio_archive_end[];

int main(void)
{
    printf("\n=================================\n");
    printf("  sotOs · root task starting\n");
    printf("=================================\n");

    if (sotos_bootstrap(&env) != 0) {
        printf("[root] bootstrap failed, halting\n");
        return -1;
    }

    /* L3a-T1: spawn the lucas-orchestrator placeholder before busybox.
     * This validates that sotos_spawn_child can launch a new process that
     * prints and suspends. T2 will wire its IPC loop. */
    seL4_CPtr orch_ep = sotos_spawn_child(&env, "sotOs-lucas-orch",
                                            "orch", 0, 0xC0FFEE);
    if (orch_ep == 0) {
        printf("[root] failed to spawn lucas-orchestrator · continuing degraded\n");
    } else {
        printf("[root] orchestrator EP=%lu\n", (unsigned long)orch_ep);
    }

    /* T2 sanity-check: send an empty BOOTSTRAP just so the IPC round-trip
     * works.  T3 populates the actual payload (cap-delegation info). */
    if (orch_ep != 0) {
        seL4_MessageInfo_t bs_info = seL4_MessageInfo_new(ORCH_OP_BOOTSTRAP, 0, 0, 0);
        seL4_Call(orch_ep, bs_info);
        printf("[root] BOOTSTRAP ack received\n");
    }

    /* L1: run LUCAS inline FIRST (before other children) to maximise the
     * remaining untyped / allocman-mspace budget.  The 3 STO children each
     * allocate page-tables, frames, TCBs, CNodes, etc. through the same
     * allocman pool; running LUCAS last left it with nothing.
     * LUCAS enters its seL4_Recv fault loop and never returns; the STO
     * children run on a separate seL4 scheduling path concurrently.
     *
     * T10 note: LUCAS must complete client TCB setup before the STO children
     * consume the remaining budget. */
    const char *busybox_argv[] = { "busybox", "ls", "/etc", NULL };
    unsigned long cpio_size = (unsigned long)(_cpio_archive_end - _cpio_archive);
    unsigned long elf_size = 0;
    const void *elf_bytes = cpio_get_file(_cpio_archive, cpio_size,
                                           "busybox-static.bin", &elf_size);
    if (elf_bytes != NULL) {
        printf("[root] found busybox-static.bin in CPIO (%lu bytes) · invoking LUCAS\n",
               elf_size);
        int rc = lucas_run_l1(&env.simple, &env.vka, &env.vspace,
                               elf_bytes, elf_size, busybox_argv);
        printf("[root] LUCAS returned %d\n", rc);
    } else {
        printf("[root] busybox-static.bin not in CPIO\n");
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

    /* Default demo configuration: spawn the two functional tests.
     * Their `· OK` log in serial validates the system end-to-end. */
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
