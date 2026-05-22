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
#include <string.h>
#include <sel4/sel4.h>
#include <simple/simple.h>
#include <sel4utils/process.h>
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

    /* L3a-T3: spawn the lucas-orchestrator with a larger CNode (14 bits)
     * so delegated untyped caps can be copied into its CSpace. */
    sel4utils_process_t orch_proc;
    seL4_CPtr orch_ep = 0;
    int orch_rc = sotos_spawn_orch(&env, "sotOs-lucas-orch", "orch",
                                     &orch_proc, &orch_ep, 0xC0FFEE);
    if (orch_rc != 0 || orch_ep == 0) {
        printf("[root] failed to spawn lucas-orchestrator (rc=%d) · continuing degraded\n",
               orch_rc);
    } else {
        printf("[root] orchestrator EP=%lu\n", (unsigned long)orch_ep);
    }

    /* T3: iterate untypeds, delegate non-device ones >= 2^18 (256 KiB) into
     * the orchestrator's CSpace, then send the BOOTSTRAP message with the
     * populated orch_bootstrap_info_t payload. */
    orch_bootstrap_info_t bs;
    memset(&bs, 0, sizeof(bs));

    if (orch_ep != 0) {
        int ut_total = simple_get_untyped_count(&env.simple);
        const size_t MIN_BITS = 18;   /* take untypeds >= 256 KiB so orch
                                          can carve several frames + TCBs */
        uint32_t taken = 0;
        for (int i = 0; i < ut_total && taken < ORCH_MAX_DELEGATED_UNTYPEDS; ++i) {
            size_t   size_bits = 0;
            uintptr_t paddr    = 0;
            bool     is_device = false;
            seL4_CPtr ut = simple_get_nth_untyped(&env.simple, i,
                                                    &size_bits, &paddr,
                                                    &is_device);
            if (is_device) continue;
            if (size_bits < MIN_BITS) continue;
            /* Copy the untyped cap into orch's CSpace.
             * seL4_CNode_Copy calls deriveCap/ensureNoChildren on the source.
             * If root's allocman has already retyped this untyped (to create
             * frames for loading orch's ELF etc.), the copy will fail with
             * seL4_RevokeFirst.  Skip such untypeds; only delegate clear ones
             * that orch can actually retype from. */
            seL4_CPtr dst_slot = sel4utils_copy_cap_to_process(&orch_proc,
                                                                 &env.vka,
                                                                 ut);
            if (dst_slot == 0) {
                /* already retyped (or CSpace full) — skip silently */
                continue;
            }
            if (taken == 0) bs.cnode_slot_first = dst_slot;
            bs.ut_size_bits[taken] = (uint64_t)size_bits;
            bs.ut_paddr[taken]     = (uint64_t)paddr;
            bs.ut_is_device[taken] = is_device ? 1 : 0;
            ++taken;
        }
        bs.untyped_count = taken;
        printf("[root] delegated %u untypeds to orchestrator (first slot=%lu)\n",
               taken, (unsigned long)bs.cnode_slot_first);
    }

    if (orch_ep != 0) {
        size_t nwords = sizeof(orch_bootstrap_info_t) / sizeof(seL4_Word);
        seL4_Word *src = (seL4_Word *)&bs;
        for (size_t i = 0; i < nwords; ++i) {
            seL4_SetMR(i, src[i]);
        }
        seL4_MessageInfo_t bs_info = seL4_MessageInfo_new(ORCH_OP_BOOTSTRAP,
                                                            0, 0, nwords);
        seL4_Call(orch_ep, bs_info);
        printf("[root] BOOTSTRAP delivered (%u untypeds, %zu words)\n",
               bs.untyped_count, nwords);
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
