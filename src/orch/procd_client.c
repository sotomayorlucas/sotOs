/* sotOs · orch · procd RPC client (PR 5 · CROSSING-OF-RUBICON).
 *
 * PR 5 ships the OP_SPAWN announce path · orch tells procd about every
 * new sotbox so procd can own the proc_t slot/tier/functor accounting.
 * The seL4 mechanics (TCB/CSpace/VSpace) stay in orch for PR 5 (see
 * src/procd/handlers_lifecycle.c for the scope-reduction rationale).
 *
 * Payload encoding (MR-only path · see plan PR 5):
 *   MR(0) = PROCD_OP_SPAWN
 *   MR(1) = caller_slot      (parent ppid · 0 means "init" / root spawn)
 *   MR(2) = initial_tier     (proc_tier_t)
 *   MR(3) = pledge & 0xFFFFFFFF        (low 32 bits)
 *   MR(4) = (pledge >> 32) & 0xFFFFFFFF (high 32 bits)
 *
 * Reply:
 *   MR(0) = result (signed · slot >= 0 or -errno)
 *   MR(1) = out_slot
 *   MR(2) = out_extra (fake_pid)
 *
 * SHM scratch passing is deferred to PR 6 · it requires mapping procd's
 * 1 MiB region RO into orch's vspace and the request fits in MRs today
 * (5 words used of the 120-word budget).
 *
 * Spec: docs/superpowers/specs/2026-05-26-procd-process-server-design.md §5.1.
 */

#include <stdio.h>
#include <string.h>
#include <sel4/sel4.h>
#include <procd/proto.h>
#include <procd/proc.h>

/* Procd listen EP in orch's CSpace.  Captured by orch/main.c at
 * BOOTSTRAP from bs.procd_listen_ep_slot.  0 until then (orch_procd_spawn
 * short-circuits in that case · the announce becomes a no-op and the
 * legacy orch sotbox_init path remains the source of truth). */
seL4_CPtr g_procd_listen_ep = 0;

/* PR 4 carry-over · procd_shm_base from BOOTSTRAP.  Still 0 in PR 5 —
 * the cross-vspace mapping deferred to PR 6+.  Kept as a global so the
 * announce can grow into SHM-backed payloads later without churning the
 * caller signature. */
void *g_procd_shm_base = 0;

int orch_procd_spawn(uint64_t elf_offset, uint32_t elf_size,
                      int argc, const char *const argv[],
                      proc_tier_t initial_tier, uint64_t pledge,
                      uint32_t *out_slot, uint32_t *out_fake_pid)
{
    /* PR 5 doesn't actually use the ELF / argv payload yet · procd owns
     * accounting only, not the seL4 mechanics.  We accept them in the
     * signature so PR 6/7 can wire them through without churning every
     * call site.  Tag the casts as intentional. */
    (void)elf_offset;
    (void)elf_size;
    (void)argc;
    (void)argv;

    if (g_procd_listen_ep == 0) {
        return -1;
    }

    seL4_SetMR(0, PROCD_OP_SPAWN);
    seL4_SetMR(1, 0 /* caller_slot · 0 = init / root spawn */);
    seL4_SetMR(2, (seL4_Word)initial_tier);
    seL4_SetMR(3, (seL4_Word)(pledge & 0xFFFFFFFFull));
    seL4_SetMR(4, (seL4_Word)((pledge >> 32) & 0xFFFFFFFFull));

    seL4_MessageInfo_t r = seL4_Call(g_procd_listen_ep,
        seL4_MessageInfo_new(0, 0, 0, 5));
    (void)r;

    int32_t result = (int32_t)seL4_GetMR(0);
    if (out_slot)     *out_slot     = (uint32_t)seL4_GetMR(1);
    if (out_fake_pid) *out_fake_pid = (uint32_t)seL4_GetMR(2);
    return result;
}
