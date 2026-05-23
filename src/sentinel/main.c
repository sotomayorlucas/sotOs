/*
 * sotOs · sotOs-sentinel · external sentinel process.
 *
 * Receives ORCH_OP_SENTINEL_EVENT IPCs from orch, evaluates rules
 * (currently: write_count > 5 → promote Tier 1), sends
 * ORCH_OP_PROMOTE_TIER back to orch via the delegated callback EP.
 *
 * argv[0] = "sotOs-sentinel"
 * argv[1] = event EP cap slot (sentinel seL4_Recvs on this)
 * argv[2] = callback EP cap slot (sentinel seL4_Calls this for PROMOTE_TIER)
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <orch/proto.h>

int main(int argc, char *argv[]) {
    seL4_CPtr recv_ep    = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    seL4_CPtr orch_ep    = (argc > 2) ? (seL4_CPtr)atol(argv[2]) : 0;

    if (recv_ep == 0) {
        printf("[sentinel-ext] FATAL · no event EP in argv[1]\n");
        /* Suspend rather than return so the process stays alive. */
        while (1) seL4_Yield();
        return 1;
    }

    printf("[sentinel-ext] spawned · receiving on EP slot=%lu · orch callback EP=%lu\n",
           (unsigned long)recv_ep, (unsigned long)orch_ep);

    /* Per-sotbox write counters · indexed by fake_pid (1-based, max 15). */
    uint32_t write_counts[16];
    memset(write_counts, 0, sizeof(write_counts));

    while (1) {
        seL4_Word badge = 0;
        seL4_MessageInfo_t info = seL4_Recv(recv_ep, &badge);
        seL4_Word op = seL4_MessageInfo_get_label(info);

        if (op != ORCH_OP_SENTINEL_EVENT) {
            printf("[sentinel-ext] unknown op=%lu · ignoring\n", (unsigned long)op);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;
        }

        /* Event payload: MR(0) = pid, MR(1) = event_kind, MR(2) = arg */
        int pid  = (int)seL4_GetMR(0);
        int kind = (int)seL4_GetMR(1);
        seL4_Word arg = seL4_GetMR(2);

        printf("[sentinel-ext] event pid=%d kind=%d arg=%lu\n",
               pid, kind, (unsigned long)arg);

        /* sotNet-δ Phase 2 · NET_PRECOMMIT must reply with a decision
         * BEFORE the caller can proceed.  Handle it first, then continue
         * to skip the default fire-and-forget reply below. */
        if (kind == SENTINEL_EV_NET_PRECOMMIT) {
            uint32_t dst_ip_be = (uint32_t)seL4_GetMR(2);
            uint32_t len       = (uint32_t)seL4_GetMR(3);
            /* Default policy · ALLOW.  Future Phase 3 rule pack:
               check (pid, dst_ip, byte_rate) against thresholds. */
            int decision = 0;  /* 0 = COMMIT (default allow), 1 = ABORT */
            printf("[sentinel-ext] net pre-commit · pid=%d dst=0x%x len=%u · decision=%s\n",
                   pid, dst_ip_be, len, decision == 0 ? "COMMIT" : "ABORT");
            /* Reply with decision in MR(0). */
            seL4_SetMR(0, (seL4_Word)decision);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
            continue;  /* skip default reply at end of loop */
        }

        /* Reply immediately so orch is not blocked (non-precommit events). */
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));

        if (kind == SENTINEL_EV_OPERATOR_PROMOTE) {
            printf("[sentinel-ext] operator promoted pid=%d to tier=%lu\n",
                   pid, (unsigned long)arg);
        } else if (kind == SENTINEL_EV_PLEDGE_VIOLATION) {
            printf("[sentinel-ext] pid=%d pledge violation · sysno=%lu (tier already promoted by dispatcher)\n",
                   pid, (unsigned long)seL4_GetMR(2));
        } else if (kind == SENTINEL_EV_WRITE) {
            if (pid >= 1 && pid < 16) {
                write_counts[pid]++;
                if (write_counts[pid] > 5 && orch_ep != 0) {
                    printf("[sentinel-ext] promoting pid=%d to Tier 1 (write_count=%u)\n",
                           pid, write_counts[pid]);
                    seL4_SetMR(0, (seL4_Word)pid);
                    seL4_SetMR(1, (seL4_Word)1);  /* tier 1 */
                    seL4_Call(orch_ep,
                              seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2));
                }
            }
        }
    }
    return 0;
}
