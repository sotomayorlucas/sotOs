/*
 * sotOs · lucas-orchestrator process · IPC dispatch loop.
 *
 * argv[0] = elf name ("sotOs-lucas-orch")
 * argv[1] = badged-EP cap (set by sotos_spawn_child via
 *           sel4utils_mint_cap_to_process) · this is the EP we listen on
 *           for orchestrator API calls from root (and later from sotBoxes
 *           if we add IPC capabilities to them).
 *
 * T2 scaffolds the loop with BOOTSTRAP / SPAWN / SHUTDOWN handlers.
 * T3 will populate the BOOTSTRAP payload with real cap delegation
 * info; T6 wires SPAWN to call into the sotOs-lucas library.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <sel4/sel4.h>
#include <orch/proto.h>

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("[orch] FATAL · expected argv[1]=listen_ep · got argc=%d\n", argc);
        return 1;
    }
    seL4_CPtr listen_ep = (seL4_CPtr)atol(argv[1]);
    if (listen_ep == 0) {
        printf("[orch] FATAL · invalid listen EP slot '%s'\n", argv[1]);
        return 1;
    }
    printf("[orch] alive · listening on EP slot=%lu\n", (unsigned long)listen_ep);

    bool bootstrapped = false;

    while (1) {
        seL4_Word badge;
        seL4_MessageInfo_t info = seL4_Recv(listen_ep, &badge);
        seL4_Word op  = seL4_MessageInfo_get_label(info);
        seL4_Word len = seL4_MessageInfo_get_length(info);

        switch (op) {
            case ORCH_OP_BOOTSTRAP: {
                printf("[orch] BOOTSTRAP received · len=%lu MRs (T3 parses payload)\n",
                       (unsigned long)len);
                bootstrapped = true;
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                break;
            }
            case ORCH_OP_SPAWN: {
                printf("[orch] SPAWN received · bootstrapped=%d (T6 wires this)\n",
                       (int)bootstrapped);
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                break;
            }
            case ORCH_OP_SHUTDOWN: {
                printf("[orch] SHUTDOWN received · halting\n");
                seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
                return 0;
            }
            default: {
                printf("[orch] unknown op=%lu · NAK\n", (unsigned long)op);
                seL4_Reply(seL4_MessageInfo_new(1, 0, 0, 0));
                break;
            }
        }
    }
}
