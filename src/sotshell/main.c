/*
 * sotOs · sotShell · operator-side native process.
 *
 * Spawned by root after Linux sotBox demos complete.  Queries the
 * lucas-orchestrator's sotBox table via ORCH_OP_QUERY_STATUS and
 * prints a formatted 'sotinfo' summary.
 *
 * Asymmetry: from inside a Linux sotBox (busybox / ls / cat /etc.)
 * the binary sees fake /etc, fake /proc/self/maps, fake getuid(),
 * fake uname.  sotShell sees the TRUTH: every sotBox that ever ran,
 * its exit state, its tier · the deception layer is invisible to the
 * Linux ABI but obvious to sotOs-native code.
 *
 * For L4 minimal-viable: auto-runs sotinfo, prints, suspends.
 * L5+ adds a console driver for interactive input.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <sel4utils/process.h>   /* SEL4UTILS_TCB_SLOT */
#include <orch/proto.h>

int main(int argc, char *argv[]) {
    (void)argc;
    seL4_CPtr orch_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    if (!orch_ep) {
        printf("[sotshell] FATAL · no orch EP cap provided\n");
        return 1;
    }
    printf("\n");
    printf("======================================================\n");
    printf("  sotShell · operator console · L4 minimal viable\n");
    printf("======================================================\n");
    printf("[sotshell] orch EP = %lu · running 'sotinfo' once...\n\n",
           (unsigned long)orch_ep);

    /* Send ORCH_OP_QUERY_STATUS · empty payload. */
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_QUERY_STATUS, 0, 0, 0);
    info = seL4_Call(orch_ep, info);
    size_t len = seL4_MessageInfo_get_length(info);

    /* Unpack reply. */
    orch_status_reply_t reply;
    memset(&reply, 0, sizeof(reply));
    size_t nwords = sizeof(reply) / sizeof(seL4_Word);
    if (len > nwords) len = nwords;
    seL4_Word *dst = (seL4_Word *)&reply;
    for (size_t i = 0; i < len; ++i) {
        dst[i] = seL4_GetMR(i);
    }

    /* Format output per spec Section 1's sotinfo example. */
    printf("sotos> sotinfo\n");
    printf("sotOs v0.4.3-cap-ext-lucas-orch\n");
    printf("-----------------------------------------\n");
    printf("kernel        seL4 13.0.0 (verified microkernel)\n");
    printf("boot time     (this boot)\n\n");

    if (reply.entry_count == 0) {
        printf("LUCAS         no sotBoxes registered\n");
    } else {
        printf("LUCAS         %u sotBox entries (active + zombies):\n",
               reply.entry_count);
        for (uint32_t i = 0; i < reply.entry_count && i < ORCH_STATUS_MAX_ENTRIES; ++i) {
            const orch_status_entry_t *e = &reply.entries[i];
            const char *state_name;
            switch (e->state) {
                case 0: state_name = "RUNNING";            break;
                case 1: state_name = "WAIT_CHILD";         break;
                case 2: state_name = "WAIT_PIPE_READ";     break;
                case 3: state_name = "WAIT_PIPE_WRITE";    break;
                case 4: state_name = "EXITED";             break;
                default: state_name = "?";                 break;
            }
            const char *tier_name;
            switch (e->tier) {
                case 0: tier_name = "Tier-0 (Pass-Through)";  break;
                case 1: tier_name = "Tier-1 (Ghost Mode)";    break;
                case 2: tier_name = "Tier-2 (Phantom Mirror)"; break;
                default: tier_name = "?";                      break;
            }
            const char *slot_kind = (e->slot_index == -2) ? "zombie" :
                                     (e->slot_index >= 0)  ? "active" :
                                                              "empty";
            if (e->tier == 2) {
                printf("              [sotBox pid=%d %s] state=%-16s exit=%d %s · %d honey reads\n",
                       e->fake_pid, slot_kind, state_name, e->exit_code,
                       tier_name, e->honey_read_count);
            } else if (e->tier == 1) {
                printf("              [sotBox pid=%d %s] state=%-16s exit=%d %s · %d rollbacks\n",
                       e->fake_pid, slot_kind, state_name, e->exit_code,
                       tier_name, e->ghost_rollback_count);
            } else {
                printf("              [sotBox pid=%d %s] state=%-16s exit=%d %s\n",
                       e->fake_pid, slot_kind, state_name, e->exit_code,
                       tier_name);
            }
        }
    }
    printf("\n");
    printf("you are NOT on Linux. you are on sotOs.\n");
    printf("------------------------------------------\n");

    printf("[sotshell] sotinfo complete · L4 minimal-viable demo done\n");

    /* Suspend this thread.  sotShell is a sel4utils child; its TCB cap is at
     * SEL4UTILS_TCB_SLOT (= 5), NOT at seL4_CapInitThreadTCB (= 1).
     * Using the correct slot avoids the "Illegal Operation" kernel error. */
    seL4_TCB_Suspend(SEL4UTILS_TCB_SLOT);
    return 0;
}
