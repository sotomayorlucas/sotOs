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
 * A2 / L4-Phase-B: refactored from auto-sotinfo-once to a command-
 * dispatch loop.  For autonomous mode the loop is driven from a
 * hardcoded demo_commands array.  L4-Phase-C will replace that with
 * real serial-input polling (port 0x3F8 line-status bit 0).
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <sel4utils/process.h>   /* SEL4UTILS_TCB_SLOT */
#include <orch/proto.h>

/* ------------------------------------------------------------------ */
/* Forward declarations                                                */
/* ------------------------------------------------------------------ */
static int cmd_sotinfo(seL4_CPtr orch_ep);
static int cmd_list(seL4_CPtr orch_ep);
static int cmd_kill(seL4_CPtr orch_ep, int pid);
static int cmd_promote(seL4_CPtr orch_ep, int pid, int tier);
static int run_command(seL4_CPtr orch_ep, const char *line);

/* ------------------------------------------------------------------ */
/* Helper: build + return orch_status_reply_t                         */
/* ------------------------------------------------------------------ */
static orch_status_reply_t query_status(seL4_CPtr orch_ep)
{
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_QUERY_STATUS, 0, 0, 0);
    info = seL4_Call(orch_ep, info);
    orch_status_reply_t reply;
    memset(&reply, 0, sizeof(reply));
    size_t len    = seL4_MessageInfo_get_length(info);
    size_t nwords = sizeof(reply) / sizeof(seL4_Word);
    if (len > nwords) len = nwords;
    seL4_Word *dst = (seL4_Word *)&reply;
    for (size_t i = 0; i < len; ++i) dst[i] = seL4_GetMR(i);
    return reply;
}

/* ------------------------------------------------------------------ */
/* cmd_sotinfo · full formatted sotBox table                          */
/* ------------------------------------------------------------------ */
static int cmd_sotinfo(seL4_CPtr orch_ep)
{
    orch_status_reply_t reply = query_status(orch_ep);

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
                case 0: tier_name = "Tier-0 (Pass-Through)";   break;
                case 1: tier_name = "Tier-1 (Ghost Mode)";     break;
                case 2: tier_name = "Tier-2 (Phantom Mirror)"; break;
                default: tier_name = "?";                       break;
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
            if (e->pledge_violations > 0) {
                printf("              pledge violations · %u\n", e->pledge_violations);
            }
            if (e->sentinel_triggers > 0) {
                printf("              sentinel triggers · %u (A3 rule fired)\n", e->sentinel_triggers);
            }
        }
    }
    printf("\n");
    printf("you are NOT on Linux. you are on sotOs.\n");
    printf("------------------------------------------\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* cmd_list · compact one-line-per-sotBox view                        */
/* ------------------------------------------------------------------ */
static int cmd_list(seL4_CPtr orch_ep)
{
    orch_status_reply_t reply = query_status(orch_ep);

    printf("sotos> list · %u entries\n", reply.entry_count);
    for (uint32_t i = 0; i < reply.entry_count && i < ORCH_STATUS_MAX_ENTRIES; ++i) {
        const orch_status_entry_t *e = &reply.entries[i];
        printf("  pid=%d tier=%d state=%d exit=%d\n",
               e->fake_pid, e->tier, e->state, e->exit_code);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* cmd_kill · stub (A3 sentinel will wire this)                       */
/* ------------------------------------------------------------------ */
static int cmd_kill(seL4_CPtr orch_ep, int pid)
{
    (void)orch_ep; (void)pid;
    printf("[sotshell] kill not yet implemented (pid=%d) · A3 will wire this\n", pid);
    return 0;
}

/* ------------------------------------------------------------------ */
/* cmd_promote · send ORCH_OP_PROMOTE_TIER                            */
/* ------------------------------------------------------------------ */
static int cmd_promote(seL4_CPtr orch_ep, int pid, int tier)
{
    seL4_SetMR(0, (seL4_Word)pid);
    seL4_SetMR(1, (seL4_Word)tier);
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_PROMOTE_TIER, 0, 0, 2);
    info = seL4_Call(orch_ep, info);
    seL4_Word rc = seL4_MessageInfo_get_label(info);
    if (rc == 0) {
        printf("[sotshell] pid=%d promoted to tier %d\n", pid, tier);
    } else {
        printf("[sotshell] promote failed (rc=%lu)\n", (unsigned long)rc);
    }
    return (int)rc;
}

/* ------------------------------------------------------------------ */
/* cmd_quit · send ORCH_OP_SHUTDOWN as the quit signal                */
/* ------------------------------------------------------------------ */
static int cmd_quit(seL4_CPtr orch_ep)
{
    seL4_MessageInfo_t info = seL4_MessageInfo_new(ORCH_OP_SHUTDOWN, 0, 0, 0);
    seL4_Call(orch_ep, info);
    return -1;   /* signal to exit loop */
}

/* ------------------------------------------------------------------ */
/* run_command · tiny line parser + dispatch                          */
/* ------------------------------------------------------------------ */
static int run_command(seL4_CPtr orch_ep, const char *line)
{
    /* Extract first token (command name). */
    char cmd[32];
    int i = 0;
    while (line[i] && line[i] != ' ' && i < 31) {
        cmd[i] = line[i]; ++i;
    }
    cmd[i] = '\0';

    if (strcmp(cmd, "sotinfo") == 0)  return cmd_sotinfo(orch_ep);
    if (strcmp(cmd, "list") == 0)     return cmd_list(orch_ep);
    if (strcmp(cmd, "quit") == 0)     return cmd_quit(orch_ep);
    if (strcmp(cmd, "kill") == 0) {
        int pid = (line[i] == ' ') ? atoi(line + i + 1) : 0;
        return cmd_kill(orch_ep, pid);
    }
    if (strcmp(cmd, "promote") == 0) {
        int pid = 0, tier = 0;
        if (line[i] == ' ')
            sscanf(line + i + 1, "%d %d", &pid, &tier);
        return cmd_promote(orch_ep, pid, tier);
    }
    printf("[sotshell] unknown command: '%s'\n", cmd);
    return 1;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */
int main(int argc, char *argv[]) {
    (void)argc;
    seL4_CPtr orch_ep = (argc > 1) ? (seL4_CPtr)atol(argv[1]) : 0;
    if (!orch_ep) {
        printf("[sotshell] FATAL · no orch EP cap provided\n");
        return 1;
    }
    printf("\n");
    printf("======================================================\n");
    printf("  sotShell · operator console · A2 / L4-Phase-B\n");
    printf("======================================================\n");
    printf("[sotshell] orch EP = %lu · command-dispatch loop starting\n\n",
           (unsigned long)orch_ep);

    /* For now we drive sotShell from a synthetic input stream so the
     * autonomous demo can run.  L4-Phase-C (real interactive console)
     * replaces this with polled serial reads. */
    static const char *demo_commands[] = {
        "sotinfo",
        "list",
        "promote 1 1",
        "sotinfo",
        "quit",
    };

    for (size_t i = 0; i < sizeof(demo_commands)/sizeof(demo_commands[0]); ++i) {
        /* cmd_sotinfo and cmd_list print their own sotos> prefix.
         * All other commands (promote, kill, quit, unknown) get it here. */
        const char *dcmd = demo_commands[i];
        if (strncmp(dcmd, "sotinfo", 7) != 0 &&
            strncmp(dcmd, "list",    4) != 0) {
            printf("sotos> %s\n", dcmd);
        }
        int ret = run_command(orch_ep, dcmd);
        if (ret < 0) break;   /* quit returned -1 */
    }

    printf("[sotshell] demo done · L4-Phase-B complete\n");

    /* Suspend this thread.  sotShell is a sel4utils child; its TCB cap is at
     * SEL4UTILS_TCB_SLOT (= 5), NOT at seL4_CapInitThreadTCB (= 1).
     * Using the correct slot avoids the "Illegal Operation" kernel error. */
    seL4_TCB_Suspend(SEL4UTILS_TCB_SLOT);
    return 0;
}
