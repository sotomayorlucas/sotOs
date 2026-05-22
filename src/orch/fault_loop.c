/*
 * sotOs · orchestrator · shared fault EP loop (L3b-T1).
 *
 * orch_fault_loop runs in orch's main thread after all sotBoxes have been
 * initialised.  It calls seL4_Recv on the shared fault EP, reads the badge
 * to identify the faulting sotBox, and dispatches to lucas_handle_one_fault.
 *
 * Badge encoding (set by client_setup.c via vka_cnode_mint):
 *   badge = st->slot_index + 1
 * Badge 0 means an unbadged message · treated as a protocol error and ignored.
 *
 * The loop exits when sotbox_alive_count() reaches 0 (all sotBoxes have
 * called exit/exit_group and been freed from the slot table).
 */

#include <orch/sotbox.h>
#include <sel4/sel4.h>
#include <stdio.h>

/* Defined in lucas/fault_loop.c (part of sotOs-lucas static lib). */
extern int lucas_handle_one_fault(lucas_state_t *st, seL4_MessageInfo_t info);

void orch_fault_loop(seL4_CPtr shared_ep) {
    printf("[orch] orch_fault_loop entering · shared_ep=%lu · alive=%d\n",
           (unsigned long)shared_ep, sotbox_alive_count());

    while (sotbox_alive_count() > 0) {
        seL4_Word badge = 0;
        seL4_MessageInfo_t info = seL4_Recv(shared_ep, &badge);

        if (badge == 0) {
            printf("[orch] orch_fault_loop: unbadged message · ignored\n");
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;
        }

        lucas_state_t *st = sotbox_lookup_by_badge(badge);
        if (!st) {
            printf("[orch] orch_fault_loop: unknown badge=%lu · ignored\n",
                   (unsigned long)badge);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
            continue;
        }

        int exited = lucas_handle_one_fault(st, info);
        if (exited) {
            /* Client exited: record in zombie table, free slot. */
            int pid  = st->fake_pid;
            int code = st->exit_code;
            int slot = st->slot_index;
            printf("[orch] sotBox pid=%d (slot=%d) exited code=%d · reaping\n",
                   pid, slot, code);
            sotbox_record_exit(pid, code);
            sotbox_free_slot(slot);
            /* Note: st memory is not freed here (it lives in child_storage[]
             * in fork.c or on the stack in lucas_run_l1).  The slot is the
             * important thing to clear so sotbox_alive_count() decrements. */
        }
    }

    printf("[orch] orch_fault_loop: all sotBoxes exited\n");
}
