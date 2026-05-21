#include "ipc.h"
#include "registry.h"
#include <sto/protocol.h>
#include <stdio.h>

static void handle_begin(seL4_Word badge);
static void handle_read(seL4_Word badge);
static void handle_stage(seL4_Word badge);
static void handle_commit(seL4_Word badge);
static void handle_rollback(seL4_Word badge);

void sto_serve(seL4_CPtr listen_ep)
{
    printf("[sto] server listening on EP cap=%lu\n", (unsigned long)listen_ep);

    seL4_Word    badge;
    seL4_MessageInfo_t info = seL4_Recv(listen_ep, &badge);

    while (1) {
        switch (seL4_MessageInfo_get_label(info)) {
            case STO_OP_BEGIN:    handle_begin(badge);    break;
            case STO_OP_READ:     handle_read(badge);     break;
            case STO_OP_STAGE:    handle_stage(badge);    break;
            case STO_OP_COMMIT:   handle_commit(badge);   break;
            case STO_OP_ROLLBACK: handle_rollback(badge); break;
            default:
                printf("[sto] unknown opcode %lu\n",
                       (unsigned long)seL4_MessageInfo_get_label(info));
                /* No reply for unknown ops · client will time out or hang */
                break;
        }

        info = seL4_Recv(listen_ep, &badge);
    }
}

/* All handlers are stubs in this scaffold. Real logic comes in the
 * deepen-1 iteration after the TLA+ spec is expanded. */

static void handle_begin(seL4_Word badge) {
    printf("[sto] begin · badge=%lu · STUB\n", (unsigned long)badge);
    seL4_MessageInfo_t r = seL4_MessageInfo_new(0, 0, 0, 1);
    seL4_SetMR(0, 0);  /* tx_id = 0 */
    seL4_Reply(r);
}

static void handle_read(seL4_Word badge) {
    (void)badge;
    seL4_MessageInfo_t r = seL4_MessageInfo_new(0, 0, 0, 1);
    seL4_SetMR(0, STO_OK);
    seL4_Reply(r);
}

static void handle_stage(seL4_Word badge) {
    (void)badge;
    seL4_MessageInfo_t r = seL4_MessageInfo_new(0, 0, 0, 1);
    seL4_SetMR(0, STO_OK);
    seL4_Reply(r);
}

static void handle_commit(seL4_Word badge) {
    (void)badge;
    seL4_MessageInfo_t r = seL4_MessageInfo_new(0, 0, 0, 1);
    seL4_SetMR(0, STO_OK);
    seL4_Reply(r);
}

static void handle_rollback(seL4_Word badge) {
    (void)badge;
    /* No reply for rollback */
}
