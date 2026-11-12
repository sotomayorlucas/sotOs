/* sotOs · sotcron audit_ipc · .  IPC to orch's audit-receive EP. */
#include <stdint.h>
#include <stdio.h>
#include <sot/ipc.h>

#include <sotos/audit_ipc.h>
#include <orch/proto.h>

static sot_cap_t g_audit_ep = 0;

void sotos_audit_set_ep(uintptr_t ep_slot) {
    g_audit_ep = (sot_cap_t)ep_slot;
    printf("[sotcron] audit_ep set · slot=%lu\n", (unsigned long)g_audit_ep);
}

uintptr_t sotos_audit_get_ep(void) {
    return (uintptr_t)g_audit_ep;
}

void sotos_audit_emit(uint16_t kind, uint32_t slot, uint64_t arg0) {
    if (g_audit_ep == 0) {
        printf("[sotcron] AUDIT kind=0x%02x slot=%u arg0=0x%lx (NO_EP)\n",
               kind, slot, (unsigned long)arg0);
        return;
    }
    /* THE OP GOES IN THE LABEL, not only in word 0. It was label 0, and orch's
     * dispatcher reads the label -- where 0 means "the NBRecv found nothing".
     * So this Call would have been consumed by the idle branch and never
     * answered: not a lost event, a permanent hang of this process on its first
     * audit emit. Word 0 keeps the op too, because the handler reads its payload
     * from word 1 onward and the wire format is documented that way. */
    sot_msg_t m;
    sot_msg_init(&m, ORCH_OP_AUDIT_APPEND);
    sot_msg_put(&m, ORCH_OP_AUDIT_APPEND);
    sot_msg_put(&m, ((uint64_t)kind) | (((uint64_t)slot) << 16));
    sot_msg_put(&m, arg0);
    sot_msg_put(&m, 0);
    sot_msg_call(g_audit_ep, &m);
    printf("[sotcron] AUDIT kind=0x%02x slot=%u arg0=0x%lx\n",
           kind, slot, (unsigned long)arg0);
}
