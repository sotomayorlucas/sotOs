/* sotOs · sotinit audit_ipc · .  IPC to orch's audit-receive EP. */
#include <stdint.h>
#include <stdio.h>
#include <sotapi/sotapi.h>
#include <sot/ipc.h>

#include <sotos/audit_ipc.h>
#include <orch/proto.h>

static sot_cap_t g_audit_ep = 0;

void sotos_audit_set_ep(uintptr_t ep_slot) {
    g_audit_ep = (sot_cap_t)ep_slot;
    printf("[sotinit] audit_ep set · slot=%lu\n", (unsigned long)g_audit_ep);
}

uintptr_t sotos_audit_get_ep(void) {
    return (uintptr_t)g_audit_ep;
}

void sotos_audit_emit(uint16_t kind, uint32_t slot, uint64_t arg0) {
    sot_msg_t _m = {0};
    if (g_audit_ep == 0) {
        printf("[sotinit] AUDIT kind=0x%02x slot=%u arg0=0x%lx (NO_EP)\n",
               kind, slot, (unsigned long)arg0);
        return;
    }
    sot_msg_init(&_m, 0);
    sot_msg_set(&_m, 0, (uint64_t)(ORCH_OP_AUDIT_APPEND));
    sot_msg_set(&_m, 1, (uint64_t)(((uint64_t)kind) | (((uint64_t)slot) << 16)));
    sot_msg_set(&_m, 2, (uint64_t)(arg0));
    sot_msg_set(&_m, 3, (uint64_t)(0));
    /* THE OP GOES IN THE LABEL, not only in MR0. It was label 0, and orch's
     * dispatcher reads the label -- where 0 means "the NBRecv found nothing".
     * So this Call would have been consumed by the idle branch and never
     * answered: not a lost event, a permanent hang of this process on its first
     * audit emit. It never showed because the only caller is a rare branch
     * (launcher.c:139) and sotcron's scan path documents that it cannot call
     * here at all. MR0 keeps the op too, because the handler reads its payload
     * from MR1 onward and the wire format is documented that way. */
    _m.label = ORCH_OP_AUDIT_APPEND;
    _m.len = 4;
    sot_msg_call(g_audit_ep, &_m);
    printf("[sotinit] AUDIT kind=0x%02x slot=%u arg0=0x%lx\n",
           kind, slot, (unsigned long)arg0);
}
