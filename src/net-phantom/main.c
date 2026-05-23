/*
 * sotOs · sotOs-net-phantom · Phantom Internet server.
 *
 * Phase 3-A scaffold: sits in Recv loop on its event EP.  When a
 * Tier 2 sotbox's sendto fires phantom_record_redirect() in
 * src/sotnet/phantom.c, that helper sends a PHANTOM_REDIRECT IPC
 * here.  Phase 3-A just logs · Phase 3-B serves scripted HTTP/TLS
 * responses via persona_dispatch().
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sel4/sel4.h>
#include <orch/proto.h>
#include <net-phantom/personae.h>

/* SEL4UTILS_INITIAL_EP_SLOT = 1 in the standard sel4utils layout.
 * The convention: root copies the child's receive EP into slot 1 of
 * the child's CSpace before resuming it. */
#define SEL4UTILS_INITIAL_EP_SLOT 1

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    seL4_CPtr recv_ep = SEL4UTILS_INITIAL_EP_SLOT;
    printf("[phantom-srv] spawned · receiving on EP slot=%lu (waiting for Tier 2 sotbox redirects)\n",
           (unsigned long)recv_ep);

    while (1) {
        seL4_MessageInfo_t info = seL4_Recv(recv_ep, NULL);
        seL4_Word op = seL4_MessageInfo_get_label(info);
        if (op == ORCH_OP_PHANTOM_REDIRECT) {
            uint32_t pid = (uint32_t)seL4_GetMR(0);
            uint32_t dst_ip_be = (uint32_t)seL4_GetMR(1);
            uint16_t dst_port_be = (uint16_t)seL4_GetMR(2);
            uint32_t len = (uint32_t)seL4_GetMR(3);
            persona_dispatch(pid, dst_ip_be, dst_port_be, len);
        } else {
            printf("[phantom-srv] unknown op=%lu\n", (unsigned long)op);
        }
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }
    return 0;
}
