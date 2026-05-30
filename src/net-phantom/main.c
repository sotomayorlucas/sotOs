/*
 * sotOs · sotOs-net-phantom · Phantom Internet server.
 *
 * Phase 3-A scaffold: sits in Recv loop on its event EP.  When a
 * Tier 2 sotbox's sendto fires phantom_record_redirect() in
 * src/sotnet/phantom.c, that helper sends a PHANTOM_REDIRECT IPC
 * here.  Phase 3-A just logs · Phase 3-B serves scripted HTTP/TLS
 * responses via persona_dispatch().
 *
 * Phase 3-C: after persona_dispatch logs, packs the persona body
 * into MRs and seL4_Calls orch's callback EP with
 * ORCH_OP_PHANTOM_RESPONSE so orch can queue it for the originating
 * sotbox's next recvfrom() (Phase 3-D).
 *
 * argv convention (mirroring sentinel):
 *   argv[0] = "sotOs-net-phantom"
 *   argv[1] = event EP slot (unbadged · phantom seL4_Recvs here)
 *   argv[2] = orch callback EP slot (badged · phantom seL4_Calls here)
 *             Optional: 0 or absent → callback disabled (Phase 3-A/B mode).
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

/* Phase 3-C: orch callback EP.  Set from argv[2] at startup.
 * 0 means callback is disabled (Phase 3-A/B compatibility). */
static seL4_CPtr g_orch_callback_ep = 0;

int main(int argc, char *argv[]) {
    seL4_CPtr recv_ep = SEL4UTILS_INITIAL_EP_SLOT;

    /* argv[1]: override recv EP slot if provided (normally == 1). */
    if (argc > 1 && argv[1]) {
        seL4_CPtr slot = (seL4_CPtr)atol(argv[1]);
        if (slot != 0) recv_ep = slot;
    }

    /* argv[2]: orch callback EP for Phase 3-C response loop. */
    if (argc > 2 && argv[2]) {
        seL4_CPtr cb = (seL4_CPtr)atol(argv[2]);
        if (cb != 0) {
            g_orch_callback_ep = cb;
            printf("[phantom-srv] callback EP registered · slot=%lu (Phase 3-C active)\n",
                   (unsigned long)g_orch_callback_ep);
        }
    }

    printf("[phantom-srv] spawned · recv_ep=%lu callback_ep=%lu · waiting for Tier 2 redirects\n",
           (unsigned long)recv_ep, (unsigned long)g_orch_callback_ep);

    while (1) {
        seL4_MessageInfo_t info = seL4_Recv(recv_ep, NULL);
        seL4_Word op = seL4_MessageInfo_get_label(info);
        if (op == ORCH_OP_PHANTOM_REDIRECT) {
            uint32_t pid        = (uint32_t)seL4_GetMR(0);
            uint32_t dst_ip_be  = (uint32_t)seL4_GetMR(1);
            uint16_t dst_port_be = (uint16_t)seL4_GetMR(2);
            uint32_t len        = (uint32_t)seL4_GetMR(3);

            /* Phase 3-B: log persona banner + body. */
            persona_dispatch(pid, dst_ip_be, dst_port_be, len);

            /* Phase 3-C: send synthetic response back to orch.
             * Only fires if root has wired argv[2] (Phase 3-D bootstrap). */
            if (g_orch_callback_ep != 0) {
                char banner[128], body[256];
                if (persona_get_payload(dst_ip_be, dst_port_be,
                                        banner, sizeof(banner),
                                        body,   sizeof(body)) == 0) {
                    size_t body_len = strlen(body);
                    if (body_len > 64) body_len = 64;
                    seL4_SetMR(0, (seL4_Word)pid);
                    seL4_SetMR(1, (seL4_Word)dst_ip_be);
                    seL4_SetMR(2, (seL4_Word)dst_port_be);
                    seL4_SetMR(3, (seL4_Word)body_len);
                    size_t nwords = (body_len + 7) / 8;
                    for (size_t i = 0; i < nwords; ++i) {
                        seL4_Word w = 0;
                        size_t chunk = (body_len - i * 8 < 8) ? body_len - i * 8 : 8;
                        memcpy(&w, body + i * 8, chunk);
                        seL4_SetMR(4 + i, w);
                    }
                    seL4_Call(g_orch_callback_ep,
                              seL4_MessageInfo_new(ORCH_OP_PHANTOM_RESPONSE,
                                                   0, 0, 4 + nwords));
                    printf("[phantom-srv] Phase 3-C · response IPC sent to orch · pid=%u body_len=%zu\n",
                           pid, body_len);
                }
            }
        } else if (op == ORCH_OP_PHANTOM_PLANT) {
            uint32_t dst_ip_be   = (uint32_t)seL4_GetMR(0);
            uint16_t dst_port_be = (uint16_t)seL4_GetMR(1);
            persona_kind_t kind  = (persona_kind_t)seL4_GetMR(2);
            int rc = persona_plant(dst_ip_be, dst_port_be, kind);
            printf("[phantom-srv] plant · dst=%u.%u.%u.%u:%u kind=%d rc=%d\n",
                   dst_ip_be & 0xFF, (dst_ip_be >> 8) & 0xFF,
                   (dst_ip_be >> 16) & 0xFF, (dst_ip_be >> 24) & 0xFF,
                   ((dst_port_be & 0xFF) << 8) | ((dst_port_be >> 8) & 0xFF),
                   (int)kind, rc);
        } else {
            printf("[phantom-srv] unknown op=%lu\n", (unsigned long)op);
        }
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));
    }
    return 0;
}
