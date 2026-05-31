/*
 * sotOs · native Wayland compositor scaffold.
 *
 * L12-alpha: Path-D process only. Root passes a listen EP in argv[1] and
 * forwards a copy to orch so the next slice can route
 * /run/user/1000/wayland-0 connects here.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <sel4/sel4.h>

#define SEL4UTILS_INITIAL_EP_SLOT 1

int main(int argc, char *argv[])
{
    seL4_CPtr listen_ep = SEL4UTILS_INITIAL_EP_SLOT;
    if (argc > 1 && argv[1]) {
        seL4_CPtr slot = (seL4_CPtr)atol(argv[1]);
        if (slot != 0) listen_ep = slot;
    }

    printf("[wl-compositor] alive · listen_ep=%lu path=/run/user/1000/wayland-0\n",
           (unsigned long)listen_ep);

    uint32_t serial = 0;   /* monotonic · wl_callback.done serial source */

    while (1) {
        seL4_MessageInfo_t info = seL4_Recv(listen_ep, NULL);
        seL4_Word len = seL4_MessageInfo_get_length(info);

        if (len < 3) {
            printf("[wl-compositor] short frame len=%lu · -EPROTO\n",
                   (unsigned long)len);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));  /* empty → LUCAS -EPROTO */
            continue;
        }

        uint32_t obj    = (uint32_t)seL4_GetMR(0);
        uint32_t hdr1   = (uint32_t)seL4_GetMR(1);
        uint16_t opcode = (uint16_t)(hdr1 & 0xFFFF);
        uint16_t size   = (uint16_t)(hdr1 >> 16);
        uint32_t new_id = (uint32_t)seL4_GetMR(2);

        if (obj == 1 && opcode == 0) {        /* wl_display.sync(new_id) */
            uint32_t s = ++serial;
            /* wl_callback.done(serial) on the new_id object. */
            seL4_SetMR(0, (seL4_Word)new_id);
            seL4_SetMR(1, ((seL4_Word)12 << 16) | 0);  /* size=12, opcode=0 (done) */
            seL4_SetMR(2, (seL4_Word)s);
            /* wl_display.delete_id(new_id) on the display object (id 1). */
            seL4_SetMR(3, (seL4_Word)1);
            seL4_SetMR(4, ((seL4_Word)12 << 16) | 1);  /* size=12, opcode=1 (delete_id) */
            seL4_SetMR(5, (seL4_Word)new_id);
            printf("[wl-compositor] sync obj=%u new_id=%u · done serial=%u + delete_id\n",
                   obj, new_id, s);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 6));
            continue;
        }

        printf("[wl-compositor] unhandled obj=%u op=%u size=%u · -EPROTO (gamma=sync only)\n",
               obj, opcode, size);
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));  /* empty → LUCAS -EPROTO */
    }
}

