/*
 * sotOs · native Wayland compositor scaffold.
 *
 * L12-alpha: Path-D process only. Root passes a listen EP in argv[1] and
 * forwards a copy to orch so the next slice can route
 * /run/user/1000/wayland-0 connects here.
 */
#include <stdio.h>
#include <stdlib.h>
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

    while (1) {
        seL4_MessageInfo_t info = seL4_Recv(listen_ep, NULL);
        seL4_Word op = seL4_MessageInfo_get_label(info);
        printf("[wl-compositor] request op=%lu len=%lu · -ENOSYS (L12-alpha)\n",
               (unsigned long)op,
               (unsigned long)seL4_MessageInfo_get_length(info));
        seL4_SetMR(0, (seL4_Word)(-38));
        seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 1));
    }
}

