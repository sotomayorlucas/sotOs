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

/* L12-delta · advertised registry globals (name / interface / len-incl-NUL / version). */
struct wl_global { uint32_t name; const char *iface; uint32_t ifacelen; uint32_t version; };
static const struct wl_global GLOBALS[] = {
    { 1, "wl_compositor", 14, 4 },
    { 2, "wl_shm",         7, 1 },
};
#define N_GLOBALS (sizeof(GLOBALS) / sizeof(GLOBALS[0]))

/* Emit one wl_registry.global(name, interface, version) event into the reply
 * message registers starting at word index `mr`; return the next free index.
 * One 32-bit wire word per MR; the interface string is NUL-terminated and
 * zero-padded to a 4-byte boundary. */
static size_t emit_global(size_t mr, uint32_t registry, const struct wl_global *g)
{
    uint32_t slen   = g->ifacelen;             /* string length incl NUL */
    uint32_t padded = (slen + 3u) & ~3u;
    uint32_t nstr   = padded / 4;
    uint32_t words  = 2 + 1 + 1 + nstr + 1;    /* hdr + name + strlen + string + version */
    uint32_t size   = words * 4;
    seL4_SetMR(mr + 0, (seL4_Word)registry);
    seL4_SetMR(mr + 1, ((seL4_Word)size << 16) | 0);   /* opcode 0 = wl_registry.global */
    seL4_SetMR(mr + 2, (seL4_Word)g->name);
    seL4_SetMR(mr + 3, (seL4_Word)slen);
    for (uint32_t w = 0; w < nstr; ++w) {
        uint32_t word = 0;
        for (uint32_t bi = 0; bi < 4; ++bi) {
            uint32_t idx = w * 4 + bi;
            uint8_t  c   = (idx < slen) ? (uint8_t)g->iface[idx] : 0;
            word |= (uint32_t)c << (8 * bi);
        }
        seL4_SetMR(mr + 4 + w, (seL4_Word)word);
    }
    seL4_SetMR(mr + 4 + nstr, (seL4_Word)g->version);
    return mr + words;
}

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
            printf("[wl-compositor] short frame len=%lu · status EPROTO\n",
                   (unsigned long)len);
            seL4_Reply(seL4_MessageInfo_new(71, 0, 0, 0));   /* EPROTO */
            continue;
        }

        uint32_t obj    = (uint32_t)seL4_GetMR(0);
        uint32_t hdr1   = (uint32_t)seL4_GetMR(1);
        uint16_t opcode = (uint16_t)(hdr1 & 0xFFFF);
        uint16_t size   = (uint16_t)(hdr1 >> 16);
        uint32_t arg2   = (uint32_t)seL4_GetMR(2);   /* sync/get_registry: new_id · bind: name */

        if (obj == 1 && opcode == 0) {        /* wl_display.sync(new_id) */
            uint32_t s = ++serial;
            seL4_SetMR(0, (seL4_Word)arg2);                /* wl_callback.done on new_id */
            seL4_SetMR(1, ((seL4_Word)12 << 16) | 0);
            seL4_SetMR(2, (seL4_Word)s);
            seL4_SetMR(3, (seL4_Word)1);                   /* wl_display.delete_id(new_id) */
            seL4_SetMR(4, ((seL4_Word)12 << 16) | 1);
            seL4_SetMR(5, (seL4_Word)arg2);
            printf("[wl-compositor] sync obj=%u new_id=%u · done serial=%u + delete_id\n",
                   obj, arg2, s);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 6));
            continue;
        }

        if (obj == 1 && opcode == 1) {        /* wl_display.get_registry(new_id) */
            uint32_t registry = arg2;
            size_t mr = 0;
            for (size_t i = 0; i < N_GLOBALS; ++i)
                mr = emit_global(mr, registry, &GLOBALS[i]);
            printf("[wl-compositor] get_registry registry=%u · %u globals, %zu words\n",
                   registry, (unsigned)N_GLOBALS, mr);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, mr));
            continue;
        }

        if (obj != 1 && opcode == 0) {        /* wl_registry.bind(name, iface, version, new_id) */
            uint32_t name = arg2;             /* MR2 */
            if (len < 4) {
                printf("[wl-compositor] bind short frame len=%lu · status EPROTO\n",
                       (unsigned long)len);
                seL4_Reply(seL4_MessageInfo_new(71, 0, 0, 0));
                continue;
            }
            uint32_t slen = (uint32_t)seL4_GetMR(3);
            uint32_t nstr = ((slen + 3u) & ~3u) / 4;
            if (slen > 64 || len < (seL4_Word)(4 + nstr + 2)) {
                printf("[wl-compositor] bind name=%u bad iface len=%u (frame %lu words) · status EINVAL\n",
                       name, slen, (unsigned long)len);
                seL4_Reply(seL4_MessageInfo_new(22, 0, 0, 0));   /* EINVAL */
                continue;
            }
            uint32_t version = (uint32_t)seL4_GetMR(4 + nstr);
            uint32_t bound   = (uint32_t)seL4_GetMR(4 + nstr + 1);
            const struct wl_global *g = 0;
            for (size_t i = 0; i < N_GLOBALS; ++i)
                if (GLOBALS[i].name == name) g = &GLOBALS[i];
            if (!g) {
                printf("[wl-compositor] bind name=%u UNKNOWN · status EINVAL\n", name);
                seL4_Reply(seL4_MessageInfo_new(22, 0, 0, 0));   /* EINVAL */
                continue;
            }
            printf("[wl-compositor] bind name=%u interface=%s version=%u new_id=%u\n",
                   name, g->iface, version, bound);
            seL4_Reply(seL4_MessageInfo_new(0, 0, 0, 0));        /* ack · no events */
            continue;
        }

        printf("[wl-compositor] unhandled obj=%u op=%u size=%u · status EPROTO\n",
               obj, opcode, size);
        seL4_Reply(seL4_MessageInfo_new(71, 0, 0, 0));   /* EPROTO */
    }
}

