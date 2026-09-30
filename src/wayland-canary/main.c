/*
 * sotOs · native Wayland shadow compositor (L14a deception path).
 *
 * L14a-A1: Path-D process only. Root passes a listen EP in argv[1] and
 * mints a copy into orch so a later task can route flagged-hostile clients
 * here (away from the honest compositor).
 *
 * The shadow advertises ONE extra registry global that the honest compositor
 * does NOT: sotos_capture (name=3).  Bind handling is a no-op ack for now —
 * the actual capture-request dispatch is a LATER task.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sotapi/sotapi.h>
#include <sot/ipc.h>

#define SOTUTILS_INITIAL_EP_SLOT 1

/* L14a · advertised registry globals (name / interface / len-incl-NUL / version).
 * Honest compositor advertises name=1 (wl_compositor) and name=2 (wl_shm).
 * Shadow adds name=3 (sotos_capture, 14 bytes incl NUL) as the deception marker. */
struct wl_global { uint32_t name; const char *iface; uint32_t ifacelen; uint32_t version; };
static const struct wl_global GLOBALS[] = {
    { 1, "wl_compositor",  14, 4 },
    { 2, "wl_shm",          7, 1 },
    { 3, "sotos_capture",  14, 1 },
    { 4, "wl_seat",         8, 1 },
};
#define N_GLOBALS (sizeof(GLOBALS) / sizeof(GLOBALS[0]))

/* Server-side object table — same approach as honest compositor. */
enum wl_otype { WL_NONE=0, WL_REGISTRY, WL_SHM, WL_COMPOSITOR_OBJ, WL_POOL, WL_BUFFER, WL_SURFACE, WL_CAPTURE_OBJ, WL_SEAT_OBJ };
struct wl_obj { uint32_t id; enum wl_otype type; };
static struct wl_obj g_objs[32]; static int g_nobjs = 0;
static struct wl_obj *obj_add(uint32_t id, enum wl_otype t){
    if (g_nobjs >= 32) return 0;
    struct wl_obj *o = &g_objs[g_nobjs++]; memset(o,0,sizeof(*o)); o->id=id; o->type=t; return o; }
static struct wl_obj *obj_find(uint32_t id){
    for (int i=g_nobjs-1;i>=0;--i) if (g_objs[i].id==id) return &g_objs[i];
    return 0; }

/* Emit one wl_registry.global(name, interface, version) event into the reply
 * message registers starting at word index `mr`; return the next free index. */
static size_t emit_global(sot_msg_t *m, size_t mr, uint32_t registry, const struct wl_global *g)
{
    uint32_t slen   = g->ifacelen;             /* string length incl NUL */
    uint32_t padded = (slen + 3u) & ~3u;
    uint32_t nstr   = padded / 4;
    uint32_t words  = 2 + 1 + 1 + nstr + 1;    /* hdr + name + strlen + string + version */
    uint32_t size   = words * 4;
    sot_msg_set(m, (unsigned)(mr + 0), (uint64_t)registry);
    sot_msg_set(m, (unsigned)(mr + 1), ((uint64_t)size << 16) | 0);   /* opcode 0 = wl_registry.global */
    sot_msg_set(m, (unsigned)(mr + 2), (uint64_t)g->name);
    sot_msg_set(m, (unsigned)(mr + 3), (uint64_t)slen);
    for (uint32_t w = 0; w < nstr; ++w) {
        uint32_t word = 0;
        for (uint32_t bi = 0; bi < 4; ++bi) {
            uint32_t idx = w * 4 + bi;
            uint8_t  c   = (idx < slen) ? (uint8_t)g->iface[idx] : 0;
            word |= (uint32_t)c << (8 * bi);
        }
        sot_msg_set(m, (unsigned)(mr + 4 + w), (uint64_t)word);
    }
    sot_msg_set(m, (unsigned)(mr + 4 + nstr), (uint64_t)g->version);
    return mr + words;
}

int main(int argc, char *argv[])
{
    sot_msg_t _m = {0};
    uint64_t _len_info = 0;
    sot_cap_t listen_ep = SOTUTILS_INITIAL_EP_SLOT;
    if (argc > 1 && argv[1]) {
        sot_cap_t slot = (sot_cap_t)atol(argv[1]);
        if (slot != 0) listen_ep = slot;
    }

    printf("[wl-canary] alive · listen_ep=%lu\n",
           (unsigned long)listen_ep);

    uint32_t serial = 0;   /* monotonic · wl_callback.done serial source */

    while (1) {
        sot_msg_recv(listen_ep, &_m); _len_info = _m.len;
        sot_word_t len = _len_info;

        if (len < 2) {   /* min valid request = object id + header word */
            printf("[wl-canary] short frame len=%lu · status EPROTO\n",
                   (unsigned long)len);
            sot_msg_init(&_m, 0);
            _m.label = 71;
            _m.len = 0;
            sot_msg_reply(&_m);   /* EPROTO */
            continue;
        }

        uint32_t obj    = (uint32_t)sot_msg_get(&_m, 0);
        uint32_t hdr1   = (uint32_t)sot_msg_get(&_m, 1);
        uint16_t opcode = (uint16_t)(hdr1 & 0xFFFF);
        uint16_t size   = (uint16_t)(hdr1 >> 16);
        uint32_t arg2   = (uint32_t)sot_msg_get(&_m, 2);   /* sync/get_registry: new_id · bind: name */

        if (obj == 1 && opcode == 0) {        /* wl_display.sync(new_id) */
            uint32_t s = ++serial;
            sot_msg_init(&_m, 0);
            sot_msg_set(&_m, 0, (uint64_t)((sot_word_t)arg2));                /* wl_callback.done on new_id */
            sot_msg_set(&_m, 1, (uint64_t)(((sot_word_t)12 << 16) | 0));
            sot_msg_set(&_m, 2, (uint64_t)((sot_word_t)s));
            sot_msg_set(&_m, 3, (uint64_t)((sot_word_t)1));                   /* wl_display.delete_id(new_id) */
            sot_msg_set(&_m, 4, (uint64_t)(((sot_word_t)12 << 16) | 1));
            sot_msg_set(&_m, 5, (uint64_t)((sot_word_t)arg2));
            printf("[wl-canary] sync obj=%u new_id=%u · done serial=%u + delete_id\n",
                   obj, arg2, s);
            _m.label = 0;
            _m.len = 6;
            sot_msg_reply(&_m);
            continue;
        }

        if (obj == 1 && opcode == 1) {        /* wl_display.get_registry(new_id) */
            uint32_t registry = arg2;
            obj_add(registry, WL_REGISTRY);
            size_t mr = 0;
            sot_msg_init(&_m, 0);
            for (size_t i = 0; i < N_GLOBALS; ++i)
                mr = emit_global(&_m, mr, registry, &GLOBALS[i]);
            printf("[wl-canary] get_registry registry=%u · %u globals, %zu words\n",
                   registry, (unsigned)N_GLOBALS, mr);
            _m.label = 0;
            _m.len = mr;
            sot_msg_reply(&_m);
            continue;
        }

        /* obj != 1 · dispatch by object type */
        struct wl_obj *o = obj_find(obj);
        if (o) {
            if (o->type == WL_REGISTRY && opcode == 0) {   /* wl_registry.bind(name,iface,ver,new_id) */
                uint32_t name = arg2;             /* MR2 */
                if (len < 4) {
                    printf("[wl-canary] bind short frame len=%lu · status EPROTO\n",
                           (unsigned long)len);
                    sot_msg_init(&_m, 0);
                    _m.label = 71;
                    _m.len = 0;
                    sot_msg_reply(&_m);
                    continue;
                }
                uint32_t slen = (uint32_t)sot_msg_get(&_m, 3);
                uint32_t nstr = ((slen + 3u) & ~3u) / 4;
                if (slen > 64 || len < (sot_word_t)(4 + nstr + 2)) {
                    printf("[wl-canary] bind name=%u bad iface len=%u (frame %lu words) · status EINVAL\n",
                           name, slen, (unsigned long)len);
                    sot_msg_init(&_m, 0);
                    _m.label = 22;
                    _m.len = 0;
                    sot_msg_reply(&_m);   /* EINVAL */
                    continue;
                }
                uint32_t version = (uint32_t)sot_msg_get(&_m, 4 + nstr);
                uint32_t bound   = (uint32_t)sot_msg_get(&_m, 4 + nstr + 1);
                const struct wl_global *g = 0;
                for (size_t i = 0; i < N_GLOBALS; ++i)
                    if (GLOBALS[i].name == name) g = &GLOBALS[i];
                if (!g) {
                    printf("[wl-canary] bind name=%u UNKNOWN · status EINVAL\n", name);
                    sot_msg_init(&_m, 0);
                    _m.label = 22;
                    _m.len = 0;
                    sot_msg_reply(&_m);   /* EINVAL */
                    continue;
                }
                enum wl_otype t = (name==1) ? WL_COMPOSITOR_OBJ
                                : (name==2) ? WL_SHM
                                : (name==3) ? WL_CAPTURE_OBJ
                                : (name==4) ? WL_SEAT_OBJ : WL_NONE;
                obj_add(bound, t);
                printf("[wl-canary] bind name=%u interface=%s version=%u new_id=%u · ack\n",
                       name, g->iface, version, bound);
                /* Capture-request handling for sotos_capture (name=3) is a LATER task.
                 * For now all binds ack with an empty reply. */
                sot_msg_init(&_m, 0);
                _m.label = 0;
                _m.len = 0;
                sot_msg_reply(&_m);
                continue;
            }
        }

        printf("[wl-canary] unhandled obj=%u op=%u size=%u · status EPROTO\n",
               obj, opcode, size);
        sot_msg_init(&_m, 0);
        _m.label = 71;
        _m.len = 0;
        sot_msg_reply(&_m);   /* EPROTO */
    }
}
