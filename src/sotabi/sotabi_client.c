#include <sot/ipc.h>
/*
 * sotabi · native client helpers (M4) — the native runtime's IPC to truth-core.
 *
 * Thin wrappers over sot_Call that implement the formal sotabi envelope
 * (request MR0=op, reply MR0=status).  A native binary links this instead of
 * hand-rolling the IPC, so the wire format lives in ONE place shared with orch's
 * server via include/sotabi/{proto,wire}.h.
 */
#include <sotabi/client.h>
#include <sotabi/proto.h>
#include <sotabi/wire.h>

int sotabi_hello(sot_cap_t ep, uint32_t *out_version)
{
    sot_msg_t _m = {0};
    sot_msg_init(&_m, 0);
    sot_msg_set(&_m, 0, (uint64_t)(SOTABI_OP_HELLO));
    _m.label = 0;
    _m.len = 1;
    sot_msg_call(ep, &_m);
    int status = (int)sot_msg_get(&_m, 0);
    uint32_t ver = (uint32_t)sot_msg_get(&_m, 1);
    if (out_version) *out_version = ver;
    if (status != SOTABI_OK) return -status;
    if (ver != SOTABI_VERSION) return -SOTABI_E_BADVER;
    return SOTABI_OK;
}

int sotabi_stats(sot_cap_t ep, uint32_t *out_sessions, uint32_t *out_procs)
{
    sot_msg_t _m = {0};
    sot_msg_init(&_m, 0);
    sot_msg_set(&_m, 0, (uint64_t)(SOTABI_OP_STATS));
    _m.label = 0;
    _m.len = 1;
    sot_msg_call(ep, &_m);
    int status = (int)sot_msg_get(&_m, 0);
    if (out_sessions) *out_sessions = (uint32_t)sot_msg_get(&_m, 1);
    if (out_procs)    *out_procs    = (uint32_t)sot_msg_get(&_m, 2);
    return (status != SOTABI_OK) ? -status : SOTABI_OK;
}

int sotabi_render_stream(sot_cap_t ep,
                         void (*emit)(const char *chunk, int nbytes, void *ctx),
                         void *ctx)
{
    sot_msg_t _m = {0};
    int off = 0;
    for (;;) {
        sot_msg_init(&_m, 0);
        sot_msg_set(&_m, 0, (uint64_t)(SOTABI_OP_RENDER_PULL));
        sot_msg_set(&_m, 1, (uint64_t)((sot_word_t)off));
        _m.label = 0;
        _m.len = 2;
        sot_msg_call(ep, &_m);
        int status = (int)sot_msg_get(&_m, 0);
        if (status != SOTABI_OK) break;
        int n = (int)sot_msg_get(&_m, 1);
        if (n <= 0) break;                       /* end of stream */
        if (n > SOTABI_CHUNK_BYTES) n = SOTABI_CHUNK_BYTES;

        /* Reply payload starts at MR2; the wire codec packs from word 0, so copy
         * MR2.. into a word buffer for sotabi_unpack_chunk. */
        uint64_t words[SOTABI_CHUNK_WORDS];
        int nwords = (n + 7) / 8;
        for (int w = 0; w < nwords; ++w) words[w] = (uint64_t)sot_msg_get(&_m, 2 + w);

        char chunk[SOTABI_CHUNK_BYTES + 1];
        sotabi_unpack_chunk(words, n, chunk);
        chunk[n] = '\0';
        if (emit) emit(chunk, n, ctx);
        off += n;
    }
    return off;
}
