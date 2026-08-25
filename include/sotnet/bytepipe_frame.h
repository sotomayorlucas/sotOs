/* sotOs · N2-T · length-prefixed, conn-tagged frames over a bytepipe_ring_t.
 * A frame = [hdr (8B)][len payload bytes], pushed as ONE contiguous run so the
 * ring's release-published `w` only exposes complete frames. The consumer
 * deframes safely: it never advances its read cursor past a partial frame. */
#ifndef SOTNET_BYTEPIPE_FRAME_H
#define SOTNET_BYTEPIPE_FRAME_H
#include <sotnet/bytepipe.h>
#include <stdint.h>
#include <string.h>

/* RESERVED local_port range: 0xFF00-0xFFFF are NOT real listen ports (real
 * response_profiles listen on 22/80/443). They are reserved as in-band control markers
 * carried on the existing inbound rings (e.g. BYTEPIPE_PORT_SHELL_START/EOF/KILL
 * in include/sotnet/bytepipe.h). A frame whose local_port is in this range is a
 * control signal, never wire data — the consumer must NOT tcp_send it. */
typedef struct {
    uint16_t conn_id;     /* accepted-conn id this frame belongs to (0 = invalid) */
    uint16_t local_port;  /* listen port the adversary hit (host order; for N2-R) */
    uint32_t len;         /* payload bytes following this header */
} bytepipe_frame_hdr_t;   /* 8 bytes */

#define BYTEPIPE_FRAME_HDR_SZ ((uint32_t)sizeof(bytepipe_frame_hdr_t))

/* Push one frame (header+payload) as a single ring push so `w` publishes the
 * whole frame atomically. Returns bytes pushed (0 if it would not fit). */
static inline uint32_t bytepipe_push_frame(bytepipe_ring_t *r, uint16_t conn_id,
                                           uint16_t local_port,
                                           const uint8_t *payload, uint32_t len)
{
    if (BYTEPIPE_FRAME_HDR_SZ + len > BYTEPIPE_DATA_BYTES) return 0; /* too big */
    static uint8_t stage[BYTEPIPE_DATA_BYTES];
    bytepipe_frame_hdr_t h = { conn_id, local_port, len };
    memcpy(stage, &h, BYTEPIPE_FRAME_HDR_SZ);
    if (len && payload) memcpy(stage + BYTEPIPE_FRAME_HDR_SZ, payload, len);
    return bytepipe_push(r, stage, BYTEPIPE_FRAME_HDR_SZ + len);
}

/* Pull one complete frame into out_hdr/out_buf. Returns 1 if a frame was
 * dequeued, 0 if none complete yet (cursor left untouched on a partial frame).
 * Single-consumer: *rd is the caller's private read cursor. */
static inline int bytepipe_pull_frame(bytepipe_ring_t *r, uint32_t *rd,
                                      bytepipe_frame_hdr_t *out_hdr,
                                      uint8_t *out_buf, uint32_t out_max)
{
    uint32_t w = __atomic_load_n(&r->w, __ATOMIC_ACQUIRE);
    uint32_t avail = w - *rd;                          /* unsigned wrap-safe */
    if (avail > BYTEPIPE_DATA_BYTES) {                 /* producer lapped us */
        *rd = w - BYTEPIPE_DATA_BYTES; avail = BYTEPIPE_DATA_BYTES;
    }
    if (avail < BYTEPIPE_FRAME_HDR_SZ) return 0;        /* no full header yet */
    bytepipe_frame_hdr_t h;
    for (uint32_t i = 0; i < BYTEPIPE_FRAME_HDR_SZ; ++i)
        ((uint8_t *)&h)[i] = r->data[(*rd + i) % BYTEPIPE_DATA_BYTES];
    /* known-gaps §5m · a header we cannot use must RESYNCHRONISE, not spin.
     *
     * These two used to `return 0` without touching *rd, and the comment said
     * "skip" — but not advancing the cursor means the very same header is
     * re-read on every future call. The ring wedges PERMANENTLY, in total
     * silence: no frame ever comes out again, nothing is logged, and the
     * producer keeps writing into a pipe nobody drains.
     *
     * It is reachable, and by the path directly above: on a lap, *rd is reset
     * to an ARBITRARY byte offset (w - BYTEPIPE_DATA_BYTES), which will almost
     * never land on a frame boundary — so the next header read is whatever
     * bytes happen to be there. If that garbage length exceeds the ring, the
     * old code wedged the inbound path for the rest of the boot. The lap
     * handler was written to survive loss; it could instead cause a stall.
     *
     * Recovery: jump to the producer's cursor. That drops whatever was
     * buffered, which is honest — after a lap the buffered bytes are already
     * an unknown mixture — and the next frame written lands on a boundary we
     * agree on. Lossy and recoverable beats intact and stuck.
     *
     * NOT LOGGED here on purpose: this is a header shared by both sides of
     * every ring, and the consumer's mapping is READ-ONLY (see bytepipe.h),
     * so it cannot record the event in the ring it reads. A caller that wants
     * it counted can save *rd across the call — a cursor that jumped without a
     * frame coming out is exactly this resynchronisation — and report it
     * through the back-channel on the ring it owns (bytepipe_note_peer_loss). */
    if (h.len > BYTEPIPE_DATA_BYTES) { *rd = w; return 0; }   /* corrupt · resync */
    if (avail < BYTEPIPE_FRAME_HDR_SZ + h.len) return 0;/* payload incomplete · wait (correct) */
    if (h.len > out_max) { *rd = w; return 0; }         /* unusable for this caller · resync */
    for (uint32_t i = 0; i < h.len; ++i)
        out_buf[i] = r->data[(*rd + BYTEPIPE_FRAME_HDR_SZ + i) % BYTEPIPE_DATA_BYTES];
    *rd += BYTEPIPE_FRAME_HDR_SZ + h.len;               /* commit only when complete */
    if (out_hdr) *out_hdr = h;
    return 1;
}
#endif
