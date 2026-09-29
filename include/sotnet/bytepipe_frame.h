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
/* Magic with the version folded in · the low byte is the format version.
 *
 * Not here for the lap -- the lap fix below closes that by itself -- but to make
 * the "payload incomplete" branch DECIDABLE. Without it, `avail < HDR + len`
 * cannot tell a legitimately partial frame from a garbage length, so a
 * plausible-but-large len PARKS the ring until enough bytes arrive to fabricate
 * a frame out of them. With it, a header that does not validate resynchronises
 * on the spot.
 *
 * It is also the safety net for the assumption the lap fix rests on: that every
 * observable `w` is a frame boundary. That holds today because the only writers
 * of the framed rings are bytepipe_push_frame (verified: no raw bytepipe_push
 * against in_c2p or in_p2c anywhere in src/), but it is an invariant a future
 * raw push -- or a hot producer re-init, which resets w to 0 -- would break in
 * silence. */
#define BYTEPIPE_FRAME_MAGIC  0xB17E9001u   /* 'bytepipe' frame, version 01 */
#define BYTEPIPE_FRAME_VER    ((uint8_t)(BYTEPIPE_FRAME_MAGIC & 0xFFu))

typedef struct {
    uint32_t magic;       /* BYTEPIPE_FRAME_MAGIC · version in the low byte */
    uint16_t hcrc;        /* CRC16 of the OTHER 14 bytes · see below */
    uint16_t conn_id;     /* accepted-conn id this frame belongs to (0 = invalid) */
    uint16_t local_port;  /* listen port the adversary hit (host order; for N2-R) */
    uint16_t _rsvd;       /* keeps the struct 16 bytes and 4-byte aligned */
    uint32_t len;         /* payload bytes following this header */
} bytepipe_frame_hdr_t;   /* 16 bytes */

#define BYTEPIPE_FRAME_HDR_SZ ((uint32_t)sizeof(bytepipe_frame_hdr_t))

/* CRC16 of the HEADER ONLY, and deliberately not of the payload.
 *
 * The header is what gets MISREAD; the payload is not. Checksumming 16 bytes is
 * O(1) per frame -- a constant ~150 cycles regardless of size -- while
 * checksumming the payload would put a pass over every byte on the path each
 * keystroke and every byte of shell output already takes, to protect bytes that
 * no misparse can reach. The discrimination that buys is 16 bits on top of the
 * magic's 32: combined, a random 16-byte window validates with probability
 * 2^-48.
 *
 * CRC-16/CCITT-FALSE, table-free: 16 bytes is too few for a table to pay for
 * its own cache line. */
static inline uint16_t bytepipe_hdr_crc(const bytepipe_frame_hdr_t *h)
{
    const uint8_t *p = (const uint8_t *)h;
    uint16_t crc = 0xFFFFu;
    for (uint32_t i = 0; i < BYTEPIPE_FRAME_HDR_SZ; ++i) {
        /* Skip the crc field itself (bytes 4..5) so the value is computable
         * both when writing it and when checking it. */
        uint8_t b = (i == 4u || i == 5u) ? 0u : p[i];
        crc ^= (uint16_t)b << 8;
        for (int k = 0; k < 8; ++k)
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u)
                                  : (uint16_t)(crc << 1);
    }
    return crc;
}

/* Does this look like a header we wrote?  magic + version + header CRC. */
static inline int bytepipe_hdr_valid(const bytepipe_frame_hdr_t *h)
{
    if (h->magic != BYTEPIPE_FRAME_MAGIC) return 0;
    return h->hcrc == bytepipe_hdr_crc(h);
}

/* Push one frame (header+payload) as a single ring push so `w` publishes the
 * whole frame atomically. Returns bytes pushed (0 if it would not fit). */
static inline uint32_t bytepipe_push_frame(bytepipe_ring_t *r, uint16_t conn_id,
                                           uint16_t local_port,
                                           const uint8_t *payload, uint32_t len)
{
    if (BYTEPIPE_FRAME_HDR_SZ + len > BYTEPIPE_DATA_BYTES) return 0; /* too big */
    static uint8_t stage[BYTEPIPE_DATA_BYTES];
    bytepipe_frame_hdr_t h = { BYTEPIPE_FRAME_MAGIC, 0u, conn_id, local_port, 0u, len };
    h.hcrc = bytepipe_hdr_crc(&h);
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
        /* RESYNC TO `w`, NOT TO w - BYTEPIPE_DATA_BYTES.
         *
         * This one line is the root cause of every invented frame, and it is
         * the whole reason the header below needed a magic and a CRC to defend
         * against. `w - BYTEPIPE_DATA_BYTES` is an ARBITRARY byte offset that
         * will almost never land on a frame boundary, so the next header read
         * is whatever bytes happen to sit there -- and if that garbage length
         * happens to be plausible, a frame gets delivered with whatever conn_id
         * those bytes contained.
         *
         * `w` IS a frame boundary on these rings, and demonstrably so: in_c2p
         * and in_p2c are the only rings that carry frames, both producers write
         * exclusively through bytepipe_push_frame, and that does ONE
         * bytepipe_push of header+payload whose release-store publishes `w`
         * only after the bytes are down. Every value of `w` a consumer can
         * observe is therefore a sum of whole frames. (Verified: no raw
         * bytepipe_push against either ring exists in src/.)
         *
         * And this costs nothing real. After a lap the buffered bytes are
         * already an unknown mixture, so keeping the "newest 64 KiB" of them was
         * never salvage -- it was 64 KiB of material to misparse. Today the
         * garbage header fails the length check 99.9985% of the time and the
         * line below resyncs to `w` on the very next call, so the effective
         * behaviour ALREADY is "jump to w", just with a 1.5e-5 chance of
         * fabricating a frame first. This makes deterministic what was already
         * the common case. */
        *rd = w;
        return 0;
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
    /* A header that does not validate is not ours · resync rather than guess.
     *
     * Checked BEFORE the length, and that ordering is the point: without the
     * magic, "avail < HDR + len" below cannot tell a legitimately partial frame
     * from a garbage length, so a plausible-but-large len PARKS the ring until
     * enough bytes accumulate to fabricate a frame out of them. With it, the
     * question is decided here and the wait below only ever means what it
     * says. */
    if (!bytepipe_hdr_valid(&h)) { *rd = w; return 0; }       /* not a frame · resync */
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
