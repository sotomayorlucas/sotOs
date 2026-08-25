/* Host test: cc -I include src/test/bytepipe_frame_unit/bytepipe_frame_unit.c -o /tmp/bpf && /tmp/bpf */
#include <sotnet/bytepipe_frame.h>
#include <stdio.h>
#include <assert.h>
int main(void) {
    static bytepipe_ring_t ring;
    bytepipe_producer_init(&ring);
    uint32_t rd = 0;
    bytepipe_frame_hdr_t h; uint8_t buf[256];
    /* interleave two conns */
    assert(bytepipe_push_frame(&ring, 7, 80, (const uint8_t*)"AAAA", 4) == 12);
    assert(bytepipe_push_frame(&ring, 9, 22, (const uint8_t*)"BBBBBB", 6) == 14);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 7 && h.local_port == 80 && h.len == 4 && memcmp(buf,"AAAA",4)==0);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 9 && h.local_port == 22 && h.len == 6 && memcmp(buf,"BBBBBB",6)==0);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);   /* empty */
    /* partial frame: push a header claiming 100 payload, expect 0 until complete */
    uint32_t w_save = ring.w;
    bytepipe_frame_hdr_t ph = { 5, 80, 100 };
    bytepipe_push(&ring, (const uint8_t*)&ph, BYTEPIPE_FRAME_HDR_SZ);    /* header only */
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);   /* incomplete */
    assert(rd == w_save);                               /* cursor NOT advanced */

    /* --- known-gaps §5m · a header we cannot use must RESYNC, not wedge. ---
     *
     * Both of these used to `return 0` without touching the cursor, so the
     * same unusable header was re-read on every future call and the ring
     * stopped delivering frames for the rest of the boot, silently. It is
     * reachable straight from the lap handler above: a lap resets the cursor
     * to an arbitrary byte offset, which will almost never be a frame
     * boundary, so the next header is whatever bytes are there.
     *
     * The assertion that matters is not "returns 0" — it did that before. It
     * is that the ring is USABLE AFTERWARDS. */
    bytepipe_producer_init(&ring); rd = 0;
    bytepipe_frame_hdr_t bad = { 3, 22, BYTEPIPE_DATA_BYTES + 1 };       /* impossible length */
    bytepipe_push(&ring, (const uint8_t*)&bad, BYTEPIPE_FRAME_HDR_SZ);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 0);
    assert(rd == ring.w);                               /* resynchronised, not parked */
    assert(bytepipe_push_frame(&ring, 11, 22, (const uint8_t*)"CCCC", 4) == BYTEPIPE_FRAME_HDR_SZ + 4);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);   /* ring still works */
    assert(h.conn_id == 11 && h.len == 4 && memcmp(buf, "CCCC", 4) == 0);

    /* Same shape when the frame is simply too big for THIS caller's buffer. */
    bytepipe_producer_init(&ring); rd = 0;
    assert(bytepipe_push_frame(&ring, 12, 22, (const uint8_t*)"DDDDDDDD", 8) == BYTEPIPE_FRAME_HDR_SZ + 8);
    uint8_t tiny[4];
    assert(bytepipe_pull_frame(&ring, &rd, &h, tiny, sizeof tiny) == 0);
    assert(rd == ring.w);                               /* resynchronised */
    assert(bytepipe_push_frame(&ring, 13, 22, (const uint8_t*)"EE", 2) == BYTEPIPE_FRAME_HDR_SZ + 2);
    assert(bytepipe_pull_frame(&ring, &rd, &h, buf, sizeof buf) == 1);
    assert(h.conn_id == 13 && h.len == 2);

    fprintf(stderr, "bytepipe_frame_unit OK\n");
    return 0;
}
