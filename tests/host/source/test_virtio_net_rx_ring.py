#!/usr/bin/env python3
"""The receive ring of virtio-net (include/sotfs/virtio_ring.h) against a device model.

The driver used to find frames by scanning its buffers for an ethertype.  It consumes the
used ring now, and this is the part of that which fails in silence: ring offsets for the
queue size the device picks, free-running 16-bit indices, recycling, and a device that
writes an entry it should not.  The model below is a device, not a mirror of the driver:
it takes buffers in the order they were made available and completes them in that order.

Compiled for the host under ASan/UBSan.  The mutant (the driver trusting the device's
id/len) must be caught, or the bounds check is not being tested.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[3]

HARNESS = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sotfs/virtio_ring.h>

#define NBUFS 32
#define BUF   1536
#define HDR   10

static int checks, failed;
#define CHECK(c, what) do { checks++; if (!(c)) { failed++; printf("  FAIL · %s (line %d)\n", what, __LINE__); } } while (0)

/* ---- the device: it owns the avail ring's read side and the used ring's write side ---- */
struct dev { uint8_t *ring; uint16_t q; uint16_t avail_seen, used_idx; uint8_t (*bufs)[BUF]; };

static int dev_has_buffer(const struct dev *d)
{
    uint16_t avail_idx;
    memcpy(&avail_idx, d->ring + vring_avail_off(d->q) + 2, 2);
    return avail_idx != d->avail_seen;
}

/* deliver one frame of `n` bytes filled with `tag`; -1 if the driver left no buffer */
static int dev_rx(struct dev *d, const uint8_t *frame, uint32_t n)
{
    uint16_t id;
    uint32_t e[2];
    if (!dev_has_buffer(d)) return -1;
    memcpy(&id, d->ring + vring_avail_off(d->q) + 4 + 2 * (d->avail_seen % d->q), 2);
    d->avail_seen++;
    assert(id < NBUFS);
    memset(d->bufs[id], 0, HDR);
    memcpy(d->bufs[id] + HDR, frame, n);
    e[0] = id; e[1] = HDR + n;
    memcpy(d->ring + vring_used_off(d->q) + 4 + 8 * (d->used_idx % d->q), e, 8);
    d->used_idx++;
    memcpy(d->ring + vring_used_off(d->q) + 2, &d->used_idx, 2);
    return id;
}

/* an entry no honest device writes */
static void dev_forge(struct dev *d, uint32_t id, uint32_t len)
{
    uint32_t e[2] = { id, len };
    memcpy(d->ring + vring_used_off(d->q) + 4 + 8 * (d->used_idx % d->q), e, 8);
    d->used_idx++;
    memcpy(d->ring + vring_used_off(d->q) + 2, &d->used_idx, 2);
}

/* ---- the driver's loop, as storage_virtio_net.c runs it ---- */
static long drv_poll(struct vring_rx *r, uint8_t (*bufs)[BUF], uint8_t *out, size_t max)
{
    for (;;) {
        uint32_t id = 0, len = 0;
        int got = vring_rx_take(r, &id, &len);
        size_t n = 0;
        if (got == VRING_RX_NONE) return -1;
        if (got == VRING_RX_BAD) { if (id < NBUFS) vring_rx_give(r, (uint16_t)id); continue; }
        if (len > HDR) {
            n = vring_eth_frame_len(bufs[id] + HDR, len - HDR);
            if (n > max) n = max;
            memcpy(out, bufs[id] + HDR, n);        /* ASan sees a len the check let through */
        }
        vring_rx_give(r, (uint16_t)id);
        if (n == 0) continue;
        return (long)n;
    }
}

static void frame_of(uint8_t *f, uint32_t n, uint32_t seq, uint16_t ethertype)
{
    for (uint32_t i = 0; i < n; i++) f[i] = (uint8_t)(seq * 31 + i);
    f[12] = (uint8_t)(ethertype >> 8); f[13] = (uint8_t)ethertype;
    memcpy(f + 14, &seq, 4);
}

static void run(uint16_t q)
{
    size_t bytes = vring_bytes(q);
    uint8_t *ring = calloc(1, bytes);              /* exact size: a wrong offset is an ASan report */
    uint8_t (*bufs)[BUF] = calloc(NBUFS, BUF);
    struct vring_rx r;
    struct dev d = { ring, q, 0, 0, bufs };
    uint8_t f[1514], out[1514];
    uint32_t sent = 0, got = 0;

    printf("queue of %u entries · ring of %zu bytes\n", q, bytes);
    CHECK(vring_rx_init(&r, ring, q, NBUFS, BUF) == 0, "a power-of-two queue is accepted");
    for (uint16_t i = 0; i < NBUFS; i++) vring_rx_give(&r, i);
    CHECK(drv_poll(&r, bufs, out, sizeof out) == -1, "nothing received yet");

    /* 1 · order and length survive recycling, far past the 16-bit wrap of both indices */
    int order_ok = 1, len_ok = 1, starved = 0;
    for (uint32_t round = 0; round < 30000u; round++) {
        uint32_t burst = 1 + round % 7;            /* 1..7 frames between two polls */
        for (uint32_t k = 0; k < burst; k++) {
            uint32_t n = 60 + (sent * 37) % 1400;
            frame_of(f, n, sent, 0x86DD);          /* not IPv4/ARP: the length can only come from the ring */
            if (dev_rx(&d, f, n) < 0) starved++;
            sent++;
        }
        for (;;) {
            long n = drv_poll(&r, bufs, out, sizeof out);
            uint32_t seq;
            if (n < 0) break;
            memcpy(&seq, out + 14, 4);
            if (seq != got) order_ok = 0;
            if ((uint32_t)n != 60 + (got * 37) % 1400) len_ok = 0;
            got++;
        }
    }
    CHECK(sent > 65536 + 1000, "the run crosses the 16-bit wrap");
    CHECK(starved == 0, "the device never ran out of buffers: every one was recycled");
    CHECK(got == sent, "every frame delivered exactly once");
    CHECK(order_ok, "frames come out in the order the device completed them");
    CHECK(len_ok, "each frame has the length the device reported");
    CHECK(vring_rx_pending(&r) == 0, "nothing pending after the drain");

    /* 2 · a full burst: all buffers in flight, then drained in order */
    for (uint32_t k = 0; k < NBUFS; k++) { frame_of(f, 64, 1000 + k, 0x86DD); CHECK(dev_rx(&d, f, 64) >= 0, "buffer for the burst"); }
    frame_of(f, 64, 9999, 0x86DD);
    CHECK(dev_rx(&d, f, 64) == -1, "frame 33 has no buffer: the device must wait, not overwrite");
    CHECK(vring_rx_pending(&r) == NBUFS, "the burst is all pending");
    for (uint32_t k = 0; k < NBUFS; k++) {
        uint32_t seq = 0;
        long n = drv_poll(&r, bufs, out, sizeof out);
        memcpy(&seq, out + 14, 4);
        CHECK(n == 64 && seq == 1000 + k, "burst frame in order");
    }

    /* 3 · short frames: the padding is not the packet */
    memset(f, 0, sizeof f);
    f[12] = 0x08; f[13] = 0x06;                    /* ARP, padded to 60 on the wire */
    dev_rx(&d, f, 60);
    CHECK(drv_poll(&r, bufs, out, sizeof out) == 42, "ARP is 42 bytes, not its padding");
    f[12] = 0x08; f[13] = 0x00; f[14] = 0x45; f[16] = 0; f[17] = 40;   /* IPv4 total length 40 */
    dev_rx(&d, f, 60);
    CHECK(drv_poll(&r, bufs, out, sizeof out) == 54, "IPv4 is 14 + total length");
    f[16] = 0xFF; f[17] = 0xFF;                    /* a total length beyond the frame: the ring's length wins */
    dev_rx(&d, f, 60);
    CHECK(drv_poll(&r, bufs, out, sizeof out) == 60, "an IPv4 length past the frame never extends it");
    f[16] = 0; f[17] = 4;                          /* shorter than an IP header: not believed */
    dev_rx(&d, f, 60);
    CHECK(drv_poll(&r, bufs, out, sizeof out) == 60, "an impossible IPv4 length is ignored");
    frame_of(f, 1514, 7, 0x86DD);
    dev_rx(&d, f, 1514);
    CHECK(drv_poll(&r, bufs, out, 100) == 100, "a frame longer than the caller's buffer is cut to it");
    dev_rx(&d, f, 0);                              /* header only */
    frame_of(f, 80, 8, 0x86DD);
    dev_rx(&d, f, 80);
    CHECK(drv_poll(&r, bufs, out, sizeof out) == 80, "a header-only entry is skipped and its buffer recycled");

    /* 4 · entries a device should never write */
    uint32_t bad0 = r.bad;
    dev_forge(&d, NBUFS + 5, 64);                  /* a descriptor we never gave */
    dev_forge(&d, 0xFFFFFFFFu, 64);
    dev_forge(&d, 3, BUF + 1);                     /* more bytes than the buffer has */
    dev_forge(&d, 3, 0x7FFFFFFFu);
    CHECK(drv_poll(&r, bufs, out, sizeof out) == -1, "forged entries deliver nothing");
    CHECK(r.bad - bad0 == 4, "and each one is counted");
    CHECK(vring_rx_pending(&r) == 0, "they are consumed, not left to block the ring");
    frame_of(f, 90, 9, 0x86DD);
    CHECK(dev_rx(&d, f, 90) >= 0 && drv_poll(&r, bufs, out, sizeof out) == 90, "the ring still works afterwards");

    free(bufs); free(ring);
}

int main(void)
{
    struct vring_rx r;
    uint8_t x[16];

    CHECK(vring_avail_off(256) == 4096 && vring_used_off(256) == 8192 && vring_bytes(256) == 12288,
          "QEMU's 256 entries: avail at one page, used at two, three pages in all");
    CHECK(vring_used_off(8) == 4096, "8 entries: the used ring is the second page (what the old comment computed)");
    CHECK(vring_bytes(1024) == 32768, "1024 entries need eight pages: the driver must refuse them, not map three");
    CHECK(vring_rx_init(&r, x, 0, 1, 1) != 0, "a queue of 0 entries is refused");
    CHECK(vring_rx_init(&r, x, 24, 8, 1) != 0, "a size that is not a power of two is refused");
    CHECK(vring_rx_init(&r, x, 16, 32, 1) != 0, "more buffers than entries is refused");
    CHECK(vring_rx_init(&r, NULL, 16, 8, 1) != 0, "no mapping is refused");
    run(256);
    run(32);                                       /* the queue exactly full of our buffers */
    run(1024);
    printf("%d checks, %d failed\n", checks, failed);
    return failed != 0;
}
'''


def build_and_run(tmp, extra, name):
    src = Path(tmp) / "harness.c"
    src.write_text(HARNESS)
    exe = Path(tmp) / name
    subprocess.check_call(
        ["cc", "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=undefined", f"-I{root / 'include'}", *extra, str(src), "-o", str(exe)])
    return subprocess.run([str(exe)], capture_output=True, text=True)


with tempfile.TemporaryDirectory() as tmp:
    good = build_and_run(tmp, [], "good")
    sys.stdout.write(good.stdout)
    if good.returncode != 0:
        sys.stderr.write(good.stderr)
        sys.exit("virtio-net rx ring: FAIL")

    mutant = build_and_run(tmp, ["-DMUT_VRING_TRUST_DEVICE"], "mutant")
    if mutant.returncode == 0:
        sys.stdout.write(mutant.stdout)
        sys.exit("virtio-net rx ring: the mutant that trusts the device's id/len was NOT detected")
    print("mutant MUT_VRING_TRUST_DEVICE detected (exit %d)" % mutant.returncode)

    # The driver must be using the ring, not scanning buffers for an ethertype.
    drv = (root / "src/sotfs/storage_virtio_net.c").read_text()
    assert "vring_rx_take(&g_vn_rx" in drv and "vring_rx_give(&g_vn_rx" in drv, "driver does not consume the used ring"
    assert "if (ethertype == 0) continue;" not in drv, "the ethertype scan is back"

print("virtio-net rx ring: PASS")
