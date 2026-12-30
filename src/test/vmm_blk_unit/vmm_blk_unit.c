/* Host unit · the monitor's own disks (sotkernel/root/vmm_blk.c): the client of a legacy virtio-blk device, against a device made here.
 *
 * vmm_blk.c is compiled INTO this file behind a vmm.h that is this file's.  sot_obj() is the kernel it asks: the I/O ports are a PCI bus
 * with two such disks among other devices, and the DMA frame is a heap block whose "physical" address is a number of this file, so an
 * address the device is given is checked against it before it is followed.  The device reads the queue as the specification says and
 * refuses what a real one would: a descriptor outside the frame, a direction that is not the request's, an unaligned length.
 *
 *   finding them      the two disks in bus order, whatever sits between them; a second that is not there; a queue too big;
 *   moving sectors    reads and writes from one sector to the whole disk, compared with the image and with a copy of it: a write
 *                     changes what it names and nothing else; sector numbers over 32 bits;
 *   what fails        what does not fit is refused whole, also when the sum wraps; an error of the device reaches the caller; a
 *                     device that does not answer is given up on.
 *
 * Found with it and fixed: the bound was compared as a sum, so a sector number near 2^64 passed it.
 * -DMUT_BLK_NO_BOUND, -DMUT_BLK_ONE_CHUNK, -DMUT_BLK_STATUS_IGNORED and -DMUT_BLK_LBA_32BIT must each make it die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
enum { SOT_ROOT_IOPORT_SLOT = 1000, SOT_ROOT_UNTYPED_SLOT = 1001, SOT_CNODE_SELF = 0, SOT_T_FRAME = 1, SOT_R = 1, SOT_W = 2,
       SOT_OBJ_IOPORT_OUT = 1, SOT_OBJ_IOPORT_IN, SOT_OBJ_ARENA, SOT_OBJ_RETYPE, SOT_OBJ_MAP, SOT_OBJ_FRAME_ADDR };
static uint8_t *frames;						/* where the DMA frames of both units are "mapped" */
#define DMA_VA ((uint64_t)(uintptr_t)frames)
#define FRAMES_LEN (2 * 0x100000ULL)
#define PA(unit) (0x1230000ULL + (unit) * 0x40000ULL)		/* what the kernel says their physical address is */
#define FRAME_BYTES (16 * 4096ULL)
static uint64_t tsc_hz = 1000, clock_;
static uint64_t rdtsc(void) { return clock_++; }
static int64_t sot_obj(int op, uint64_t a, uint64_t b, uint64_t c, uint64_t d);
#include "../../../sotkernel/root/vmm_blk.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-blk-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

/* ---- the bus: disks in slots 4 and 9, a network card and a modern-only disk between them */
static struct dev { uint32_t id, io; uint64_t cap; uint8_t *img; uint16_t qsize, seen; uint32_t pfn, cmd; uint8_t status; } D[2];
static int second = 1, dead, fail_next;
static uint64_t far_lba;					/* a disk bigger than the heap: from here on, the first sectors of the image; before it, others */
static uint32_t cf8;
static unsigned long notified;

static uint32_t
cfg(unsigned slot, unsigned off)
{
	const int u = slot == 4 ? 0 : slot == 9 && second ? 1 : -1;

	if (u < 0) return off == 0 ? (slot == 6 ? 0x10001AF4u : slot == 7 ? 0x10421AF4u : 0xFFFFFFFFu) : 0;
	return off == 0 ? 0x10011AF4u : off == 4 ? D[u].cmd : off == 0x10 ? D[u].io | 1 : 0;
}

/* a descriptor's bytes, if they are all in that unit's frame */
static uint8_t *
dma(int u, uint64_t pa, uint64_t n)
{
	CHECK(pa >= PA(u) && n <= FRAME_BYTES && pa - PA(u) <= FRAME_BYTES - n);
	return frames + (uint64_t)u * 0x100000 + (pa - PA(u));
}

static void
serve(int u)
{
	struct dev *d = &D[u];
	uint8_t *q = dma(u, (uint64_t)d->pfn << 12, 3 * 4096);
	const uint64_t avail = d->qsize * 16ull, used = (avail + 6 + 2 * d->qsize + 4095) & ~4095ull;
	uint16_t idx, *av = (uint16_t *)(void *)(q + avail);
	uint32_t *us = (uint32_t *)(void *)(q + used);

	CHECK(d->status == 7 && (d->cmd & 5) == 5);				/* driver ready, bus master */
	memcpy(&idx, av + 1, 2);
	while (d->seen != idx) {
		const unsigned head = av[2 + d->seen % d->qsize];
		struct { uint64_t pa; uint32_t len; uint16_t flags, next; } t[3];

		for (unsigned i = 0, at = head; i < 3; i++) {
			memcpy(&t[i], q + at * 16, 16);
			CHECK((t[i].flags & 1) == (i < 2));
			at = t[i].next;
		}
		uint32_t h[4]; memcpy(h, dma(u, t[0].pa, 16), 16);
		const uint64_t lba = h[2] | (uint64_t)h[3] << 32;
		CHECK(t[0].len == 16 && !(t[0].flags & 2) && t[2].len == 1 && (t[2].flags & 2) && t[1].len && t[1].len % 512 == 0);
		CHECK(h[0] <= 1 && ((t[1].flags & 2) != 0) == (h[0] == 0));		/* the device writes what is read */
		CHECK(lba + t[1].len / 512 <= d->cap);				/* it was not asked past its end */
		uint8_t *img = d->img + (lba >= far_lba ? lba - far_lba : far_lba != ~0ULL ? lba + 100 : lba) * 512, *buf = dma(u, t[1].pa, t[1].len);
		uint8_t st = 0;
		if (fail_next) { fail_next = 0; st = 1; memset(buf, 0xEE, h[0] ? 0 : t[1].len); }
		else if (h[0]) memcpy(img, buf, t[1].len); else memcpy(buf, img, t[1].len);
		*dma(u, t[2].pa, 1) = st;
		us[1 + 2 * (d->seen % d->qsize)] = head;
		d->seen++;
		((uint16_t *)(void *)us)[1] = d->seen;
	}
}

static int64_t
sot_obj(int op, uint64_t a, uint64_t b, uint64_t c, uint64_t v)
{
	if (op == SOT_OBJ_ARENA) return 1;
	if (op == SOT_OBJ_RETYPE || op == SOT_OBJ_MAP) return 0;
	if (op == SOT_OBJ_FRAME_ADDR) return (int64_t)PA((a - S_DMA) / 2);
	const uint32_t port = (uint32_t)b;
	if (port == 0xCF8) { cf8 = (uint32_t)v; return 0; }
	if (port == 0xCFC) {
		if (op == SOT_OBJ_IOPORT_IN) return cfg(cf8 >> 11 & 31, cf8 & 0xFC);
		if ((cf8 & 0xFC) == 4) D[(cf8 >> 11 & 31) == 9].cmd = (uint32_t)v;
		return 0;
	}
	for (int u = 0; u < 2; u++) {
		if (port < D[u].io || port >= D[u].io + 0x40) continue;
		const uint32_t r = port - D[u].io;
		if (op == SOT_OBJ_IOPORT_IN)
			return r == 0x0C ? D[u].qsize : r == 0x14 ? (int64_t)(D[u].cap & 0xFFFFFFFF) : r == 0x18 ? (int64_t)(D[u].cap >> 32) : 0;
		if (r == 0x12) { D[u].status = (uint8_t)v; if (v == 0) D[u].seen = 0; }
		if (r == 0x08) D[u].pfn = (uint32_t)v;
		if (r == 0x10) { notified++; if (!dead) serve(u); }
		CHECK(c == (r == 0x12 ? 1 : r == 0x0E || r == 0x10 ? 2 : 4));
		return 0;
	}
	return -1;
}

#define SECTS 300u						/* more than four of the client's transfers */
static uint8_t buf[SECTS * 512], was[SECTS * 512];

static void
start(void)
{
	memset(B, 0, sizeof B);
	memset(frames, 0, FRAMES_LEN);
	for (int u = 0; u < 2; u++) { D[u].io = 0xC000 + (uint32_t)u * 0x100; D[u].cap = SECTS; D[u].qsize = 128; D[u].cmd = D[u].status = 0; D[u].seen = 0; }
	second = 1; dead = fail_next = 0; far_lba = ~0ULL;
}

int
main(void)
{
	frames = aligned_alloc(4096, FRAMES_LEN);
	for (int u = 0; u < 2; u++) { D[u].img = malloc(SECTS * 512); for (unsigned i = 0; i < SECTS * 512; i++) D[u].img[i] = (uint8_t)(i * 31 >> 3 ^ (unsigned)u * 0x55 ^ i >> 9); }

	start();
	CHECK(blk_bytes() == 0 && blk_read(0, buf, 1) != 0);			/* before there is one */
	CHECK(blk_init() == 0 && blkd_init() == 0);
	CHECK(blk_bytes() == SECTS * 512 && blkd_bytes() == SECTS * 512);
	static const unsigned n[] = { 1, 2, 63, 64, 65, 128, 129, SECTS };		/* a transfer is 64 */
	for (unsigned i = 0; i < 8; i++)
		for (unsigned at = 0; at + n[i] <= SECTS; at += (SECTS - n[i]) / 2 + 1) {
			memset(buf, 0, sizeof buf);
			CHECK(blk_read(at, buf, n[i]) == 0 && memcmp(buf, D[0].img + at * 512, n[i] * 512) == 0);
			memcpy(was, D[1].img, sizeof was);
			for (unsigned k = 0; k < n[i] * 512; k++) buf[k] = (uint8_t)(k ^ at ^ i);
			CHECK(blkd_write(at, buf, n[i]) == 0);
			CHECK(memcmp(D[1].img + at * 512, buf, n[i] * 512) == 0);
			CHECK(memcmp(D[1].img, was, at * 512) == 0 && memcmp(D[1].img + (at + n[i]) * 512, was + (at + n[i]) * 512, (SECTS - at - n[i]) * 512) == 0);
			memset(buf, 0, sizeof buf);
			CHECK(blkd_read(at, buf, n[i]) == 0 && memcmp(buf, D[1].img + at * 512, n[i] * 512) == 0);
		}
	CHECK(blk_read(0, buf, 0) == 0);

	/* what does not fit is refused before the device hears of it */
	const unsigned long before = notified;
	CHECK(blk_read(SECTS, buf, 1) != 0 && blk_read(SECTS - 1, buf, 2) != 0 && blkd_write(SECTS - 63, buf, 64) != 0);
	CHECK(blk_read(~0ULL, buf, 1) != 0 && blk_read(~0ULL - 3, buf, 8) != 0);
	CHECK(notified == before);

	/* an error of the device reaches the caller, and the next request is a new one */
	fail_next = 1;
	CHECK(blk_read(0, buf, 1) != 0 && blk_read(0, buf, 1) == 0 && memcmp(buf, D[0].img, 512) == 0);
	dead = 1;
	CHECK(blk_read(0, buf, 1) != 0);
	/* sector numbers that need more than 32 bits */
	start(); D[0].cap = 0x100000000ULL + SECTS; far_lba = 0x100000000ULL;
	CHECK(blk_init() == 0 && blk_read(far_lba + 7, buf, 2) == 0 && memcmp(buf, D[0].img + 7 * 512, 1024) == 0);
	/* one disk, a queue that does not fit, no queue */
	start(); second = 0;
	CHECK(blk_init() == 0 && blkd_init() != 0 && blkd_read(0, buf, 1) != 0);
	start(); D[0].qsize = 1024; CHECK(blk_init() != 0);
	start(); D[0].qsize = 0; CHECK(blk_init() != 0);
	printf("[vmm-blk-unit] PASS: %lu checks\n", checks);
	for (int u = 0; u < 2; u++) free(D[u].img);
	free(frames);
	return 0;
}
