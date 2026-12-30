/*
 * vmm_blk.c -- the VMM's own storage: a legacy virtio-blk device of the machine it runs on, driven from ring 3.
 *
 * The guest's CD-ROM is an ISO file (4.9 GB for Windows) that cannot be embedded in the VMM, so it comes from a disk the host
 * hypervisor attaches (`-device virtio-blk-pci,disable-modern=on`).  The device is found by walking PCI bus 0 through the I/O ports
 * 0xCF8/0xCFC (the root task holds the whole I/O port space), driven through its legacy I/O BAR, and polled: one request at a time,
 * a queue and a bounce buffer in one physically contiguous Frame (FRAME_ADDR gives the device its addresses).
 */
#include "vmm.h"

#define IOP		SOT_ROOT_IOPORT_SLOT
#define S_DMA_ARENA	20
#define S_DMA		21
#define DMA_PAGES	16
#ifndef DMA_VA					/* a host test gives its own */
#define DMA_VA		0x0000008200000000ULL
#endif
#define BOUNCE_OFF	(4 * 4096)
#define BOUNCE_BYTES	(8 * 4096)

/* two devices: unit 0 is the install ISO (read only), unit 1 the scratch disk Windows installs to (read and write) */
struct bdev {
	uint32_t io_base;
	uint16_t qsize;
	uint64_t dma_pa, capacity512;
	volatile uint8_t *dma;
	uint16_t avail_idx, last_used;
};
static struct bdev B[2];

static void outl(uint32_t p, uint32_t v) { (void)sot_obj(SOT_OBJ_IOPORT_OUT, IOP, p, 4, v); }
static uint32_t inl(uint32_t p) { return (uint32_t)sot_obj(SOT_OBJ_IOPORT_IN, IOP, p, 4, 0); }
static void outw(uint32_t p, uint32_t v) { (void)sot_obj(SOT_OBJ_IOPORT_OUT, IOP, p, 2, v); }
static void outb(uint32_t p, uint32_t v) { (void)sot_obj(SOT_OBJ_IOPORT_OUT, IOP, p, 1, v); }
static uint32_t inw(uint32_t p) { return (uint32_t)sot_obj(SOT_OBJ_IOPORT_IN, IOP, p, 2, 0); }
static uint32_t inb(uint32_t p) { return (uint32_t)sot_obj(SOT_OBJ_IOPORT_IN, IOP, p, 1, 0); }

static uint32_t
cfg_read(unsigned dev, unsigned fn, unsigned off)
{
	outl(0xCF8, 0x80000000u | (dev << 11) | (fn << 8) | (off & 0xFC));
	return inl(0xCFC);
}

static void
cfg_write(unsigned dev, unsigned fn, unsigned off, uint32_t v)
{
	outl(0xCF8, 0x80000000u | (dev << 11) | (fn << 8) | (off & 0xFC));
	outl(0xCFC, v);
}

static int
bd_init(unsigned unit)
{
	struct bdev *b = &B[unit];
	unsigned dev = 32, seen = 0;
	uint64_t desc, avail_end, used_off;
	int64_t r;

	for (unsigned d = 0; d < 32 && dev == 32; d++) {
		uint32_t id = cfg_read(d, 0, 0);

		if ((id & 0xFFFF) == 0x1AF4 && (id >> 16) == 0x1001 && seen++ == unit)	/* the unit-th legacy virtio-blk, in bus order */
			dev = d;
	}
	if (dev == 32)
		return -1;
	b->io_base = cfg_read(dev, 0, 0x10) & ~3u;
	cfg_write(dev, 0, 0x04, (cfg_read(dev, 0, 0x04) & 0xFFFF) | 5);	/* I/O space, bus master */

	if ((r = sot_obj(SOT_OBJ_ARENA, SOT_ROOT_UNTYPED_SLOT, DMA_PAGES + 4, S_DMA_ARENA + 2 * unit, 0)) <= 0)
		return -2;
	if (sot_obj(SOT_OBJ_RETYPE, S_DMA_ARENA + 2 * unit, SOT_T_FRAME, DMA_PAGES, S_DMA + 2 * unit) != 0)
		return -3;
	if (sot_obj(SOT_OBJ_MAP, S_DMA + 2 * unit, DMA_VA + (uint64_t)unit * 0x100000, SOT_R | SOT_W, SOT_CNODE_SELF) != 0)
		return -4;
	if ((r = sot_obj(SOT_OBJ_FRAME_ADDR, S_DMA + 2 * unit, 0, 0, 0)) < 0)
		return -5;
	b->dma_pa = (uint64_t)r;
	b->dma = (volatile uint8_t *)(DMA_VA + (uint64_t)unit * 0x100000);

	outb(b->io_base + 0x12, 0);						/* reset */
	outb(b->io_base + 0x12, 1);						/* ACKNOWLEDGE */
	outb(b->io_base + 0x12, 3);						/* DRIVER */
	outl(b->io_base + 0x04, 0);						/* no features */
	outw(b->io_base + 0x0E, 0);						/* queue 0 */
	b->qsize = (uint16_t)inw(b->io_base + 0x0C);
	if (b->qsize == 0 || b->qsize > 256)
		return -6;
	desc = (uint64_t)b->qsize * 16;
	avail_end = desc + 6 + 2 * (uint64_t)b->qsize;
	used_off = (avail_end + 4095) & ~4095ULL;
	if (used_off + 6 + 8 * (uint64_t)b->qsize > BOUNCE_OFF)
		return -7;
	outl(b->io_base + 0x08, (uint32_t)(b->dma_pa >> 12));
	outb(b->io_base + 0x12, 7);						/* DRIVER_OK */
	b->capacity512 = inl(b->io_base + 0x14) | ((uint64_t)inl(b->io_base + 0x18) << 32);
	return 0;
}

int blk_init(void) { return bd_init(0); }
int blkd_init(void) { return bd_init(1); }
uint64_t blk_bytes(void) { return B[0].capacity512 * 512; }
uint64_t blkd_bytes(void) { return B[1].capacity512 * 512; }

/* move nsect 512-byte sectors, at most BOUNCE_BYTES / 512 at a time: wr 0 reads into buf, 1 writes from it */
static int
bd_chunk(struct bdev *b, int wr, uint64_t lba, unsigned nsect, void *buf)
{
	volatile uint8_t *d = b->dma;
	uint64_t desc = (uint64_t)b->qsize * 16, avail_off = desc, used_off = ((desc + 6 + 2 * (uint64_t)b->qsize) + 4095) & ~4095ULL;
	uint64_t req_pa = b->dma_pa + 3 * 4096, data_pa = b->dma_pa + BOUNCE_OFF;
	volatile uint32_t *hdr = (volatile uint32_t *)(d + 3 * 4096);
	volatile uint8_t *status = d + 3 * 4096 + 64;
	volatile uint64_t *descs = (volatile uint64_t *)d;
	volatile uint16_t *av = (volatile uint16_t *)(d + avail_off), *used = (volatile uint16_t *)(d + used_off);
	uint64_t t0 = rdtsc();

	if (wr)
		memcpy((void *)(d + BOUNCE_OFF), buf, (size_t)nsect * 512);
	hdr[0] = wr ? 1 : 0;								/* VIRTIO_BLK_T_OUT / T_IN */
	hdr[1] = 0;
	hdr[2] = (uint32_t)lba;
#ifndef MUT_BLK_LBA_32BIT
	hdr[3] = (uint32_t)(lba >> 32);
#else
	hdr[3] = 0;
#endif
	*status = 0xFF;
	descs[0] = req_pa;		descs[1] = 16 | (1ULL << 32) | (1ULL << 48);			/* header: next = 1 */
	descs[2] = data_pa;		descs[3] = (uint64_t)nsect * 512 | ((wr ? 1ULL : 3ULL) << 32) | (2ULL << 48);	/* data: chained (1), write-only for the device (2) when it is a read, next = 2 */
	descs[4] = req_pa + 64;		descs[5] = 1 | (2ULL << 32);					/* status: write-only */
	av[2 + (b->avail_idx % b->qsize)] = 0;
	__asm__ volatile("" ::: "memory");
	b->avail_idx++;
	av[1] = b->avail_idx;
	outw(b->io_base + 0x10, 0);							/* notify */
	while (used[1] == b->last_used) {
		if (rdtsc() - t0 > tsc_hz * 5)
			return -1;
	}
	b->last_used++;
	(void)inb(b->io_base + 0x13);							/* ISR: acknowledge */
#ifndef MUT_BLK_STATUS_IGNORED
	if (*status != 0)
		return -2;
#endif
	if (!wr)
		memcpy(buf, (const void *)(d + BOUNCE_OFF), (size_t)nsect * 512);
	return 0;
}

static int
bd_xfer(unsigned unit, int wr, uint64_t lba512, void *buf, unsigned nsect)
{
	struct bdev *b = &B[unit];
	uint8_t *p = buf;

#ifndef MUT_BLK_NO_BOUND
	if (!b->io_base || lba512 > b->capacity512 || nsect > b->capacity512 - lba512)	/* not as a sum: it can wrap */
		return -1;
#endif
	while (nsect) {
		unsigned n = nsect > BOUNCE_BYTES / 512 ? BOUNCE_BYTES / 512 : nsect;
		int rc = bd_chunk(b, wr, lba512, n, p);

		if (rc)
			return rc;
		lba512 += n;
#ifdef MUT_BLK_ONE_CHUNK
		break;
#endif
		nsect -= n;
		p += (size_t)n * 512;
	}
	return 0;
}

int blk_read(uint64_t lba512, void *dst, unsigned nsect) { return bd_xfer(0, 0, lba512, dst, nsect); }
int blkd_read(uint64_t lba512, void *dst, unsigned nsect) { return bd_xfer(1, 0, lba512, dst, nsect); }
int blkd_write(uint64_t lba512, const void *src, unsigned nsect) { return bd_xfer(1, 1, lba512, (void *)(uintptr_t)src, nsect); }

/* a byte typed on the host's COM1 (the operator's keyboard), or -1 (also when the capability does not reach the port) */
int
host_serial_getc(void)
{
	int64_t lsr = sot_obj(SOT_OBJ_IOPORT_IN, IOP, 0x3FD, 1, 0), d;

	if (lsr < 0 || !(lsr & 1) || lsr == 0xFF)
		return -1;
	d = sot_obj(SOT_OBJ_IOPORT_IN, IOP, 0x3F8, 1, 0);
	return d < 0 ? -1 : (int)(d & 0xFF);
}
