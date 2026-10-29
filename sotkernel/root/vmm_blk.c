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
#define DMA_VA		0x0000008200000000ULL
#define BOUNCE_OFF	(4 * 4096)
#define BOUNCE_BYTES	(8 * 4096)

static uint32_t io_base;
static uint16_t qsize;
static uint64_t dma_pa, capacity512;
static volatile uint8_t *dma;
static uint16_t avail_idx, last_used;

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

uint64_t blk_bytes(void) { return capacity512 * 512; }

int
blk_init(void)
{
	unsigned dev = 32;
	uint64_t desc, avail_end, used_off;
	int64_t r;

	for (unsigned d = 0; d < 32 && dev == 32; d++) {
		uint32_t id = cfg_read(d, 0, 0);

		if ((id & 0xFFFF) == 0x1AF4 && (id >> 16) == 0x1001)		/* virtio-blk, legacy */
			dev = d;
	}
	if (dev == 32)
		return -1;
	io_base = cfg_read(dev, 0, 0x10) & ~3u;
	cfg_write(dev, 0, 0x04, (cfg_read(dev, 0, 0x04) & 0xFFFF) | 5);	/* I/O space, bus master */

	if ((r = sot_obj(SOT_OBJ_ARENA, SOT_ROOT_UNTYPED_SLOT, DMA_PAGES + 4, S_DMA_ARENA, 0)) <= 0)
		return -2;
	if (sot_obj(SOT_OBJ_RETYPE, S_DMA_ARENA, SOT_T_FRAME, DMA_PAGES, S_DMA) != 0)
		return -3;
	if (sot_obj(SOT_OBJ_MAP, S_DMA, DMA_VA, SOT_R | SOT_W, SOT_CNODE_SELF) != 0)
		return -4;
	if ((r = sot_obj(SOT_OBJ_FRAME_ADDR, S_DMA, 0, 0, 0)) < 0)
		return -5;
	dma_pa = (uint64_t)r;
	dma = (volatile uint8_t *)DMA_VA;

	outb(io_base + 0x12, 0);						/* reset */
	outb(io_base + 0x12, 1);						/* ACKNOWLEDGE */
	outb(io_base + 0x12, 3);						/* DRIVER */
	outl(io_base + 0x04, 0);						/* no features */
	outw(io_base + 0x0E, 0);						/* queue 0 */
	qsize = (uint16_t)inw(io_base + 0x0C);
	if (qsize == 0 || qsize > 256)
		return -6;
	desc = (uint64_t)qsize * 16;
	avail_end = desc + 6 + 2 * (uint64_t)qsize;
	used_off = (avail_end + 4095) & ~4095ULL;
	if (used_off + 6 + 8 * (uint64_t)qsize > BOUNCE_OFF)
		return -7;
	outl(io_base + 0x08, (uint32_t)(dma_pa >> 12));
	outb(io_base + 0x12, 7);						/* DRIVER_OK */
	capacity512 = inl(io_base + 0x14) | ((uint64_t)inl(io_base + 0x18) << 32);
	return 0;
}

/* read nsect 512-byte sectors, at most BOUNCE_BYTES / 512 at a time */
static int
blk_read_chunk(uint64_t lba, unsigned nsect, void *dst)
{
	volatile uint8_t *d = dma;
	uint64_t desc = (uint64_t)qsize * 16, avail_off = desc, used_off = ((desc + 6 + 2 * (uint64_t)qsize) + 4095) & ~4095ULL;
	uint64_t req_pa = dma_pa + 3 * 4096, data_pa = dma_pa + BOUNCE_OFF;
	volatile uint32_t *hdr = (volatile uint32_t *)(d + 3 * 4096);
	volatile uint8_t *status = d + 3 * 4096 + 64;
	volatile uint64_t *descs = (volatile uint64_t *)d;
	volatile uint16_t *av = (volatile uint16_t *)(d + avail_off), *used = (volatile uint16_t *)(d + used_off);
	uint64_t t0 = rdtsc();

	hdr[0] = 0;									/* VIRTIO_BLK_T_IN */
	hdr[1] = 0;
	hdr[2] = (uint32_t)lba;
	hdr[3] = (uint32_t)(lba >> 32);
	*status = 0xFF;
	descs[0] = req_pa;		descs[1] = 16 | (1ULL << 32) | (1ULL << 48);			/* header: next = 1 */
	descs[2] = data_pa;		descs[3] = (uint64_t)nsect * 512 | (3ULL << 32) | (2ULL << 48);	/* data: write-only for the device (2) and chained (1), next = 2 */
	descs[4] = req_pa + 64;		descs[5] = 1 | (2ULL << 32);					/* status: write-only */
	av[2 + (avail_idx % qsize)] = 0;
	__asm__ volatile("" ::: "memory");
	avail_idx++;
	av[1] = avail_idx;
	outw(io_base + 0x10, 0);							/* notify */
	while (used[1] == last_used) {
		if (rdtsc() - t0 > tsc_hz * 5)
			return -1;
	}
	last_used++;
	(void)inb(io_base + 0x13);							/* ISR: acknowledge */
	if (*status != 0)
		return -2;
	memcpy(dst, (const void *)(d + BOUNCE_OFF), (size_t)nsect * 512);
	return 0;
}

int
blk_read(uint64_t lba512, void *dst, unsigned nsect)
{
	uint8_t *p = dst;

	if (!io_base || lba512 + nsect > capacity512)
		return -1;
	while (nsect) {
		unsigned n = nsect > BOUNCE_BYTES / 512 ? BOUNCE_BYTES / 512 : nsect;
		int rc = blk_read_chunk(lba512, n, p);

		if (rc)
			return rc;
		lba512 += n;
		nsect -= n;
		p += (size_t)n * 512;
	}
	return 0;
}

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
