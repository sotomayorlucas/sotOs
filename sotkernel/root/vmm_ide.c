/*
 * vmm_ide.c -- the PIIX3's IDE channels, with one ATAPI CD-ROM on the primary master, read from the VMM's disk (vmm_blk.c).
 *
 * Programmed I/O only (what a BIOS uses, and what an OS falls back to): the legacy ports 0x1F0-0x1F7/0x3F6 and 0x170-0x177/0x376.
 * The packet protocol: PACKET (0xA0) raises DRQ and waits for 12 command bytes; the SCSI command runs; its data comes back in DRQ
 * blocks of at most the byte count the host asked for; a final status says it is done.  An absent drive reads as zeros, so the
 * BIOS's register echo test finds nothing there.
 */
#include "vmm.h"

static unsigned strlen_(const char *s) { unsigned n = 0; while (s[n]) n++; return n; }

#define ST_ERR	0x01
#define ST_DRQ	0x08
#define ST_DSC	0x10
#define ST_DRDY	0x40
#define ST_BSY	0x80

#define SECT	2048
#define MAXBUF	(512 * 1024)

static uint8_t xfer[MAXBUF];						/* the data of the SCSI command in flight */

struct chan {
	uint8_t err, feat, nsect, sect, lcyl, hcyl, dev, status, ctl;
	int atapi;							/* the master is an ATAPI drive */
	enum { IDLE, PKT_WAIT, DATA_IN, DATA_IDENT } phase;
	uint8_t pkt[12];
	unsigned pkt_got;
	uint32_t total, pos, block_end;					/* bytes of xfer: all, served, end of the current DRQ block */
	uint32_t limit;							/* the byte count the host asked for */
	int lazy;							/* a READ: xfer is a window on the data, refilled as the host reads (lba of byte 0 below) */
	uint32_t rd_lba, win_start, win_len;
	uint8_t sense_key, asc, ascq;
	int irq;
};
static struct chan ch[2];
uint32_t ide_n[2][2];
uint32_t ide_ring[128], ide_ring_n;
uint32_t sc_op[256], sc_err[256], sc_last[16], sc_nlast;
#define IDE_LOG(kind, val) (ide_ring[ide_ring_n++ & 127] = ((uint32_t)n << 24) | ((uint32_t)(kind) << 16) | ((uint32_t)(val) << 8) | c->dev)
int ide_read_seen;							/* the guest has read the disc: its BIOS is up */
static uint64_t media_sectors;						/* 2048-byte sectors of the CD */

static void
irq_set(struct chan *c, int level)
{
	unsigned idx = (unsigned)(c - ch);

	if (level && (c->ctl & 2))
		return;								/* nIEN */
	c->irq = level;
	ioapic_irq(14 + idx, level);
}

static void
signature(struct chan *c)
{
	c->err = 1;
	c->nsect = 1;
	c->sect = 1;
	c->lcyl = 0x14;
	c->hcyl = 0xEB;
	c->status = 0;
	c->phase = IDLE;
}

void
ide_init(int have_cd)
{
	media_sectors = blk_bytes() / SECT;
	ch[0].atapi = have_cd;
	signature(&ch[0]);
	ch[0].status = 0x50;
}

static int drive_present(struct chan *c) { return c == &ch[0] && c->atapi && !(c->dev & 0x10); }

static void
put_be32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

static void
fill_str(uint8_t *dst, const char *s, unsigned n)		/* ATA strings: padded with spaces, the two characters of each word swapped */
{
	for (unsigned i = 0; i < n; i += 2) {
		char a = i < strlen_(s) ? s[i] : ' ', b = i + 1 < strlen_(s) ? s[i + 1] : ' ';

		dst[i] = (uint8_t)b;
		dst[i + 1] = (uint8_t)a;
	}
}

static void
check_condition(struct chan *c, uint8_t key, uint8_t asc)
{
	c->sense_key = key;
	c->asc = asc;
	c->ascq = 0;
	c->total = 0;
}

/* start a data-in phase for the next DRQ block of xfer */
static void
next_block(struct chan *c)
{
	uint32_t left = c->total - c->pos, n = left < c->limit ? left : c->limit;

	if (n == 0) {								/* done */
		c->phase = IDLE;
		c->nsect = 3;							/* command complete, to the host */
		c->status = ST_DRDY | ST_DSC;
		irq_set(c, 1);
		return;
	}
#ifdef MUT_IDE_WINDOW_STALE
	if (c->lazy && c->pos + n > c->win_start + c->win_len) c->win_start = c->pos & ~511u;
#endif
	if (c->lazy && (c->pos < c->win_start || c->pos + n > c->win_start + c->win_len)) {	/* the block is not in the window: slide it here */
		uint32_t st = c->pos & ~511u, w = c->total - st < MAXBUF ? c->total - st : MAXBUF;

		if (blk_read((uint64_t)c->rd_lba * 4 + st / 512, xfer, w / 512) != 0) {
			check_condition(c, 3, 0x11);
			c->phase = IDLE;
			c->status = ST_DRDY | ST_DSC | ST_ERR;
			c->err = 0x30;
			irq_set(c, 1);
			return;
		}
		c->win_start = st;
		c->win_len = w;
	}
	c->block_end = c->pos + n;
	c->lcyl = (uint8_t)n;
	c->hcyl = (uint8_t)(n >> 8);
	c->nsect = 2;								/* data, to the host */
	c->status = ST_DRDY | ST_DRQ | ST_DSC;
	c->phase = DATA_IN;
	irq_set(c, 1);
}

/* the answers that are an 8-byte header: at most the allocation length (bytes 7 and 8) is sent */
static uint32_t
header_len(const uint8_t *p)
{
#ifndef MUT_IDE_ALLOC_IGNORED
	uint32_t alloc = (uint32_t)p[7] << 8 | p[8];

	return alloc < 8 ? alloc : 8;
#else
	(void)p;
	return 8;
#endif
}

static void
scsi(struct chan *c)
{
	const uint8_t *p = c->pkt;
	uint32_t alloc, lba, cnt;

	c->total = c->pos = 0;
	c->lazy = 0;
	c->win_start = 0;
#ifndef MUT_IDE_SENSE_LOST
	if (p[0] != 0x03)							/* REQUEST SENSE asks about the command before it: any other one forgets */
#endif
		c->sense_key = c->asc = c->ascq = 0;
	switch (p[0]) {
	case 0x00: case 0x1B: case 0x1E:					/* TEST UNIT READY, START STOP, PREVENT ALLOW */
		break;
	case 0x03:								/* REQUEST SENSE */
		memset(xfer, 0, 18);
		xfer[0] = 0x70; xfer[2] = c->sense_key; xfer[7] = 10; xfer[12] = c->asc; xfer[13] = c->ascq;
		c->sense_key = c->asc = c->ascq = 0;				/* said once */
		c->total = p[4] < 18 ? p[4] : 18;
		break;
	case 0x12:								/* INQUIRY */
		memset(xfer, 0, 36);
		xfer[0] = 0x05; xfer[1] = 0x80; xfer[2] = 0x05; xfer[3] = 0x32; xfer[4] = 31;
		memcpy(xfer + 8, "SOTK    ", 8);
		memcpy(xfer + 16, "VMM CD-ROM      ", 16);
		memcpy(xfer + 32, "0.1 ", 4);
		c->total = p[4] < 36 ? p[4] : 36;
		break;
	case 0x25:								/* READ CAPACITY */
		put_be32(xfer, (uint32_t)(media_sectors - 1));
		put_be32(xfer + 4, SECT);
		c->total = 8;
		break;
	case 0x28: case 0xA8:							/* READ(10), READ(12) */
		ide_read_seen = 1;
		lba = (uint32_t)p[2] << 24 | p[3] << 16 | p[4] << 8 | p[5];
		cnt = p[0] == 0x28 ? (uint32_t)p[7] << 8 | p[8] : (uint32_t)p[6] << 24 | p[7] << 16 | p[8] << 8 | p[9];
#ifndef MUT_IDE_NO_LBA_BOUND
		if ((uint64_t)lba + cnt > media_sectors) {
			check_condition(c, 5, 0x21);				/* illegal request: logical block address out of range */
		} else
#endif
#ifndef MUT_IDE_COUNT_WRAPS
		if ((uint64_t)cnt * SECT > 0xFFFFFFFFu) {
			check_condition(c, 5, 0x24);				/* invalid field: the model counts bytes in 32 bits */
		} else
#endif
		if (cnt && blk_read((uint64_t)lba * 4, xfer, cnt * SECT / 512 < MAXBUF / 512 ? cnt * SECT / 512 : MAXBUF / 512) != 0) {
			check_condition(c, 3, 0x11);				/* medium error: unrecovered read error */
		} else {
			c->total = cnt * SECT;					/* more than the buffer holds: served in windows (next_block) */
			c->lazy = 1;
			c->rd_lba = lba;
			c->win_start = 0;
			c->win_len = c->total < MAXBUF ? c->total : MAXBUF;
		}
		break;
	case 0x43: {								/* READ TOC */
		int msf = (p[1] & 2) != 0;
		unsigned fmt = p[2] & 0xF, n = 0;

		alloc = (uint32_t)p[7] << 8 | p[8];
		memset(xfer, 0, 64);
		if (fmt == 1) {							/* multi-session: one session, starting at 0 */
			xfer[1] = 10; xfer[2] = 1; xfer[3] = 1;
			xfer[5] = 0x14; xfer[6] = 1;
			n = 12;
		} else {							/* TOC: track 1 and the lead-out */
			uint32_t end = (uint32_t)media_sectors;

			xfer[1] = 18; xfer[2] = 1; xfer[3] = 1;
			xfer[5] = 0x14; xfer[6] = 1;
			xfer[13] = 0x14; xfer[14] = 0xAA;
			if (msf) {
				xfer[9] = 0; xfer[10] = 0; xfer[11] = 2; xfer[8] = 0;
				xfer[16] = 0; xfer[17] = (uint8_t)((end + 150) / 4500); xfer[18] = (uint8_t)(((end + 150) / 75) % 60);
				xfer[19] = (uint8_t)((end + 150) % 75);
			} else {
				put_be32(xfer + 16, end);
			}
			n = 20;
		}
		c->total = alloc < n ? alloc : n;
		break;
	}
	case 0x4A:								/* GET EVENT STATUS NOTIFICATION: media present, no change */
		memset(xfer, 0, 8);
		xfer[1] = 6; xfer[2] = 4; xfer[3] = 0x10;
		xfer[5] = 2;
		c->total = header_len(p);
		break;
	case 0x5A:								/* MODE SENSE(10): no pages */
		memset(xfer, 0, 8);
		xfer[1] = 6;
		xfer[2] = 0x70;							/* medium type: unknown */
		c->total = header_len(p);
		break;
	case 0x46:								/* GET CONFIGURATION: the DVD-ROM profile */
		memset(xfer, 0, 8);
		xfer[3] = 4; xfer[6] = 0; xfer[7] = 0x10;
		c->total = header_len(p);
		break;
	default:
		check_condition(c, 5, 0x20);					/* illegal request: invalid command operation code */
	}
	sc_op[p[0]]++;
	if (c->sense_key)
		sc_err[p[0]]++;
	sc_last[sc_nlast++ & 15] = (uint32_t)p[0] << 16 | (uint32_t)c->sense_key << 8 | c->asc;
	if (c->sense_key) {
		c->err = (uint8_t)(c->sense_key << 4);
		c->status = ST_DRDY | ST_DSC | ST_ERR;
		c->nsect = 3;
		c->phase = IDLE;
		irq_set(c, 1);
		return;
	}
	c->err = 0;
	next_block(c);
#ifdef VMM_HOOKBIOS
	{
		static unsigned n;

		if (n++ < 1400) {
			sot_puts("vmm: ATAPI op "); sot_puthex(p[0]); sot_puts(" lba "); sot_puthex((uint32_t)p[2] << 24 | p[3] << 16 | p[4] << 8 | p[5]); sot_puts(" len "); sot_puthex(c->total); sot_puts(" sense "); sot_puthex(c->sense_key); sot_puts("/"); sot_puthex(c->asc); { uint32_t h = 2166136261u; for (uint32_t q = 0; q < c->total && q < MAXBUF; q++) h = (h ^ xfer[q]) * 16777619u; sot_puts(" fnv "); sot_puthex(h); } sot_puts("\n");
		}
	}
#endif
}

static void
identify_packet(struct chan *c)
{
	uint16_t w[256];
	uint8_t *b = (uint8_t *)w;

	memset(w, 0, sizeof(w));
	w[0] = 0x85C0;								/* ATAPI, CD-ROM, removable, 12-byte packets */
	fill_str(b + 20, "SOTVMM0001", 20);
	fill_str(b + 46, "0.1", 8);
	fill_str(b + 54, "SOTK VMM CD-ROM", 40);
	w[49] = 0x0200;								/* LBA */
	w[53] = 0x0003;
	w[64] = 0x0001;
	w[80] = 0x0078;
	memcpy(xfer, w, 512);
	c->total = 512;
	c->pos = 0;
	c->limit = 512;
	c->status = ST_DRDY | ST_DRQ | ST_DSC;
	c->phase = DATA_IDENT;
	c->block_end = 512;
	irq_set(c, 1);
}

static void
command(struct chan *c, uint8_t cmd)
{
#ifdef VMM_HOOKBIOS
	{
		static unsigned n;

		if (n++ < 0) {
			sot_puts("vmm: ATA cmd "); sot_puthex(cmd); sot_puts(" dev "); sot_puthex(c->dev); sot_puts(" present "); sot_puthex(c == &ch[0] && c->atapi); sot_puts("\n");
		}
	}
#endif
	c->err = 0;
	irq_set(c, 0);
	if (!drive_present(c)) {
		c->status = 0;
		return;
	}
	switch (cmd) {
	case 0xA0:								/* PACKET */
		c->limit = (uint32_t)c->hcyl << 8 | c->lcyl;
#ifndef MUT_IDE_ODD_LIMIT
		c->limit &= ~1u;						/* the port moves 16 bits: a block cannot end between them */
#endif
		if (c->limit == 0)
			c->limit = 0xFFFE;
		c->phase = PKT_WAIT;
		c->pkt_got = 0;
		c->nsect = 1;							/* command, to the device */
		c->status = ST_DRDY | ST_DRQ;
		break;
	case 0xA1:
		identify_packet(c);
		break;
	case 0x08:								/* DEVICE RESET */
		signature(c);
		c->status = 0;
		break;
	case 0x90: case 0xEF: case 0xE0: case 0xE1: case 0xE7:		/* diagnostic, set features, standby/idle/flush: accepted */
		if (cmd == 0x90)
			signature(c);
		c->status = ST_DRDY | ST_DSC;
		irq_set(c, 1);
		break;
	default:								/* the rest of ATA is not for an ATAPI drive: aborted */
		c->err = 0x04;
		c->lcyl = 0x14;
		c->hcyl = 0xEB;
		c->status = ST_DRDY | ST_DSC | ST_ERR;
		irq_set(c, 1);
	}
}

static uint32_t
data_read(struct chan *c, unsigned size)
{
	uint32_t v = 0;

	if (c->phase != DATA_IN && c->phase != DATA_IDENT)
		return 0;
	for (unsigned k = 0; k < size && c->pos < c->block_end; k++)
		v |= (uint32_t)xfer[c->pos++ - c->win_start] << (8 * k);
	if (c->pos >= c->block_end) {
		c->status = ST_DRDY | ST_DSC;
		if (c->phase == DATA_IDENT) {
			c->phase = IDLE;
			c->nsect = 1;
		} else {
			next_block(c);
		}
	}
	return v;
}

static void
data_write(struct chan *c, unsigned size, uint32_t v)
{
	if (c->phase != PKT_WAIT)
		return;
	for (unsigned k = 0; k < size && c->pkt_got < 12; k++)
		c->pkt[c->pkt_got++] = (uint8_t)(v >> (8 * k));
	if (c->pkt_got == 12) {
		c->status = ST_BSY;
		scsi(c);
	}
}

static int
chan_of(uint32_t port, unsigned *reg)
{
	if (port >= 0x1F0 && port <= 0x1F7) { *reg = port - 0x1F0; return 0; }
	if (port == 0x3F6) { *reg = 8; return 0; }
	if (port >= 0x170 && port <= 0x177) { *reg = port - 0x170; return 1; }
	if (port == 0x376) { *reg = 8; return 1; }
	return -1;
}

int
ide_io_in(uint32_t port, uint32_t size, uint32_t *v)
{
	unsigned reg;
	int n = chan_of(port, &reg);
	struct chan *c;

	if (n < 0)
		return 0;
	ide_n[n][0]++;
	c = &ch[n];
	if (reg == 0) {
		*v = drive_present(c) ? data_read(c, size) : 0;
		return 1;
	}
	if (!drive_present(c) && reg != 6) {
		*v = 0;								/* nothing there: no echo for the BIOS's test */
		return 1;
	}
	switch (reg) {
	case 1: *v = c->err; break;
	case 2: *v = c->nsect; break;
	case 3: *v = c->sect; break;
	case 4: *v = c->lcyl; break;
	case 5: *v = c->hcyl; break;
	case 6: *v = c->dev | 0xA0; break;
	case 7: irq_set(c, 0); *v = c->status; break;			/* reading the status acknowledges the interrupt */
	default: *v = c->status; break;					/* the alternate status */
	}
	return 1;
}

int
ide_io_out(uint32_t port, uint32_t size, uint32_t v)
{
	unsigned reg;
	int n = chan_of(port, &reg);
	struct chan *c;

	if (n < 0)
		return 0;
	ide_n[n][1]++;
	c = &ch[n];
	switch (reg) {
	case 0: if (drive_present(c)) data_write(c, size, v); break;
	case 1: c->feat = (uint8_t)v; break;
	case 2: c->nsect = (uint8_t)v; break;
	case 3: c->sect = (uint8_t)v; break;
	case 4: c->lcyl = (uint8_t)v; break;
	case 5: c->hcyl = (uint8_t)v; break;
	case 6: c->dev = (uint8_t)v & 0x10; break;
	case 7: IDE_LOG(1, v); command(c, (uint8_t)v); break;
	case 8:									/* device control: nIEN, SRST */
		IDE_LOG(2, v);
		if ((v & 4) && !(c->ctl & 4))
			signature(c);
		c->ctl = (uint8_t)v;
		break;
	}
	return 1;
}
