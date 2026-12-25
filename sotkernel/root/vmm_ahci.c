/*
 * vmm_ahci.c -- a PCI AHCI controller (an ICH9's 8086:2922) with one port and one ATAPI CD-ROM on it, read from the VMM's disk (vmm_blk.c).
 *
 * Why: Windows' own IDE driver never starts the PIIX3's channels here, and the AHCI driver (storahci) is in every Windows image.  The
 * controller works in the way the specification wants a software model to: a write to PxCI runs the commands in the command list at
 * once, fills the guest's buffers through the PRDT, writes the D2H register FIS where the guest asked for received FISes, clears the
 * bits and raises the interrupt (MSI, which needs no ACPI routing table).  Only what an ATAPI CD-ROM needs: IDENTIFY PACKET DEVICE,
 * PACKET (TEST UNIT READY, REQUEST SENSE, INQUIRY, READ CAPACITY, READ(10/12), READ TOC, GET EVENT STATUS, MODE SENSE, GET CONFIGURATION),
 * and the housekeeping commands, accepted.
 */
#include "vmm.h"

#define SECT		2048
#define PORT0		0x100

#define GHC_HR		(1u << 0)
#define GHC_IE		(1u << 1)
#define GHC_AE		(1u << 31)
#define CMD_ST		(1u << 0)
#define CMD_FRE		(1u << 4)
#define CMD_FR		(1u << 14)
#define CMD_CR		(1u << 15)
#define IS_DHRS		(1u << 0)
#define IS_HBFS		(1u << 29)
#define IS_TFES		(1u << 30)

static struct { uint32_t ghc, is; int on; } a;
/* port 0: the ATAPI CD-ROM (the install ISO); port 1: an ATA disk (the scratch image Windows installs to), present when the host attached one */
struct port {
	uint32_t clb, clbu, fb, fbu, pis, pie, pcmd, tfd, sig, ssts, sctl, serr, sact, ci;
};
static struct port P[2];
#define PORT_STRIDE	0x80

/* the disk's size is not known when the PCI devices are built (the disk is opened after): ask each time */
static uint64_t media_sectors(void) { return blk_bytes() / SECT; }
static int has_disk(void) { return blkd_bytes() != 0; }

uint32_t ahci_dsk_ops, ahci_dsk_rd, ahci_dsk_wr, ahci_cmds, ahci_irqs, ahci_rd, ahci_wr, ahci_wlog[32], ahci_wn, ahci_ops[16], ahci_nops;

void
ahci_init(void)
{
	a.on = 1;
	a.ghc = GHC_AE;
	for (unsigned i = 0; i < 2; i++) {
		P[i].pcmd = (1u << 1) | (1u << 2);			/* SUD, POD */
		P[i].tfd = 0x50;
		P[i].sig = i ? 0x00000101 : 0xEB140101;			/* ATA / ATAPI */
		P[i].ssts = 0x133;					/* device present, 3 Gb/s, active (port 1: only with a disk, see ahci_read) */
	}
}

int
ahci_present(void)
{
	return a.on;
}

static void
raise(void)
{
	uint32_t is = 0;

	for (unsigned i = 0; i < 2; i++)
		if (P[i].pis & P[i].pie)
			is |= 1u << i;
	a.is = is;
	if (is && (a.ghc & GHC_IE)) {
		ahci_irqs++;
		pci_ahci_irq();
	}
}

static uint8_t *
gp(uint64_t gpa, uint64_t n)
{
	return gpa_ptr(gpa, n);
}

static void put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static void
fill_str(uint8_t *b, const char *s, unsigned n)
{
	unsigned i = 0;

	for (; i < n && s[i]; i++)
		b[i ^ 1] = (uint8_t)s[i];					/* ATA strings are byte-swapped words */
	for (; i < n; i++)
		b[i ^ 1] = ' ';
}

/* The data a command returns, to the PRDT's buffers.  Returns the bytes written. */
static uint32_t
prdt_put(uint64_t ct, unsigned prdtl, const uint8_t *src, uint32_t len)
{
	uint32_t done = 0;

	for (unsigned i = 0; i < prdtl && done < len; i++) {
		const uint32_t *e = (const uint32_t *)gp(ct + 0x80 + (uint64_t)i * 16, 16);
		uint64_t dba;
		uint32_t n;
		uint8_t *d;

		if (!e)
			break;
		dba = (uint64_t)e[0] | (uint64_t)e[1] << 32;
		n = (e[3] & 0x3FFFFF) + 1;
		if (n > len - done)
			n = len - done;
		d = gp(dba, n);
		if (!d)
			break;
		memcpy(d, src + done, n);
		done += n;
	}
	return done;
}

/* A transfer is checked against the size of the disk BEFORE any of it moves: the disk layer refuses what does not fit too, but
 * entry by entry, so a write that runs off the end would have put its first entries on the disk by then. */
#ifdef MUT_AHCI_NO_LBA_BOUND
#define LBA_BOUND(c)	0
#else
#define LBA_BOUND(c)	(c)
#endif

/* a read or write of the disk straight from or to the PRDT's buffers: no staging buffer for a transfer of any size */
static int
prdt_xfer(uint64_t ct, unsigned prdtl, uint64_t pos, uint64_t left, int wr, int unit, uint32_t *done)
{
	*done = 0;
	for (unsigned i = 0; i < prdtl && left; i++) {
		const uint32_t *e = (const uint32_t *)gp(ct + 0x80 + (uint64_t)i * 16, 16);
		uint64_t dba;
		uint32_t n;
		uint8_t *d;

		if (!e)
			return -1;
		dba = (uint64_t)e[0] | (uint64_t)e[1] << 32;
		n = (e[3] & 0x3FFFFF) + 1;
		if (n > left)
			n = (uint32_t)left;
		d = gp(dba, n);
		if (!d || (n & 511) || (pos & 511))
			return -1;
		if ((unit == 0 ? blk_read(pos / 512, d, n / 512) : wr ? blkd_write(pos / 512, d, n / 512) : blkd_read(pos / 512, d, n / 512)) != 0)
			return -1;
		pos += n;
		left -= n;
		*done += n;
	}
	return 0;
}

/* a PIO data-in command: the controller tells the driver, with a PIO Setup FIS, how many bytes it moved (AhciPioTransfer in the firmware waits for it) */
static void
pio_setup(struct port *q, uint32_t bytes)
{
	if (q->pcmd & CMD_FRE) {
		uint8_t *f = gp((uint64_t)q->fb | (uint64_t)q->fbu << 32, 0x100);

		if (f) {
			uint8_t *r = f + 0x20;

			memset(r, 0, 20);
			r[0] = 0x5F; r[1] = 0x60;			/* PIO Setup, interrupt, device to host */
			r[2] = 0x58; r[3] = 0;
			r[15] = 0x50;					/* E_Status: the status after the transfer */
			r[16] = (uint8_t)bytes; r[17] = (uint8_t)(bytes >> 8);
		}
	}
	q->pis |= 2;							/* PxIS.PSS */
}

static void
d2h(struct port *q, uint8_t status, uint8_t err, int atapi)
{
	q->tfd = (uint32_t)err << 8 | status;
	if (q->pcmd & CMD_FRE) {
		uint8_t *f = gp((uint64_t)q->fb | (uint64_t)q->fbu << 32, 0x100);

		if (f) {
			uint8_t *r = f + 0x40;

			memset(r, 0, 20);
			r[0] = 0x34; r[1] = 0x40; r[2] = status; r[3] = err;
			r[4] = 1; r[12] = 1;					/* the signature: ATAPI has LBA mid and high 0x14 0xEB, an ATA disk 0 0; count 1 */
			if (atapi) {
				r[5] = 0x14; r[6] = 0xEB;
			} else {
				r[7] = 0x40;
			}
		}
	}
	q->pis |= IS_DHRS | (err ? IS_TFES : 0);
}

/* an ATA disk's commands: IDENTIFY, the DMA reads and writes (28- and 48-bit), flush, and the housekeeping a driver sends */
uint32_t ahci_dlog[64][3], ahci_dn;				/* the disk port's commands: cmd, lba, count */

static void
run_ata(struct port *q, uint32_t *h, uint64_t ct, const uint8_t *t, unsigned prdtl, uint8_t cmd)
{
	ahci_dlog[ahci_dn & 63][0] = cmd; ahci_dlog[ahci_dn & 63][1] = t[4] | t[5] << 8 | t[6] << 16 | (uint32_t)t[8] << 24; ahci_dlog[ahci_dn & 63][2] = t[12] | t[13] << 8;
	ahci_dn++;
	uint64_t cap = blkd_bytes() / 512;

	switch (cmd) {
	case 0xEC: {							/* IDENTIFY DEVICE */
		uint8_t b[512];
		uint64_t n28 = cap > 0x0FFFFFFF ? 0x0FFFFFFF : cap;

		memset(b, 0, sizeof(b));
		b[0] = 0x40;
		fill_str(b + 20, "SOTDISK0001", 20);
		fill_str(b + 46, "0.1", 8);
		fill_str(b + 54, "SOTK VMM DISK", 40);
		b[98] = 0x00; b[99] = 0x03;				/* word 49: LBA, DMA */
		b[106] = 0x01; b[107] = 0x00;				/* word 53: words 64-70 valid */
		b[120] = (uint8_t)n28; b[121] = (uint8_t)(n28 >> 8); b[122] = (uint8_t)(n28 >> 16); b[123] = (uint8_t)(n28 >> 24);
		b[160] = 0xF0; b[161] = 0x01;				/* word 80: ATA-4 .. ATA-8 */
		b[166] = 0x00; b[167] = 0x44;				/* word 83: 48-bit LBA, flush ext */
		b[168] = 0x00; b[169] = 0x40;
		b[170] = 0x00; b[171] = 0x44;				/* word 85/86: enabled */
		b[172] = 0x00; b[173] = 0x44;
		b[174] = 0x00; b[175] = 0x40;
		b[176] = 0x3F; b[177] = 0x20;				/* word 88: UDMA modes */
		for (unsigned k = 0; k < 8; k++)			/* words 100-103: 48-bit sector count */
			b[200 + k] = (uint8_t)(cap >> (8 * k));
		b[212] = 0x00; b[213] = 0x40;				/* word 106: one logical sector per physical */
		h[1] = prdt_put(ct, prdtl, b, 512);
		pio_setup(q, h[1]);
		d2h(q, 0x50, 0, 0);
		break;
	}
	case 0x25: case 0x35: case 0x3D: case 0xC8: case 0xCA: case 0x20: case 0x30: case 0x24: case 0x34: {	/* READ/WRITE DMA and PIO sectors (EXT = 48-bit; 0x3D is the FUA write) */
		int ext = cmd == 0x25 || cmd == 0x35 || cmd == 0x3D || cmd == 0x24 || cmd == 0x34, wr = cmd == 0x35 || cmd == 0x3D || cmd == 0xCA || cmd == 0x30 || cmd == 0x34;
		int pio = cmd == 0x20 || cmd == 0x30 || cmd == 0x24 || cmd == 0x34;
		uint64_t lba;
		uint32_t cnt, got = 0;

		if (ext) {
			lba = (uint64_t)t[4] | (uint64_t)t[5] << 8 | (uint64_t)t[6] << 16 | (uint64_t)t[8] << 24 | (uint64_t)t[9] << 32 | (uint64_t)t[10] << 40;
			cnt = t[12] | (uint32_t)t[13] << 8;
			if (cnt == 0)
				cnt = 65536;
		} else {
			lba = (uint64_t)t[4] | (uint64_t)t[5] << 8 | (uint64_t)t[6] << 16 | (uint64_t)(t[7] & 0xF) << 24;
			cnt = t[12];
			if (cnt == 0)
				cnt = 256;
		}
		ahci_dsk_ops++;
		if (LBA_BOUND(lba + cnt > cap) || prdt_xfer(ct, prdtl, lba * 512, (uint64_t)cnt * 512, wr, 1, &got) != 0) {
			d2h(q, 0x51, 0x04, 0);				/* aborted */
			break;
		}
		if (wr)
			ahci_dsk_wr += cnt;
		else
			ahci_dsk_rd += cnt;
		h[1] = got;
		if (pio && !wr)
			pio_setup(q, got);
		d2h(q, 0x50, 0, 0);
		break;
	}
	case 0x40: case 0x42: case 0x41: case 0x06:			/* READ VERIFY (EXT), DATA SET MANAGEMENT: nothing to do */
		d2h(q, 0x50, 0, 0);
		break;
	case 0x2F: case 0x47: {						/* READ LOG (DMA) EXT: pages of zeros (no errors logged) */
		static const uint8_t zeros[8 * 512];
		uint32_t n = 0, cnt = t[12] | (uint32_t)t[13] << 8;

		if (cnt == 0 || cnt > 8)
			cnt = 1;
#ifdef MUT_AHCI_LOG_REPEATS
		for (uint32_t k = 0; k < cnt; k++)			/* as it was: every page over the first, and 512 counted for each */
			n += prdt_put(ct, prdtl, zeros, 512) ? 512 : 0;
#else
		n = prdt_put(ct, prdtl, zeros, cnt * 512);		/* the pages one after the other, and the count of what was put */
#endif
		h[1] = n;
		if (cmd == 0x2F)
			pio_setup(q, n);
		d2h(q, 0x50, 0, 0);
		break;
	}
	case 0xE7: case 0xEA: case 0xE0: case 0xE1: case 0xEF: case 0x08: case 0x90: case 0xB0: case 0xC6: case 0x91:
		d2h(q, 0x50, 0, 0);					/* flush (the writes are done), standby, set features, and the like */
		break;
	default:
		ahci_dlog[(ahci_dn - 1) & 63][0] |= 0x100;			/* not implemented: aborted */
		d2h(q, 0x51, 0x04, 0);
	}
}

/* One command of the list.  -1 when its header or its table is not in the guest's memory: both addresses are the driver's, and a
 * controller that cannot fetch through one reports a host bus fatal error (see PxCI in ahci_write). */
static int
run_slot(struct port *q, unsigned slot)
{
	uint32_t *h = (uint32_t *)gp(((uint64_t)q->clb | (uint64_t)q->clbu << 32) + slot * 32, 32);
	uint64_t ct;
	const uint8_t *t;
	uint8_t cmd;
	unsigned prdtl;
	int atapi = q == &P[0];

	if (!h)
		return -1;
	prdtl = h[0] >> 16;
	ct = (uint64_t)h[2] | (uint64_t)h[3] << 32;
	t = gp(ct, 0x80);
	if (!t)
		return -1;
	cmd = t[2];
	ahci_cmds++;
	ahci_ops[ahci_nops++ & 15] = (uint32_t)cmd << 8 | (cmd == 0xA0 ? t[0x40] : 0);
	h[1] = 0;
	if (!atapi) {
		run_ata(q, h, ct, t, prdtl, cmd);
		return 0;
	}
	switch (cmd) {
	case 0xA1: {							/* IDENTIFY PACKET DEVICE */
		uint8_t b[512];

		memset(b, 0, sizeof(b));
		b[0] = 0xC0; b[1] = 0x85;				/* ATAPI, CD-ROM, removable, 12-byte packets */
		fill_str(b + 20, "SOTAHCI001", 20);
		fill_str(b + 46, "0.1", 8);
		fill_str(b + 54, "SOTK VMM CD-ROM", 40);
		b[98] = 0x00; b[99] = 0x0B;				/* capabilities: LBA, DMA, IORDY */
		b[106] = 0x00; b[107] = 0x40;
		h[1] = prdt_put(ct, prdtl, b, 512);
		pio_setup(q, h[1]);
		d2h(q, 0x50, 0, atapi);
		break;
	}
	case 0xA0: {							/* PACKET */
		const uint8_t *p = t + 0x40;
		uint8_t buf[64];
		uint32_t n = 0, got = 0;
		int bad = 0;

		memset(buf, 0, sizeof(buf));
		switch (p[0]) {
		case 0x00: case 0x1B: case 0x1E:
			break;
		case 0x03:
			buf[0] = 0x70; buf[7] = 10;
			n = p[4] < 18 ? p[4] : 18;
			break;
		case 0x12:
			buf[0] = 0x05; buf[1] = 0x80; buf[2] = 0x05; buf[3] = 0x32; buf[4] = 31;
			memcpy(buf + 8, "SOTK    ", 8);
			memcpy(buf + 16, "VMM CD-ROM      ", 16);
			memcpy(buf + 32, "0.1 ", 4);
			n = p[4] < 36 ? p[4] : 36;
			break;
		case 0x25:
			put_be32(buf, (uint32_t)(media_sectors() - 1));
			put_be32(buf + 4, SECT);
			n = 8;
			break;
		case 0x28: case 0xA8: {
			uint32_t lba = (uint32_t)p[2] << 24 | p[3] << 16 | p[4] << 8 | p[5];
			uint32_t cnt = p[0] == 0x28 ? (uint32_t)p[7] << 8 | p[8] : (uint32_t)p[6] << 24 | p[7] << 16 | p[8] << 8 | p[9];

			if (LBA_BOUND((uint64_t)lba + cnt > media_sectors()) || prdt_xfer(ct, prdtl, (uint64_t)lba * SECT, (uint64_t)cnt * SECT, 0, 0, &got) != 0)
				bad = 1;
			n = 0;
			break;
		}
		case 0x43: {
			unsigned fmt = p[2] & 0xF, len = 0;
			uint32_t end = (uint32_t)media_sectors();

			if (fmt == 1) {
				buf[1] = 10; buf[2] = 1; buf[3] = 1; buf[5] = 0x14; buf[6] = 1;
				len = 12;
			} else {
				buf[1] = 18; buf[2] = 1; buf[3] = 1; buf[5] = 0x14; buf[6] = 1; buf[13] = 0x14; buf[14] = 0xAA;
				put_be32(buf + 16, end);
				len = 20;
			}
			n = ((uint32_t)p[7] << 8 | p[8]) < len ? ((uint32_t)p[7] << 8 | p[8]) : len;
			break;
		}
		case 0x4A:
			buf[1] = 6; buf[2] = 4; buf[3] = 0x10; buf[5] = 2;
			n = 8;
			break;
		case 0x5A:
			buf[1] = 6; buf[2] = 0x70;
			n = 8;
			break;
		case 0x46:
			buf[3] = 4; buf[7] = 0x10;
			n = 8;
			break;
		default:
			bad = 1;
		}
		if (n)
			got = prdt_put(ct, prdtl, buf, n);
		h[1] = got;
		if (got && !bad)
			pio_setup(q, got);
		if (bad)
			d2h(q, 0x51, 0x50, atapi);				/* check condition, sense key 5 (illegal request) */
		else
			d2h(q, 0x50, 0, atapi);
		break;
	}
	case 0x08: case 0x90: case 0xEF: case 0xE0: case 0xE1: case 0xE7: case 0xEA: case 0xB0:
		d2h(q, 0x50, 0, atapi);
		break;
	default:
		d2h(q, 0x51, 0x04, atapi);					/* aborted (IDENTIFY DEVICE and the rest of ATA are not for an ATAPI drive) */
	}
	return 0;
}

uint32_t
ahci_read(uint32_t off)
{
	struct port *q;

	ahci_rd++;
	if (off < PORT0) {
		switch (off) {
		case 0x00: return 0x80041F00u | 1;			/* CAP: S64A, SAM, 32 slots, two ports (NP = 1) */
		case 0x04: return a.ghc | GHC_AE;
		case 0x08: return a.is;
		case 0x0C: return has_disk() ? 3 : 1;			/* PI */
		case 0x10: return 0x00010000;				/* VS 1.0 */
		}
		return 0;
	}
	if (off >= PORT0 + 2 * PORT_STRIDE)
		return 0;
	q = &P[(off - PORT0) / PORT_STRIDE];
	if (q == &P[1] && !has_disk())
		return (off - PORT0) % PORT_STRIDE == 0x28 ? 0 : (off - PORT0) % PORT_STRIDE == 0x24 ? 0xFFFFFFFFu : (off - PORT0) % PORT_STRIDE == 0x20 ? 0x7F : 0;
	switch ((off - PORT0) % PORT_STRIDE) {
	case 0x00: return q->clb;
	case 0x04: return q->clbu;
	case 0x08: return q->fb;
	case 0x0C: return q->fbu;
	case 0x10: return q->pis;
	case 0x14: return q->pie;
	case 0x18: return (q->pcmd & ~(CMD_FR | CMD_CR)) | ((q->pcmd & CMD_FRE) ? CMD_FR : 0) | ((q->pcmd & CMD_ST) ? CMD_CR : 0);
	case 0x20: return q->tfd;
	case 0x24: return q->sig;
	case 0x28: return q->ssts;
	case 0x2C: return q->sctl;
	case 0x30: return q->serr;
	case 0x34: return q->sact;
	case 0x38: return q->ci;
	}
	return 0;
}

void
ahci_write(uint32_t off, uint32_t v)
{
	struct port *q;

	ahci_wr++;
	ahci_wlog[ahci_wn++ & 31] = off; ahci_wlog[ahci_wn++ & 31] = v;
	if (off < PORT0) {
		switch (off) {
		case 0x04:
			if (v & GHC_HR) {				/* HBA reset: the registers go back, the devices stay */
				for (unsigned i = 0; i < 2; i++) {
					P[i].pis = P[i].pie = P[i].ci = P[i].sact = P[i].serr = 0;
					P[i].clb = P[i].clbu = P[i].fb = P[i].fbu = 0;
					P[i].pcmd = (1u << 1) | (1u << 2);
					P[i].tfd = 0x50;
				}
				a.ghc = GHC_AE;
				a.is = 0;
				break;
			}
			a.ghc = (v & GHC_IE) | GHC_AE;
			raise();
			break;
		case 0x08:
			a.is &= ~v;					/* write 1 to clear: the port's own bits go through PxIS */
			break;
		}
		return;
	}
	if (off >= PORT0 + 2 * PORT_STRIDE)
		return;
	q = &P[(off - PORT0) / PORT_STRIDE];
	if (q == &P[1] && !has_disk())
		return;
	switch ((off - PORT0) % PORT_STRIDE) {
	case 0x00: q->clb = v & ~0x3FFu; break;
	case 0x04: q->clbu = v; break;
	case 0x08: q->fb = v & ~0xFFu; break;
	case 0x0C: q->fbu = v; break;
	case 0x10: q->pis &= ~v; raise(); break;
	case 0x14: q->pie = v; raise(); break;
	case 0x18:
		q->pcmd = v & ~(CMD_FR | CMD_CR | 0xF0000000u);
		if (!(v & CMD_ST))
			q->ci = 0;					/* stopping the port drops what was outstanding (only after a fatal error is anything) */
		break;
	case 0x2C: q->sctl = v; break;
	case 0x30: q->serr &= ~v; break;
	case 0x34: break;
	case 0x38:
		if (!(q->pcmd & CMD_ST))
			break;
		for (unsigned i = 0; i < 32; i++)
			if (v & (1u << i)) {
#ifdef MUT_AHCI_BAD_POINTER_SILENT
				(void)run_slot(q, i);			/* as it was: the command vanishes, no error, no interrupt */
#else
				if (run_slot(q, i) != 0) {		/* the controller stops: this command and those after it stay in PxCI until the driver clears ST */
					q->pis |= IS_HBFS;
					q->ci |= v & ~((1u << i) - 1);
					break;
				}
#endif
				q->ci &= ~(1u << i);
			}
		raise();
		break;
	}
}
