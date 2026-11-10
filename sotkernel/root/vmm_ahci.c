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
#define IS_TFES		(1u << 30)

static struct {
	uint32_t ghc, is;
	uint32_t clb, clbu, fb, fbu, pis, pie, pcmd, tfd, sig, ssts, sctl, serr, sact, ci;
	int on;
} a;

/* the disk's size is not known when the PCI devices are built (the disk is opened after): ask each time */
static uint64_t media_sectors(void) { return blk_bytes() / SECT; }

uint32_t ahci_cmds, ahci_irqs, ahci_rd, ahci_wr, ahci_wlog[32], ahci_wn, ahci_ops[16], ahci_nops;

void
ahci_init(void)
{
	a.on = 1;
	a.ghc = GHC_AE;
	a.pcmd = (1u << 1) | (1u << 2);					/* SUD, POD */
	a.tfd = 0x50;
	a.sig = 0xEB140101;						/* ATAPI */
	a.ssts = 0x133;							/* device present, 3 Gb/s, active */
}

int
ahci_present(void)
{
	return a.on;
}

static void
raise(void)
{
	int pend = (a.pis & a.pie) != 0;

	a.is = pend ? 1 : 0;
	if (pend && (a.ghc & GHC_IE)) {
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

/* READ(10/12) straight into the PRDT: no staging buffer for a read of any size */
static int
prdt_read(uint64_t ct, unsigned prdtl, uint32_t lba, uint32_t cnt, uint32_t *done)
{
	uint64_t pos = (uint64_t)lba * SECT, left = (uint64_t)cnt * SECT;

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
		if (blk_read(pos / 512, d, n / 512) != 0)
			return -1;
		pos += n;
		left -= n;
		*done += n;
	}
	return 0;
}

/* a PIO data-in command: the controller tells the driver, with a PIO Setup FIS, how many bytes it moved (AhciPioTransfer in the firmware waits for it) */
static void
pio_setup(uint32_t bytes)
{
	if (a.pcmd & CMD_FRE) {
		uint8_t *f = gp((uint64_t)a.fb | (uint64_t)a.fbu << 32, 0x100);

		if (f) {
			uint8_t *r = f + 0x20;

			memset(r, 0, 20);
			r[0] = 0x5F; r[1] = 0x60;			/* PIO Setup, interrupt, device to host */
			r[2] = 0x58; r[3] = 0;
			r[15] = 0x50;					/* E_Status: the status after the transfer */
			r[16] = (uint8_t)bytes; r[17] = (uint8_t)(bytes >> 8);
		}
	}
	a.pis |= 2;							/* PxIS.PSS */
}

static void
d2h(uint8_t status, uint8_t err)
{
	a.tfd = (uint32_t)err << 8 | status;
	if (a.pcmd & CMD_FRE) {
		uint8_t *f = gp((uint64_t)a.fb | (uint64_t)a.fbu << 32, 0x100);

		if (f) {
			uint8_t *r = f + 0x40;

			memset(r, 0, 20);
			r[0] = 0x34; r[1] = 0x40; r[2] = status; r[3] = err;
			r[4] = 1; r[12] = 1;					/* the ATAPI signature: LBA mid and high 0x14 0xEB, count 1 */
			r[5] = 0x14; r[6] = 0xEB;
		}
	}
	a.pis |= IS_DHRS | (err ? IS_TFES : 0);
}

/* one command of the list */
static void
run_slot(unsigned slot)
{
	uint32_t *h = (uint32_t *)gp(((uint64_t)a.clb | (uint64_t)a.clbu << 32) + slot * 32, 32);
	uint64_t ct;
	const uint8_t *t;
	uint8_t cmd;
	unsigned prdtl;

	if (!h)
		return;
	prdtl = h[0] >> 16;
	ct = (uint64_t)h[2] | (uint64_t)h[3] << 32;
	t = gp(ct, 0x80);
	if (!t)
		return;
	cmd = t[2];
	ahci_cmds++;
	ahci_ops[ahci_nops++ & 15] = (uint32_t)cmd << 8 | (cmd == 0xA0 ? t[0x40] : 0);
	h[1] = 0;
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
		pio_setup(h[1]);
		d2h(0x50, 0);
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

			if ((uint64_t)lba + cnt > media_sectors() || prdt_read(ct, prdtl, lba, cnt, &got) != 0)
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
			pio_setup(got);
		if (bad)
			d2h(0x51, 0x50);				/* check condition, sense key 5 (illegal request) */
		else
			d2h(0x50, 0);
		break;
	}
	case 0x08: case 0x90: case 0xEF: case 0xE0: case 0xE1: case 0xE7: case 0xEA: case 0xB0:
		d2h(0x50, 0);
		break;
	default:
		d2h(0x51, 0x04);					/* aborted (IDENTIFY DEVICE and the rest of ATA are not for an ATAPI drive) */
	}
}

uint32_t
ahci_read(uint32_t off)
{
	ahci_rd++;
	if (off < PORT0) {
		switch (off) {
		case 0x00: return 0x80041F00u;				/* CAP: S64A, SAM, 32 slots, one port */
		case 0x04: return a.ghc | GHC_AE;
		case 0x08: return a.is;
		case 0x0C: return 1;					/* PI */
		case 0x10: return 0x00010000;				/* VS 1.0 */
		}
		return 0;
	}
	switch (off - PORT0) {
	case 0x00: return a.clb;
	case 0x04: return a.clbu;
	case 0x08: return a.fb;
	case 0x0C: return a.fbu;
	case 0x10: return a.pis;
	case 0x14: return a.pie;
	case 0x18: return (a.pcmd & ~(CMD_FR | CMD_CR)) | ((a.pcmd & CMD_FRE) ? CMD_FR : 0) | ((a.pcmd & CMD_ST) ? CMD_CR : 0);
	case 0x20: return a.tfd;
	case 0x24: return a.sig;
	case 0x28: return a.ssts;
	case 0x2C: return a.sctl;
	case 0x30: return a.serr;
	case 0x34: return a.sact;
	case 0x38: return a.ci;
	}
	return 0;
}

void
ahci_write(uint32_t off, uint32_t v)
{
	ahci_wr++;
	ahci_wlog[ahci_wn++ & 31] = off; ahci_wlog[ahci_wn++ & 31] = v;
	if (off < PORT0) {
		switch (off) {
		case 0x04:
			if (v & GHC_HR) {				/* HBA reset: the registers go back, the device stays */
				a.pis = a.pie = a.ci = a.sact = a.serr = 0;
				a.clb = a.clbu = a.fb = a.fbu = 0;
				a.pcmd = (1u << 1) | (1u << 2);
				a.tfd = 0x50;
				a.ghc = GHC_AE;
				a.is = 0;
				break;
			}
			a.ghc = (v & GHC_IE) | GHC_AE;
			raise();
			break;
		case 0x08:
			a.is &= ~v;
			break;
		}
		return;
	}
	switch (off - PORT0) {
	case 0x00: a.clb = v & ~0x3FFu; break;
	case 0x04: a.clbu = v; break;
	case 0x08: a.fb = v & ~0xFFu; break;
	case 0x0C: a.fbu = v; break;
	case 0x10: a.pis &= ~v; raise(); break;
	case 0x14: a.pie = v; raise(); break;
	case 0x18: a.pcmd = v & ~(CMD_FR | CMD_CR | 0xF0000000u); break;
	case 0x2C: a.sctl = v; break;
	case 0x30: a.serr &= ~v; break;
	case 0x34: break;
	case 0x38:
		if (!(a.pcmd & CMD_ST))
			break;
		for (unsigned i = 0; i < 32; i++)
			if (v & (1u << i)) {
				run_slot(i);
				a.ci &= ~(1u << i);
			}
		raise();
		break;
	}
}
