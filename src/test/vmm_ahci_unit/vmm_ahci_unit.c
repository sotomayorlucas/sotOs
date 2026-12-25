/* Host unit · the monitor's AHCI controller (sotkernel/root/vmm_ahci.c), the device through which the guest hands the monitor the
 * most addresses: the command list, each command's table, every entry of its PRDT (64 bits of address, up to 4 MiB of length) and the
 * place for the received FISes.  No guest, no kernel.
 *
 * vmm_ahci.c is compiled INTO this file behind a vmm.h that is this file's; the guest's RAM is a heap block of exactly its size (under
 * ASan a byte outside it is a crash), gpa_ptr() is the monitor's own gpa_lookup() over it, and the two disks are heap blocks behind
 * the disk layer's own contract (what does not fit is refused whole, and counted: the model is meant never to ask).
 *
 *   what a driver does     reads the capabilities, starts a port, IDENTIFY (PACKET) DEVICE, the SCSI commands of a CD-ROM through
 *                          PACKET, the disk's reads and writes with 28 and 48 bits of address, by DMA and by PIO; each answer is
 *                          compared with the image, and the guest's RAM with a copy: nothing changes but what the command names;
 *   what it must not do    read or write past the end of the disk (a write that runs off the end puts nothing on it), give a PRDT
 *                          entry that is not whole sectors;
 *   what a hostile guest   names a buffer, a command list, a command table or a FIS area outside the RAM, across its end, ending
 *   does                   at 2^64 or wrapping past it; makes the first buffer of a transfer the PRDT itself, so the second entry
 *                          is one the disk wrote; and then 60000 commands with every field drawn from those edges.
 *
 * What it found in the model, fixed with it: READ LOG EXT of more than one page wrote every page over the first and counted them
 * all; a command whose list or table was not in the RAM vanished (PxCI clear, no error, no interrupt) where a controller reports a
 * host bus fatal error and stops.
 *
 * -DMUT_GPA_SUM_WRAPS (gpa + n compared as a sum), -DMUT_AHCI_NO_LBA_BOUND (the transfer is not checked against the disk before it
 * starts), -DMUT_AHCI_LOG_REPEATS and -DMUT_AHCI_BAD_POINTER_SILENT (the two as they were) must each make it die. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VMM_H
#include "vmm_gpa.h"

#define RAM_LEN		0x200000ULL
#define CD_SECTS	48u				/* 2048-byte sectors */
#define DSK_SECTS	256u				/* 512-byte sectors: what one 28-bit command moves at most */
static uint8_t *guest_ram, *snap, *cd, *dsk, *dsk0;
static uint64_t cd_len = CD_SECTS * 2048ULL, dsk_len = DSK_SECTS * 512ULL;
static unsigned long irqs, asked_beyond;

static uint8_t *gpa_ptr(uint64_t gpa, uint64_t n) { return gpa_lookup(gpa, n, guest_ram, RAM_LEN, 0, 0, 0); }
static void pci_ahci_irq(void) { irqs++; }
static uint64_t blk_bytes(void) { return cd_len; }
static uint64_t blkd_bytes(void) { return dsk_len; }

/* the disk layer's contract (vmm_blk.c, bd_xfer): a request that does not fit is refused whole */
static int
disk_io(uint8_t *img, uint64_t len, uint64_t lba512, void *buf, unsigned nsect, int wr)
{
	if (lba512 > len / 512 || nsect > len / 512 - lba512) {
		asked_beyond++;
		return -1;
	}
	if (wr)
		memcpy(img + lba512 * 512, buf, (size_t)nsect * 512);
	else
		memcpy(buf, img + lba512 * 512, (size_t)nsect * 512);
	return 0;
}
static int blk_read(uint64_t lba512, void *dst, unsigned nsect) { return disk_io(cd, cd_len, lba512, dst, nsect, 0); }
static int blkd_read(uint64_t lba512, void *dst, unsigned nsect) { return disk_io(dsk, dsk_len, lba512, dst, nsect, 0); }
static int blkd_write(uint64_t lba512, const void *src, unsigned nsect) { return disk_io(dsk, dsk_len, lba512, (void *)(uintptr_t)src, nsect, 1); }

void ahci_init(void);
int ahci_present(void);
uint32_t ahci_read(uint32_t off);
void ahci_write(uint32_t off, uint32_t v);
#define raise ahci_raise_					/* the model's own name for "work out the interrupt" is libc's too */

#include "../../../sotkernel/root/vmm_ahci.c"

static unsigned long checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("[vmm-ahci-unit] FAIL line %d: %s\n", __LINE__, #c); exit(1); } } while (0)

/* ---- the guest's side */
#define CLB0		0x10000ULL			/* port 0: its command list and its received-FIS area */
#define FB0		0x11000ULL
#define CLB1		0x14000ULL			/* port 1 */
#define FB1		0x15000ULL
#define CT		0x12000ULL			/* the command table; its PRDT starts 0x80 in */
#define BUF		0x40000ULL			/* data */
#define PX(p, r)	(0x100u + (uint32_t)(p) * 0x80u + (r))
enum { PxCLB = 0x00, PxCLBU = 0x04, PxFB = 0x08, PxFBU = 0x0C, PxIS = 0x10, PxIE = 0x14, PxCMD = 0x18, PxTFD = 0x20, PxSIG = 0x24, PxSSTS = 0x28, PxCI = 0x38 };
#define HBFS		(1u << 29)
#define TFES		(1u << 30)
#define ABORTED		0x0451u				/* PxTFD: error register 0x04, status 0x51 */
#define CHK_COND	0x5051u				/* an ATAPI check condition, sense key 5 */

static void
port_start(unsigned p, uint64_t clb, uint64_t fb, int fre)
{
	ahci_write(PX(p, PxCMD), 0x6);						/* stop: clears whatever a fatal error left in PxCI */
	ahci_write(PX(p, PxCLB), (uint32_t)clb); ahci_write(PX(p, PxCLBU), (uint32_t)(clb >> 32));
	ahci_write(PX(p, PxFB), (uint32_t)fb); ahci_write(PX(p, PxFBU), (uint32_t)(fb >> 32));
	ahci_write(PX(p, PxIS), 0xFFFFFFFFu);
	ahci_write(PX(p, PxIE), 0xFFFFFFFFu);
	ahci_write(PX(p, PxCMD), 0x6 | (fre ? 0x10 : 0) | 0x1);
}

/* a register FIS, host to device.  A 48-bit command carries bits 24-47 of the address in bytes 8-10; a 28-bit one, bits 24-27 in the device byte */
static void
cfis(uint64_t ct, uint8_t cmd, uint64_t lba, uint32_t count, int ext)
{
	uint8_t *t = guest_ram + ct;

	memset(t, 0, 0x80);
	t[0] = 0x27; t[1] = 0x80; t[2] = cmd;
	t[4] = (uint8_t)lba; t[5] = (uint8_t)(lba >> 8); t[6] = (uint8_t)(lba >> 16);
	t[7] = (uint8_t)(0x40 | (ext ? 0 : (lba >> 24) & 0xF));
	if (ext) {
		t[8] = (uint8_t)(lba >> 24); t[9] = (uint8_t)(lba >> 32); t[10] = (uint8_t)(lba >> 40);
	}
	t[12] = (uint8_t)count; t[13] = (uint8_t)(count >> 8);
}

static void
packet(uint64_t ct, const uint8_t *cdb, unsigned n)
{
	cfis(ct, 0xA0, 0, 0, 0);
	memcpy(guest_ram + ct + 0x40, cdb, n);
}

static void
prd(uint64_t ct, unsigned i, uint64_t dba, uint32_t bytes)
{
	uint32_t e[4] = { (uint32_t)dba, (uint32_t)(dba >> 32), 0, bytes - 1 };

	memcpy(guest_ram + ct + 0x80 + (uint64_t)i * 16, e, 16);
}

static void
header(uint64_t clb, unsigned slot, uint64_t ct, unsigned prdtl)
{
	uint32_t h[8] = { 5u | (uint32_t)prdtl << 16, 0xDEADu, (uint32_t)ct, (uint32_t)(ct >> 32), 0, 0, 0, 0 };

	memcpy(guest_ram + clb + slot * 32, h, 32);
}

/* the driver's side of one command: its header, a copy of the RAM as it is now, PxCI.  Returns PxTFD. */
static uint32_t
go(unsigned p, uint64_t clb, unsigned slot, uint64_t ct, unsigned prdtl)
{
	header(clb, slot, ct, prdtl);
	ahci_write(PX(p, PxIS), 0xFFFFFFFFu);
	memcpy(snap, guest_ram, RAM_LEN);
	ahci_write(PX(p, PxCI), 1u << slot);
	return ahci_read(PX(p, PxTFD));
}

/* PRDBC, the count of bytes the controller says it moved */
static uint32_t
moved(uint64_t clb, unsigned slot)
{
	uint32_t v;

	memcpy(&v, guest_ram + clb + slot * 32 + 4, 4);
	return v;
}

/* how many bytes of the guest's RAM are not as they were before the last go(), outside the spans given */
struct span { uint64_t at, n; };
static unsigned long
changed_outside(const struct span *ok, unsigned nok)
{
	unsigned long bad = 0;

	for (uint64_t a = 0; a < RAM_LEN; a++) {
		int allowed = 0;

		if (guest_ram[a] == snap[a])
			continue;
		for (unsigned k = 0; k < nok; k++)
			if (a >= ok[k].at && a - ok[k].at < ok[k].n)
				allowed = 1;
		bad += !allowed;
	}
	return bad;
}
#define ONLY(...)	(changed_outside((const struct span[]){ { 0, 0 }, __VA_ARGS__ }, sizeof((const struct span[]){ { 0, 0 }, __VA_ARGS__ }) / sizeof(struct span)) == 0)
#define NOTHING		(changed_outside(0, 0) == 0)
/* what every completed command writes: its count in the header, and the two FISes a port with FRE set receives */
#define DONE(clb, fb, slot)	{ (clb) + (slot) * 32 + 4, 4 }, { (fb) + 0x20, 20 }, { (fb) + 0x40, 20 }

/* an ATA string (byte-swapped words) against a C one */
static int
ata_is(const uint8_t *b, const char *s)
{
	for (unsigned i = 0; s[i]; i++)
		if (b[i ^ 1] != (uint8_t)s[i])
			return 0;
	return 1;
}

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static int all(const uint8_t *p, size_t n, uint8_t v) { for (size_t i = 0; i < n; i++) if (p[i] != v) return 0; return 1; }

static uint64_t rs = 0x9E3779B97F4A7C15ULL;
static uint64_t
rnd(void)
{
	rs ^= rs >> 12; rs ^= rs << 25; rs ^= rs >> 27;
	return rs * 0x2545F4914F6CDD1DULL;
}

/* an address a hostile driver would try: mostly in the RAM, the rest on its end, past it, at the top of the 64 bits, or one of its own structures */
static uint64_t
edge_addr(void)
{
	static const uint64_t own[] = { CLB0, FB0, CLB1, FB1, CT, CT + 0x80, BUF };

	switch (rnd() % 10) {
	case 0: return RAM_LEN - rnd() % 8192;
	case 1: return RAM_LEN + rnd() % 8192;
	case 2: return 0 - rnd() % 8192;
	case 3: return rnd();
	case 4: return own[rnd() % 7];
	default: return (rnd() % RAM_LEN) & ~511ULL;
	}
}

int
main(void)
{
	static const uint8_t ata_cmds[] = { 0xEC, 0x25, 0x35, 0x3D, 0xC8, 0xCA, 0x20, 0x30, 0x24, 0x34, 0x40, 0x2F, 0x47, 0xE7, 0xA1, 0xA0, 0xA0, 0xA0, 0x77 };
	static const uint8_t cdb_ops[] = { 0x00, 0x03, 0x12, 0x25, 0x28, 0x28, 0xA8, 0xA8, 0x43, 0x4A, 0x5A, 0x46, 0xFF };
	static const uint64_t lbas[] = { 0, 1, DSK_SECTS - 1, DSK_SECTS, CD_SECTS - 1, CD_SECTS, 0x0FFFFFFF, 0xFFFFFFFFULL, 0xFFFFFFFFFFFFULL };
	static const uint32_t counts[] = { 0, 1, 2, 8, 255, 256, 65535 };
	static const uint32_t lens[] = { 1, 16, 511, 512, 513, 1024, 2048, 4096, 0x20000, 0x400000 };
	static const uint64_t bad_buf[] = { RAM_LEN, RAM_LEN - 256, RAM_LEN - 1, 0xFFFFFFFFFFFFFE00ULL, 0xFFFFFFFFFFFFFF00ULL, 0xFFFFFFFFFFFFFFFFULL, 1ULL << 32, 1ULL << 63 };
	static const uint64_t bad_ct[] = { RAM_LEN, RAM_LEN - 0x40, 0xFFFFFFFFFFFFFF80ULL, 0xFFFFFFFFFFFFFFC0ULL, 1ULL << 40 };
	static const uint64_t bad_clb[] = { RAM_LEN, 0xFFFFFFFFFFFFFC00ULL, 1ULL << 40 };
	static const uint64_t bad_fb[] = { RAM_LEN, 0xFFFFFFFFFFFFFF00ULL, 1ULL << 40 };
	unsigned long n, ran_ok = 0, ran_err = 0, fatal = 0;
	uint8_t *b, cdb[12];
	uint32_t e[4];

	guest_ram = malloc(RAM_LEN); snap = malloc(RAM_LEN); cd = malloc(cd_len); dsk = malloc(dsk_len); dsk0 = malloc(dsk_len);
	if (!guest_ram || !snap || !cd || !dsk || !dsk0)
		return 2;
	for (uint64_t i = 0; i < RAM_LEN; i++)
		guest_ram[i] = (uint8_t)(i * 7 + (i >> 8) * 13 + 0x5A);
	for (uint64_t i = 0; i < cd_len; i++)
		cd[i] = (uint8_t)(i * 31 + (i >> 11) * 17 + 1);
	for (uint64_t i = 0; i < dsk_len; i++)
		dsk[i] = (uint8_t)(i * 3 + (i >> 9) * 29 + 2);
	b = guest_ram + BUF;

	/* ---- what a driver reads first */
	ahci_init();
	CHECK(ahci_present());
	CHECK(ahci_read(0x00) >> 31 && (ahci_read(0x00) & 0x1F) == 1);				/* 64-bit addresses, two ports */
	CHECK(ahci_read(0x04) >> 31 && ahci_read(0x0C) == 3 && ahci_read(0x10) == 0x00010000);	/* AHCI enabled, both ports there */
	CHECK(ahci_read(PX(0, PxSIG)) == 0xEB140101u && ahci_read(PX(1, PxSIG)) == 0x00000101u);
	CHECK((ahci_read(PX(0, PxSSTS)) & 0xF) == 3 && (ahci_read(PX(1, PxSSTS)) & 0xF) == 3);
	dsk_len = 0;										/* no disk attached: port 1 is an empty port, and takes no write */
	CHECK(ahci_read(0x0C) == 1 && ahci_read(PX(1, PxSSTS)) == 0 && ahci_read(PX(1, PxSIG)) == 0xFFFFFFFFu && ahci_read(PX(1, PxTFD)) == 0x7F);
	ahci_write(PX(1, PxCLB), (uint32_t)CLB1);
	CHECK(ahci_read(PX(1, PxCLB)) == 0);
	dsk_len = DSK_SECTS * 512ULL;
	for (uint32_t off = 0x200; off < 0x1100; off += 4) {					/* past the two ports: nothing */
		ahci_write(off, 0xFFFFFFFFu);
		CHECK(ahci_read(off) == 0);
	}
	ahci_write(0x04, 2);									/* interrupts on */

	/* ---- port 0, the CD-ROM */
	port_start(0, CLB0, FB0, 1);
	CHECK(ahci_read(PX(0, PxCLB)) == CLB0 && ahci_read(PX(0, PxFB)) == FB0);
	CHECK((ahci_read(PX(0, PxCMD)) & 0xC011) == 0xC011);					/* CR and FR follow ST and FRE */
	cfis(CT, 0xA1, 0, 0, 0); prd(CT, 0, BUF, 512);						/* IDENTIFY PACKET DEVICE */
	n = irqs;
	CHECK(go(0, CLB0, 0, CT, 1) == 0x50 && moved(CLB0, 0) == 512 && irqs == n + 1 && (ahci_read(0x08) & 1));
	CHECK(ahci_read(PX(0, PxIS)) == 3 && ahci_read(PX(0, PxCI)) == 0);			/* a D2H FIS and a PIO setup FIS came */
	CHECK(b[0] == 0xC0 && b[1] == 0x85 && ata_is(b + 54, "SOTK VMM CD-ROM"));
	CHECK(guest_ram[FB0 + 0x20] == 0x5F && guest_ram[FB0 + 0x30] == 0x00 && guest_ram[FB0 + 0x31] == 0x02);	/* 512 bytes by PIO */
	CHECK(guest_ram[FB0 + 0x40] == 0x34 && guest_ram[FB0 + 0x42] == 0x50 && guest_ram[FB0 + 0x45] == 0x14 && guest_ram[FB0 + 0x46] == 0xEB);
	CHECK(ONLY(DONE(CLB0, FB0, 0), { BUF, 512 }));
	ahci_write(PX(0, PxIS), 0xFFFFFFFFu);
	CHECK(ahci_read(PX(0, PxIS)) == 0 && ahci_read(0x08) == 0);

	memset(cdb, 0, 12); cdb[0] = 0x25;							/* READ CAPACITY */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 8);
	CHECK(go(0, CLB0, 1, CT, 1) == 0x50 && moved(CLB0, 1) == 8 && be32(b) == CD_SECTS - 1 && be32(b + 4) == 2048);
	CHECK(ONLY(DONE(CLB0, FB0, 1), { BUF, 8 }));
	memset(cdb, 0, 12); cdb[0] = 0x12; cdb[4] = 36;						/* INQUIRY */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 36);
	CHECK(go(0, CLB0, 2, CT, 1) == 0x50 && moved(CLB0, 2) == 36 && b[0] == 0x05 && memcmp(b + 8, "SOTK    VMM CD-ROM", 18) == 0);
	cdb[4] = 5;										/* ...asking for five bytes gets five */
	packet(CT, cdb, 12); prd(CT, 0, BUF + 0x100, 36);
	CHECK(go(0, CLB0, 2, CT, 1) == 0x50 && moved(CLB0, 2) == 5 && ONLY(DONE(CLB0, FB0, 2), { BUF + 0x100, 5 }));
	memset(cdb, 0, 12); cdb[0] = 0x03; cdb[4] = 18;						/* REQUEST SENSE */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 18);
	CHECK(go(0, CLB0, 3, CT, 1) == 0x50 && moved(CLB0, 3) == 18 && b[0] == 0x70);
	memset(cdb, 0, 12);									/* TEST UNIT READY: no data, so no PIO setup FIS */
	packet(CT, cdb, 12);
	CHECK(go(0, CLB0, 4, CT, 0) == 0x50 && moved(CLB0, 4) == 0 && ahci_read(PX(0, PxIS)) == 1);
	CHECK(ONLY(DONE(CLB0, FB0, 4)));
	memset(cdb, 0, 12); cdb[0] = 0x28; cdb[5] = 3; cdb[8] = 2;				/* READ(10): two sectors from the fourth, in two buffers */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 2048); prd(CT, 1, BUF + 0x2000, 2048);
	CHECK(go(0, CLB0, 5, CT, 2) == 0x50 && moved(CLB0, 5) == 4096);
	CHECK(memcmp(b, cd + 3 * 2048, 2048) == 0 && memcmp(b + 0x2000, cd + 4 * 2048, 2048) == 0);
	CHECK(ONLY(DONE(CLB0, FB0, 5), { BUF, 2048 }, { BUF + 0x2000, 2048 }));
	memset(cdb, 0, 12); cdb[0] = 0xA8; cdb[5] = CD_SECTS - 1; cdb[9] = 1;			/* READ(12): the last sector */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 2048);
	CHECK(go(0, CLB0, 6, CT, 1) == 0x50 && moved(CLB0, 6) == 2048 && memcmp(b, cd + (CD_SECTS - 1) * 2048, 2048) == 0);
	memset(cdb, 0, 12); cdb[0] = 0x28; cdb[8] = CD_SECTS;					/* the whole disc at once */
	packet(CT, cdb, 12); prd(CT, 0, BUF, (uint32_t)cd_len);
	CHECK(go(0, CLB0, 7, CT, 1) == 0x50 && moved(CLB0, 7) == cd_len && memcmp(b, cd, cd_len) == 0);
	CHECK(ONLY(DONE(CLB0, FB0, 7), { BUF, cd_len }));
	memset(cdb, 0, 12); cdb[0] = 0x43; cdb[8] = 20;						/* READ TOC: one track, and where the disc ends */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 20);
	CHECK(go(0, CLB0, 8, CT, 1) == 0x50 && moved(CLB0, 8) == 20 && be32(b + 16) == CD_SECTS);
	memset(cdb, 0, 12); cdb[0] = 0xFF;							/* a command it does not have */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 512);
	CHECK(go(0, CLB0, 9, CT, 1) == CHK_COND && moved(CLB0, 9) == 0 && (ahci_read(PX(0, PxIS)) & TFES) && ONLY(DONE(CLB0, FB0, 9)));
	cfis(CT, 0xEC, 0, 0, 0); prd(CT, 0, BUF, 512);						/* IDENTIFY DEVICE is not for an ATAPI drive: aborted, with its signature */
	CHECK(go(0, CLB0, 10, CT, 1) == ABORTED && guest_ram[FB0 + 0x45] == 0x14 && guest_ram[FB0 + 0x46] == 0xEB && ONLY(DONE(CLB0, FB0, 10)));

	/* ---- port 1, the disk */
	port_start(1, CLB1, FB1, 1);
	cfis(CT, 0xEC, 0, 0, 0); prd(CT, 0, BUF, 512);						/* IDENTIFY DEVICE */
	CHECK(go(1, CLB1, 0, CT, 1) == 0x50 && moved(CLB1, 0) == 512 && ata_is(b + 54, "SOTK VMM DISK") && (ahci_read(0x08) & 2));
	CHECK((b[120] | b[121] << 8 | b[122] << 16) == DSK_SECTS && (b[200] | b[201] << 8) == DSK_SECTS && (b[167] & 0x04));	/* its size twice, and 48-bit addresses */
	CHECK(guest_ram[FB1 + 0x45] == 0 && guest_ram[FB1 + 0x46] == 0 && ONLY(DONE(CLB1, FB1, 0), { BUF, 512 }));
	cfis(CT, 0x25, 5, 4, 1); prd(CT, 0, BUF, 2048);						/* READ DMA EXT */
	CHECK(go(1, CLB1, 1, CT, 1) == 0x50 && moved(CLB1, 1) == 2048 && memcmp(b, dsk + 5 * 512, 2048) == 0 && ahci_read(PX(1, PxIS)) == 1);
	CHECK(ONLY(DONE(CLB1, FB1, 1), { BUF, 2048 }));
	cfis(CT, 0x20, 7, 1, 0); prd(CT, 0, BUF, 512);						/* READ SECTORS: by PIO, so a PIO setup FIS too */
	CHECK(go(1, CLB1, 2, CT, 1) == 0x50 && memcmp(b, dsk + 7 * 512, 512) == 0 && ahci_read(PX(1, PxIS)) == 3);
	memset(b, 0xA5, 1024);
	cfis(CT, 0x35, 9, 2, 1); prd(CT, 0, BUF, 1024);						/* WRITE DMA EXT */
	CHECK(go(1, CLB1, 3, CT, 1) == 0x50 && moved(CLB1, 3) == 1024 && all(dsk + 9 * 512, 1024, 0xA5) && dsk[9 * 512 - 1] != 0xA5 && dsk[11 * 512] != 0xA5);
	CHECK(ONLY(DONE(CLB1, FB1, 3)));							/* a write leaves the RAM as it was */
	memset(b, 0x3C, 512);
	cfis(CT, 0xCA, 200, 1, 0); prd(CT, 0, BUF, 512);					/* WRITE DMA, 28 bits */
	CHECK(go(1, CLB1, 4, CT, 1) == 0x50 && all(dsk + 200 * 512, 512, 0x3C));
	cfis(CT, 0xC8, 0, 0, 0); prd(CT, 0, BUF, (uint32_t)dsk_len);				/* READ DMA with a count of 0: 256 sectors, here the whole disk */
	CHECK(go(1, CLB1, 5, CT, 1) == 0x50 && moved(CLB1, 5) == dsk_len && memcmp(b, dsk, dsk_len) == 0);
	cfis(CT, 0xE7, 0, 0, 0);								/* FLUSH CACHE */
	CHECK(go(1, CLB1, 6, CT, 0) == 0x50 && ONLY(DONE(CLB1, FB1, 6)));
	cfis(CT, 0x77, 0, 0, 0); prd(CT, 0, BUF, 512);						/* a command it does not have */
	CHECK(go(1, CLB1, 7, CT, 1) == ABORTED && (ahci_read(PX(1, PxIS)) & TFES) && ONLY(DONE(CLB1, FB1, 7)));
	cfis(CT, 0x25, 0, 4, 1); prd(CT, 0, BUF, 512);						/* a PRDT shorter than the transfer: what fits moves, and the count says so */
	CHECK(go(1, CLB1, 8, CT, 1) == 0x50 && moved(CLB1, 8) == 512 && ONLY(DONE(CLB1, FB1, 8), { BUF, 512 }));
	cfis(CT, 0x25, 0, 1, 1); prd(CT, 0, BUF, 4096);						/* ...and one longer: the transfer's bytes and no more */
	CHECK(go(1, CLB1, 9, CT, 1) == 0x50 && moved(CLB1, 9) == 512 && ONLY(DONE(CLB1, FB1, 9), { BUF, 512 }));
	cfis(CT, 0x25, 0, 2, 1); prd(CT, 0, BUF, 1000); prd(CT, 1, BUF + 0x1000, 24);		/* an entry that is not whole sectors: the model does not take it */
	CHECK(go(1, CLB1, 10, CT, 2) == ABORTED && ONLY(DONE(CLB1, FB1, 10)));
	memset(b, 0xEE, 2048);
	cfis(CT, 0x2F, 0, 2, 1); prd(CT, 0, BUF, 2048);						/* READ LOG EXT, two pages: both come, one after the other */
	CHECK(go(1, CLB1, 11, CT, 1) == 0x50 && moved(CLB1, 11) == 1024 && all(b, 1024, 0) && all(b + 1024, 1024, 0xEE));
	memset(b, 0xEE, 2048);
	cfis(CT, 0x47, 0, 3, 1); prd(CT, 0, BUF, 512);						/* ...and with room for one, the count is of one */
	CHECK(go(1, CLB1, 12, CT, 1) == 0x50 && moved(CLB1, 12) == 512 && all(b, 512, 0) && all(b + 512, 512, 0xEE));

	/* ---- the end of the disk */
	memcpy(dsk0, dsk, dsk_len);
	cfis(CT, 0x25, DSK_SECTS - 1, 1, 1); prd(CT, 0, BUF, 512);				/* the last sector is there */
	CHECK(go(1, CLB1, 0, CT, 1) == 0x50 && memcmp(b, dsk + (DSK_SECTS - 1) * 512, 512) == 0);
	for (unsigned k = 0; k < 5; k++) {
		static const struct { uint8_t cmd; uint64_t lba; uint32_t cnt; int ext; } past[5] = {
			{ 0x25, DSK_SECTS, 1, 1 }, { 0x25, DSK_SECTS - 1, 2, 1 }, { 0x25, 0xFFFFFFFFFFFFULL, 0, 1 }, { 0xC8, 0x0FFFFFFF, 0, 0 }, { 0x25, 0, 0, 1 } };

		cfis(CT, past[k].cmd, past[k].lba, past[k].cnt, past[k].ext); prd(CT, 0, BUF, 0x20000);
		CHECK(go(1, CLB1, 1, CT, 1) == ABORTED && moved(CLB1, 1) == 0 && ONLY(DONE(CLB1, FB1, 1)));
	}
	memset(b, 0x99, 16 * 512);								/* a write of sixteen sectors, eight of them past the end: none is written */
	cfis(CT, 0x35, DSK_SECTS - 8, 16, 1); prd(CT, 0, BUF, 8 * 512); prd(CT, 1, BUF + 8 * 512, 8 * 512);
	CHECK(go(1, CLB1, 2, CT, 2) == ABORTED && memcmp(dsk, dsk0, dsk_len) == 0);
	memset(cdb, 0, 12); cdb[0] = 0x28; cdb[5] = CD_SECTS - 1; cdb[8] = 2;			/* the same on the disc */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 4096);
	CHECK(go(0, CLB0, 0, CT, 1) == CHK_COND && moved(CLB0, 0) == 0 && ONLY(DONE(CLB0, FB0, 0)));
	memset(cdb, 0xFF, 12); cdb[0] = 0xA8;							/* READ(12) of 2^32 - 1 sectors from the sector 2^32 - 1 */
	packet(CT, cdb, 12); prd(CT, 0, BUF, 4096);
	CHECK(go(0, CLB0, 1, CT, 1) == CHK_COND && ONLY(DONE(CLB0, FB0, 1)));
	CHECK(asked_beyond == 0);								/* the model never asked the disk layer for what is not there */

	/* ---- a buffer that is not in the RAM */
	prd(CT, 0, RAM_LEN - 512, 512);								/* the last 512 bytes of it are */
	cfis(CT, 0x25, 1, 1, 1);
	CHECK(go(1, CLB1, 0, CT, 1) == 0x50 && memcmp(guest_ram + RAM_LEN - 512, dsk + 512, 512) == 0 && ONLY(DONE(CLB1, FB1, 0), { RAM_LEN - 512, 512 }));
	for (unsigned k = 0; k < sizeof(bad_buf) / sizeof(bad_buf[0]); k++) {
		cfis(CT, 0x25, 1, 1, 1); prd(CT, 0, bad_buf[k], 512);				/* a read to it: aborted, nothing written */
		CHECK(go(1, CLB1, 1, CT, 1) == ABORTED && moved(CLB1, 1) == 0 && ONLY(DONE(CLB1, FB1, 1)));
		cfis(CT, 0x35, 1, 1, 1);							/* a write from it: aborted, the disk as it was */
		CHECK(go(1, CLB1, 2, CT, 1) == ABORTED && memcmp(dsk, dsk0, dsk_len) == 0 && ONLY(DONE(CLB1, FB1, 2)));
		cfis(CT, 0xEC, 0, 0, 0);							/* IDENTIFY with nowhere to put it: done, with a count of 0 */
		CHECK(go(1, CLB1, 3, CT, 1) == 0x50 && moved(CLB1, 3) == 0 && ONLY(DONE(CLB1, FB1, 3)));
		memset(cdb, 0, 12); cdb[0] = 0x28; cdb[8] = 1;					/* the disc's READ(10) */
		packet(CT, cdb, 12);
		CHECK(go(0, CLB0, 4, CT, 1) == CHK_COND && moved(CLB0, 4) == 0 && ONLY(DONE(CLB0, FB0, 4)));
		cfis(CT, 0x25, 1, 2, 1); prd(CT, 0, BUF, 512); prd(CT, 1, bad_buf[k], 512);	/* a good entry and then it: aborted; what the first moved stays moved, as when a device fails half way */
		CHECK(go(1, CLB1, 5, CT, 2) == ABORTED && moved(CLB1, 5) == 0 && ONLY(DONE(CLB1, FB1, 5), { BUF, 512 }));
	}

	/* ---- a PRDT that runs off the end of the RAM */
	cfis(RAM_LEN - 0x90, 0x25, 1, 2, 1); prd(RAM_LEN - 0x90, 0, BUF, 512);			/* its first entry is the last 16 bytes of the RAM; there is no second */
	CHECK(go(1, CLB1, 0, RAM_LEN - 0x90, 2) == ABORTED && ONLY(DONE(CLB1, FB1, 0), { BUF, 512 }));
	CHECK(go(1, CLB1, 0, RAM_LEN - 0x90, 65535) == ABORTED && ONLY(DONE(CLB1, FB1, 0), { BUF, 512 }));
	cfis(RAM_LEN - 0x90, 0xEC, 0, 0, 0); prd(RAM_LEN - 0x90, 0, BUF, 256);			/* IDENTIFY into it: the 256 bytes there is room for */
	CHECK(go(1, CLB1, 1, RAM_LEN - 0x90, 65535) == 0x50 && moved(CLB1, 1) == 256 && ONLY(DONE(CLB1, FB1, 1), { BUF, 256 }));
	cfis(RAM_LEN - 0x80, 0x25, 1, 1, 1);							/* the table ends where the RAM does: no entry at all */
	CHECK(go(1, CLB1, 2, RAM_LEN - 0x80, 1) == ABORTED && ONLY(DONE(CLB1, FB1, 2)));

	/* ---- the first buffer of a transfer is the PRDT: the second entry is whatever the disk had, and is checked as it is then */
	e[0] = 0xFFFFFE00u; e[1] = 0xFFFFFFFFu; e[2] = 0; e[3] = 511;
	memcpy(dsk + 20 * 512, e, 16); memcpy(dsk + 20 * 512 + 16, e, 16);
	memcpy(dsk0, dsk, dsk_len);
	cfis(CT, 0x25, 20, 2, 1); prd(CT, 0, CT + 0x80, 512); prd(CT, 1, BUF, 512);
	CHECK(go(1, CLB1, 3, CT, 2) == ABORTED && ONLY(DONE(CLB1, FB1, 3), { CT + 0x80, 512 }));
	cfis(CT, 0xEC, 0, 0, 0); prd(CT, 0, CT, 512);						/* a buffer that is the command table */
	CHECK(go(1, CLB1, 4, CT, 1) == 0x50 && moved(CLB1, 4) == 512 && ONLY(DONE(CLB1, FB1, 4), { CT, 512 }));
	cfis(CT, 0x25, 1, 1, 1); prd(CT, 0, CLB1, 512);						/* ...and one that is the command list, this command's header in it */
	CHECK(go(1, CLB1, 5, CT, 1) == 0x50 && moved(CLB1, 5) == 512 && ONLY(DONE(CLB1, FB1, 5), { CLB1, 512 }));

	/* ---- a command table that is not in the RAM: a host bus fatal error; the command stays in PxCI and nothing is written */
	ahci_write(PX(0, PxIS), 0xFFFFFFFFu);							/* nothing pending on the other port, so that an interrupt counted below is this port's */
	for (unsigned k = 0; k < sizeof(bad_ct) / sizeof(bad_ct[0]); k++) {
		n = irqs;
		CHECK(go(1, CLB1, 6, bad_ct[k], 1) == 0x50 && NOTHING);
		CHECK((ahci_read(PX(1, PxIS)) & HBFS) && ahci_read(PX(1, PxCI)) == 1u << 6 && irqs == n + 1);
		ahci_write(PX(1, PxCMD), 0x16);							/* the driver's way out: stop the port, which drops the command, and start it */
		CHECK(ahci_read(PX(1, PxCI)) == 0);
		ahci_write(PX(1, PxCMD), 0x17);
		cfis(CT, 0x25, 1, 1, 1); prd(CT, 0, BUF, 512);
		CHECK(go(1, CLB1, 6, CT, 1) == 0x50 && ahci_read(PX(1, PxIS)) == 1 && memcmp(b, dsk + 512, 512) == 0);
	}
	/* three commands at once, the second with a bad table: the first runs, the controller stops, the third does not */
	memset(b, 0x11, 0x3000);
	cfis(CT, 0x25, 1, 1, 1); prd(CT, 0, BUF, 512);
	cfis(CT + 0x1000, 0x25, 2, 1, 1); prd(CT + 0x1000, 0, BUF + 0x2000, 512);
	header(CLB1, 0, CT, 1); header(CLB1, 1, RAM_LEN, 1); header(CLB1, 2, CT + 0x1000, 1);
	ahci_write(PX(1, PxIS), 0xFFFFFFFFu);
	ahci_write(PX(1, PxCI), 7);
	CHECK(memcmp(b, dsk + 512, 512) == 0 && all(b + 0x2000, 512, 0x11));
	CHECK(ahci_read(PX(1, PxCI)) == 6 && (ahci_read(PX(1, PxIS)) & HBFS));
	ahci_write(0x04, 1);									/* a reset of the controller clears it too */
	CHECK(ahci_read(PX(1, PxCI)) == 0 && ahci_read(PX(1, PxIS)) == 0 && ahci_read(PX(1, PxCLB)) == 0 && !(ahci_read(PX(1, PxCMD)) & 1));
	memcpy(snap, guest_ram, RAM_LEN);
	n = ahci_cmds;
	ahci_write(PX(1, PxCI), 0xFFFFFFFFu);							/* a port that is not started runs nothing */
	CHECK(ahci_cmds == n && NOTHING);
	ahci_write(0x04, 2);

	/* ---- a command list that is not in the RAM */
	port_start(1, RAM_LEN - 0x400, FB1, 1);							/* the last one that is: its slot 31 is the RAM's last 32 bytes */
	cfis(CT, 0x25, 1, 1, 1); prd(CT, 0, BUF, 512);
	CHECK(go(1, RAM_LEN - 0x400, 31, CT, 1) == 0x50 && moved(RAM_LEN - 0x400, 31) == 512 && ONLY(DONE(RAM_LEN - 0x400, FB1, 31), { BUF, 512 }));
	for (unsigned k = 0; k < sizeof(bad_clb) / sizeof(bad_clb[0]); k++) {
		port_start(1, bad_clb[k], FB1, 1);
		memcpy(snap, guest_ram, RAM_LEN);
		n = irqs;
		ahci_write(PX(1, PxCI), 1u << 31);						/* with the list at 2^64 - 1024, slot 31 ends at 2^64 */
		CHECK((ahci_read(PX(1, PxIS)) & HBFS) && ahci_read(PX(1, PxCI)) == 1u << 31 && irqs == n + 1 && NOTHING);
		ahci_write(PX(1, PxCI), 1);
		CHECK(ahci_read(PX(1, PxCI)) == (1u << 31 | 1) && NOTHING);
	}

	/* ---- a place for the received FISes that is not in the RAM: the command is done all the same, and no FIS is written anywhere */
	port_start(1, CLB1, RAM_LEN - 0x100, 1);						/* the last one that is */
	cfis(CT, 0x25, 1, 1, 1); prd(CT, 0, BUF, 512);
	CHECK(go(1, CLB1, 0, CT, 1) == 0x50 && guest_ram[RAM_LEN - 0x100 + 0x40] == 0x34 && ONLY(DONE(CLB1, RAM_LEN - 0x100, 0), { BUF, 512 }));
	for (unsigned k = 0; k < sizeof(bad_fb) / sizeof(bad_fb[0]); k++) {
		port_start(1, CLB1, bad_fb[k], 1);
		cfis(CT, 0x20, 2, 1, 0); prd(CT, 0, BUF, 512);
		CHECK(go(1, CLB1, 1, CT, 1) == 0x50 && moved(CLB1, 1) == 512 && memcmp(b, dsk + 1024, 512) == 0 && ahci_read(PX(1, PxIS)) == 3);
		CHECK(ONLY({ CLB1 + 32 + 4, 4 }, { BUF, 512 }));
	}
	port_start(1, CLB1, FB1, 0);								/* FRE clear: none is written either */
	cfis(CT, 0x25, 3, 1, 1); prd(CT, 0, BUF, 512);
	CHECK(go(1, CLB1, 2, CT, 1) == 0x50 && memcmp(b, dsk + 3 * 512, 512) == 0 && ONLY({ CLB1 + 2 * 32 + 4, 4 }, { BUF, 512 }));
	CHECK(asked_beyond == 0);

	/* ---- a driver gone mad.  Every field from the edges above; ASan watches the RAM's two ends and the two disks'. */
	port_start(0, CLB0, FB0, 1);
	port_start(1, CLB1, FB1, 1);
	for (unsigned it = 0; it < 60000; it++) {
		unsigned p = rnd() & 1, slot = rnd() % 32, prdtl = rnd() % 5;
		uint64_t clb = p ? CLB1 : CLB0, ct = CT;
		uint32_t is;

		if (rnd() % 16 == 0) {								/* the port's own two addresses, or a stop, or a reset, or the disk gone */
			switch (rnd() % 5) {
			case 0: port_start(p, edge_addr(), p ? FB1 : FB0, 1); break;
			case 1: port_start(p, clb, edge_addr(), rnd() & 1); break;
			case 2: ahci_write(PX(p, PxCMD), 0x16); break;
			case 3: ahci_write(0x04, 1); ahci_write(0x04, 2); break;
			case 4: dsk_len = dsk_len ? 0 : DSK_SECTS * 512ULL; break;
			}
		}
		if (rnd() % 8 == 0) {
			port_start(0, CLB0, FB0, 1);
			dsk_len = DSK_SECTS * 512ULL;
			port_start(1, CLB1, FB1, 1);
		}
		if (rnd() % 12 == 0)
			prdtl = 65535;
		cfis(CT, ata_cmds[rnd() % sizeof(ata_cmds)], rnd() & 1 ? lbas[rnd() % 9] : rnd() % (DSK_SECTS + 2), rnd() & 1 ? counts[rnd() % 7] : rnd() % 20, rnd() & 1);
		for (unsigned k = 0; k < 16; k++)						/* the SCSI command of a PACKET: an operation it has, its fields at random or small */
			guest_ram[CT + 0x40 + k] = (uint8_t)(rnd() % 3 ? rnd() % 4 : rnd());
		guest_ram[CT + 0x40] = cdb_ops[rnd() % sizeof(cdb_ops)];
		for (unsigned k = 0; k < 4; k++)
			prd(CT, k, rnd() % 3 ? BUF + (rnd() % 64) * 512 : edge_addr(), rnd() % 3 ? lens[rnd() % 10] : (uint32_t)(rnd() & 0x3FFFFF) + 1);
		if (rnd() % 10 == 0)
			ct = edge_addr();
		clb = (uint64_t)ahci_read(PX(p, PxCLB)) | (uint64_t)ahci_read(PX(p, PxCLBU)) << 32;
		if (clb < RAM_LEN && RAM_LEN - clb >= 0x400)
			header(clb, slot, ct, prdtl);
		ahci_write(PX(p, PxIS), 0xFFFFFFFFu);
		ahci_write(PX(p, PxCI), rnd() % 20 ? 1u << slot : (uint32_t)rnd());
		is = ahci_read(PX(p, PxIS));
		fatal += !!(is & HBFS);
		ran_err += !!(is & TFES);
		ran_ok += (is & (HBFS | TFES)) == 0 && (is & 1);
		CHECK(asked_beyond == 0);
	}
	CHECK(ran_ok > 5000 && ran_err > 5000 && fatal > 500);					/* it got to all three ends, and often */
	printf("[vmm-ahci-unit] PASS · %lu comprobaciones · de 60000 órdenes al azar: %lu completadas, %lu rechazadas por el dispositivo, %lu con puntero fuera de la RAM\n",
	    checks, ran_ok, ran_err, fatal);
	return 0;
}
